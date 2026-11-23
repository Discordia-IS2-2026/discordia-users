import asyncio
import os
import subprocess

import asyncpg
import pytest
import pytest_asyncio
from dotenv import load_dotenv
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker, create_async_engine

load_dotenv()

from app.core.config import settings
from app.db.session import get_db
from app.main import app

TEST_DB_NAME = os.getenv("TEST_POSTGRES_DB")
if not TEST_DB_NAME:
    raise RuntimeError(
        "Falta la variable TEST_POSTGRES_DB en el .env: es la base de datos de "
        "Postgres separada que usa la suite de tests."
    )
if TEST_DB_NAME == settings.db_name:
    raise RuntimeError("TEST_POSTGRES_DB no puede ser igual a POSTGRES_DB (la de desarrollo).")

TEST_DATABASE_URL = (
    f"postgresql+asyncpg://{settings.db_user}:{settings.db_password}"
    f"@{settings.db_host}:{settings.db_port}/{TEST_DB_NAME}"
)

TABLES_TO_TRUNCATE = (
    "outbox_events",
    "friend_invites",
    "friendships",
    "mfa_recovery_codes",
    "user_mfa",
    "user_connections",
    "federated_identities",
    "refresh_tokens",
    "password_reset_tokens",
    "users",
)


async def _create_test_database_if_missing() -> None:
    conn = await asyncpg.connect(
        user=settings.db_user,
        password=settings.db_password,
        host=settings.db_host,
        port=settings.db_port,
        database=settings.db_name,
    )
    try:
        exists = await conn.fetchval("SELECT 1 FROM pg_database WHERE datname = $1", TEST_DB_NAME)
        if not exists:
            await conn.execute(f'CREATE DATABASE "{TEST_DB_NAME}"')
    finally:
        await conn.close()


def _run_migrations() -> None:
    env = {**os.environ, "POSTGRES_DB": TEST_DB_NAME}
    subprocess.run(["alembic", "upgrade", "head"], env=env, check=True)


@pytest.fixture(scope="session")
def event_loop():
    """Un unico event loop para toda la sesion.

    app.core.redis_client crea el cliente de Redis como singleton a nivel de
    modulo, atado al primer event loop que lo usa. Con un loop por test (el
    default de pytest-asyncio), ese cliente queda con conexiones invalidas en
    cuanto el loop del primer test se cierra ("Event loop is closed"). Compartir
    un solo loop para toda la suite evita ese problema sin tocar el codigo de la app.
    """
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest.fixture(scope="session", autouse=True)
def _prepare_test_database():
    asyncio.run(_create_test_database_if_missing())
    _run_migrations()


@pytest_asyncio.fixture
async def test_engine():
    engine = create_async_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture
async def test_sessionmaker(test_engine: AsyncEngine):
    return async_sessionmaker(bind=test_engine, autocommit=False, autoflush=False, expire_on_commit=False)


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables(test_engine: AsyncEngine):
    yield
    async with test_engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE TABLE {', '.join(TABLES_TO_TRUNCATE)} RESTART IDENTITY CASCADE"))


@pytest_asyncio.fixture
async def db_session(test_sessionmaker):
    async with test_sessionmaker() as session:
        yield session


@pytest_asyncio.fixture
async def client(test_engine: AsyncEngine):
    # La app usa una sesion configurada como la de produccion (app/db/session.py, con
    # expire_on_commit=True por defecto): asi los tests detectan accesos a objetos
    # expirados despues de un commit. db_session, para inspeccionar, sigue sin expirar.
    app_sessionmaker = async_sessionmaker(bind=test_engine, autocommit=False, autoflush=False)

    async def _override_get_db():
        async with app_sessionmaker() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.pop(get_db, None)
