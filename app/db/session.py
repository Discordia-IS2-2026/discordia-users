from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy import text
from sqlalchemy.orm import declarative_base
from app.core.config import settings

Base = declarative_base()
engine: AsyncEngine = create_async_engine(settings.db_url, pool_pre_ping=True)

AsyncSession = async_sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)

async def get_db():
    """creates and provides a SQLAlchemy session for working with the database."""
    async with AsyncSession() as session:
        yield session

async def check_db():
    """Usado por /readyz. Un SELECT 1 para ver si esta levantada o no la db"""
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return True
    except Exception:
        return False