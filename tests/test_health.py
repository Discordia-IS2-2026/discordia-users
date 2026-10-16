import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from app.api import health
from app.core import redis_client as redis_module
from app.main import app


async def _ok() -> bool:
    return True


async def _fail() -> bool:
    return False


@pytest.fixture
async def health_client():
    # Cliente propio: /livez y /readyz no usan get_db, y así los checks se
    # pueden reemplazar sin depender de que Postgres y Redis estén caídos de verdad.
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac


class TestReadyz:
    async def test_ready_when_database_and_redis_respond(self, health_client, monkeypatch):
        monkeypatch.setattr(health, "check_db", _ok)
        monkeypatch.setattr(health, "check_redis", _ok)

        response = await health_client.get("/readyz")

        assert response.status_code == 200
        assert response.json() == {
            "status": "ready",
            "checks": {"database": "ok", "redis": "ok"},
        }

    async def test_not_ready_when_redis_is_down(self, health_client, monkeypatch):
        monkeypatch.setattr(health, "check_db", _ok)
        monkeypatch.setattr(health, "check_redis", _fail)

        response = await health_client.get("/readyz")

        assert response.status_code == 503
        assert response.json() == {
            "status": "not_ready",
            "checks": {"database": "ok", "redis": "unavailable"},
        }

    async def test_not_ready_when_database_is_down(self, health_client, monkeypatch):
        monkeypatch.setattr(health, "check_db", _fail)
        monkeypatch.setattr(health, "check_redis", _ok)

        response = await health_client.get("/readyz")

        assert response.status_code == 503
        assert response.json() == {
            "status": "not_ready",
            "checks": {"database": "unavailable", "redis": "ok"},
        }


class TestCheckRedis:
    async def test_true_when_ping_succeeds(self, monkeypatch):
        async def ping():
            return True

        monkeypatch.setattr(redis_module.redis_client, "ping", ping)

        assert await redis_module.check_redis() is True

    async def test_false_when_ping_raises(self, monkeypatch):
        async def ping():
            raise ConnectionError("redis unreachable")

        monkeypatch.setattr(redis_module.redis_client, "ping", ping)

        assert await redis_module.check_redis() is False

    async def test_false_when_ping_times_out(self, monkeypatch):
        async def ping():
            await asyncio.sleep(1)

        monkeypatch.setattr(redis_module.redis_client, "ping", ping)
        monkeypatch.setattr(redis_module, "REDIS_PING_TIMEOUT_SECONDS", 0.05)

        assert await redis_module.check_redis() is False
