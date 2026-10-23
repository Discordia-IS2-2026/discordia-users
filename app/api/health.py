import asyncio

from fastapi import APIRouter, Response, status
from app.db.session import check_db
from app.core.redis_client import check_redis
import logging

router_health = APIRouter()

logger = logging.getLogger(__name__)

@router_health.get("/livez")
async def livez():
    logger.info("liveness_check")
    return {"status" : "ok"}


@router_health.get("/readyz")
async def readyz(response: Response):
    db, redis = await asyncio.gather(check_db(), check_redis())

    checks = {
        "database": "ok" if db else "unavailable",
        "redis": "ok" if redis else "unavailable",
    }

    if not (db and redis):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        failed = [name for name, result in checks.items() if result != "ok"]
        logger.warning("dependencies_unavailable: %s", ", ".join(failed))
        return {"status": "not_ready", "checks": checks}

    logger.info("readiness_check")
    return {"status": "ready", "checks": checks}



