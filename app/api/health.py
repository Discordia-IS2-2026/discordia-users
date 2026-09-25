from fastapi import APIRouter, Response, status
from app.db.session import check_db
import logging

router_health = APIRouter()

logger = logging.getLogger(__name__)

@router_health.get("/livez")
async def livez():
    logger.info("liveness_check")
    return {"status" : "ok"}


@router_health.get("/readyz")
async def readyz(response: Response):
    db = await check_db()

    checks = {"database": "ok" if db else "unavailable"}

    if not db:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        logger.warning("database_unavailable")
        return {"status": "not_ready", "checks": checks}

    logger.info("readiness_check")
    return {"status": "ready", "checks": checks}



