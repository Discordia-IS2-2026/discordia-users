from fastapi import APIRouter, Response, status
from sqlalchemy.orm import Session
from app.db.session import check_db
import logging

router = APIRouter()

logger = logging.getLogger(__name__)

@router.get("/livez")
async def livez():
    logger.info("liveness_check")
    return {"status" : "ok"}


@router.get("/readyz")
async def readyz(response: Response):
    db = await check_db()

    checks = {"database": "ok" if db else "unavailable"}

    if not db:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        logger.warning("database_unavailable")
        return {"status": "not_ready", "checks": checks}

    logger.info("readiness_check")
    return {"status": "ready", "checks": checks}



