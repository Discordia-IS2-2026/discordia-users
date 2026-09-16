from fastapi import APIRouter, Response, status
from sqlalchemy.orm import Session
from app.db.session import check_db

router = APIRouter()

@router.get("/livez")
async def livez():
    return {"status" : "ok"}


@router.get("/readyz")
async def readyz(response: Response):
    db = await check_db()

    checks = {"database": "ok" if db else "unavailable"}

    if not db:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "not_ready", "checks": checks}

    return {"status": "ready", "checks": checks}



