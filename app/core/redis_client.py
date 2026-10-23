import asyncio
from datetime import datetime, timezone

from redis.asyncio import Redis

from app.core.config import settings

redis_client: Redis = Redis.from_url(settings.redis_url, decode_responses=True)

REDIS_PING_TIMEOUT_SECONDS = 2


async def check_redis() -> bool:
    """Usado por /readyz. Un PING con timeout corto para ver si Redis responde."""
    try:
        await asyncio.wait_for(redis_client.ping(), timeout=REDIS_PING_TIMEOUT_SECONDS)
        return True
    except Exception:
        return False


def _password_revoked_key(user_id: str) -> str:
    return f"password_revoked:{user_id}"


async def revoke_user_sessions(user_id: str) -> None:
    """Invalida, desde este momento, cualquier access token de este usuario
    que ya este circulando (ej. tras un reset de contraseña). Se guarda por
    lo que le queda de vida a un access token: pasado ese plazo, cualquier
    token emitido antes ya habria expirado solo.
    """
    now = int(datetime.now(timezone.utc).timestamp())
    ttl_seconds = settings.access_token_expire_minutes * 60
    await redis_client.set(_password_revoked_key(str(user_id)), now, ex=ttl_seconds)


async def is_session_revoked(user_id: str, issued_at: int) -> bool:
    revoked_at = await redis_client.get(_password_revoked_key(str(user_id)))
    if revoked_at is None:
        return False

    # Se usa <= a proposito: el "iat" de un JWT tiene granularidad de segundos,
    # asi que un token emitido en el mismo segundo que la revocacion quedaria
    # ambiguo. Tratarlo como revocado es lo seguro (una sesion recien abierta
    # justo al suspender no debe sobrevivir).
    return issued_at <= int(revoked_at)
