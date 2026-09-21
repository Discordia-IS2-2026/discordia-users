from fastapi import Header

from app.core.security import decode_token, TokenType
from app.core.exceptions import InvalidTokenError
from app.core.redis_client import is_session_revoked


async def get_current_user_id(authorization: str | None = Header(default=None)):
    if not authorization:
        raise InvalidTokenError("Falta el header Authorization.")

    scheme, _, token = authorization.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise InvalidTokenError("El header Authorization debe ser 'Bearer <token>'.")

    payload = decode_token(token, TokenType.access)

    if await is_session_revoked(payload["sub"], payload["iat"]):
        raise InvalidTokenError("La sesion ya no es valida, inicia sesion de nuevo.")

    return payload["sub"]