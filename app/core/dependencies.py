from fastapi import Header

from app.core.security import decode_token, TokenType
from app.core.exceptions import InvalidTokenError


async def get_current_user_id(authorization: str | None = Header(default=None)):
    if not authorization:
        raise InvalidTokenError("Falta el header Authorization.")

    scheme, _, token = authorization.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise InvalidTokenError("El header Authorization debe ser 'Bearer <token>'.")

    payload = decode_token(token, TokenType.access)
    return payload["sub"]