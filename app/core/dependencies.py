from fastapi import Header

from app.core.security import decode_token, TokenType
from app.core.exceptions import InvalidTokenError, StaffOnlyError
from app.core.redis_client import is_session_revoked


async def _session_payload(authorization: str | None) -> dict:
    if not authorization:
        raise InvalidTokenError("Falta el header Authorization.")

    scheme, _, token = authorization.partition(" ")

    if scheme.lower() != "bearer" or not token:
        raise InvalidTokenError("El header Authorization debe ser 'Bearer <token>'.")

    payload = decode_token(token, TokenType.access)

    if await is_session_revoked(payload["sub"], payload["iat"]):
        raise InvalidTokenError("La sesion ya no es valida, inicia sesion de nuevo.")

    return payload


async def get_current_user_id(authorization: str | None = Header(default=None)) -> str:
    payload = await _session_payload(authorization)
    return payload["sub"]


async def get_current_staff_id(authorization: str | None = Header(default=None)) -> str:
    """Como get_current_user_id pero exige rol staff.

    El Gateway ya bloquea /admin con requireStaff, pero el servicio no se
    apoya solo en eso: si alguien llega directo con un access token valido,
    el rol se re-verifica aca contra el payload del JWT.
    """
    payload = await _session_payload(authorization)

    if payload.get("rol") != "staff":
        raise StaffOnlyError()

    return payload["sub"]
