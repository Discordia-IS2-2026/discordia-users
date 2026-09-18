
import bcrypt
import jwt
from datetime import timedelta, datetime
from enum import Enum
import hashlib

from app.core.config import settings

### Password
def hash_password(password: str):

    hashed =  bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(password: str, hash: str):

    return bcrypt.checkpw(password.encode("utf-8"), hash.encode("utf-8"))



### JWT:

class InvalidTokenError(Exception):

    """
    Se usa como excepcion propia en casao de firma invalida, token expirado o un tipo diferente.
    """

class TokenType(str, Enum):
    access = "access"
    refresh = "refresh"

def _create_token(user_id: str, role :str, token_type: TokenType, expires: timedelta, ):
    now = datetime.now()
    payload = {
        "sub": user_id,
        "rol": role,
        "type": token_type.value,
        "iat": int(now.timestamp()), 
        "exp": int((now + expires).timestamp()), 
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

def create_access_token(user_id: int, role: str):

    return _create_token(str(user_id), role, TokenType.access, timedelta(minutes=settings.access_token_expire_minutes))

def create_refresh_token(user_id: int, role: str):

    return _create_token(str(user_id), role, TokenType.refresh, timedelta(minutes=settings.refresh_token_expire_days))

def decode_token(token: str, expected_type: TokenType):
    """Valida firma + expiracion + que `type` sea el esperado.
 
    Uso: decode_token(access_token, TokenType.access) para endpoints protegidos o
    decode_token(refresh_token, TokenType.refresh) en /auth/refresh.
    """
    try:
        payload = jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm],)
    except jwt.ExpiredSignatureError as exc:
        raise InvalidTokenError("El token expiro") from exc
    except jwt.InvalidTokenError as exc:
        raise InvalidTokenError("El token es invalido") from exc
 
    if payload.get("type") != expected_type.value:
        raise InvalidTokenError(f"Se esperaba un token de tipo '{expected_type.value}'")
 
    return payload

def hash_token(raw_token: str) -> str:
    """SHA-256 del valor crudo de un token, para guardar en
    refresh_tokens.token_hash o password_reset_tokens.token_hash.
    """
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()