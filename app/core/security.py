
import bcrypt
import jwt
from datetime import timedelta, datetime
from enum import Enum
import hashlib
import uuid
from app.core.exceptions import InvalidTokenError

from app.core.config import settings

### Password
def hash_password(password: str):

    hashed =  bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(password: str, hash: str):

    return bcrypt.checkpw(password.encode("utf-8"), hash.encode("utf-8"))



### JWT:

class TokenType(str, Enum):
    access = "access"
    refresh = "refresh"
    # Paso intermedio del login con 2FA: solo sirve para POST /auth/login/2fa. Los
    # endpoints autenticados (aca y en el gateway y los servicios) exigen "access".
    mfa = "mfa"
    google_signup = "google_signup"

def _create_token(user_id: str, role :str, token_type: TokenType, expires: timedelta, extra: dict | None = None):
    now = datetime.now()
    payload = {
        "sub": user_id,
        "rol": role,
        "type": token_type.value,
        "iat": int(now.timestamp()),
        "exp": int((now + expires).timestamp()),
        "jti": str(uuid.uuid4()),
        **(extra or {}),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

def create_access_token(user_id: int, role: str, *, is_bot: bool = False):
    """`bot: true` solo en las cuentas de servicio. En las demas el claim no
    aparece, asi que los tokens de usuarios no cambian."""
    extra = {"bot": True} if is_bot else None
    return _create_token(str(user_id), role, TokenType.access, timedelta(minutes=settings.access_token_expire_minutes), extra)

def create_refresh_token(user_id: int, role: str):

    return _create_token(str(user_id), role, TokenType.refresh, timedelta(days=settings.refresh_token_expire_days))

def create_mfa_token(user_id, *, issued_at: float, expires_in: int) -> tuple[str, str]:
    """JWT de un solo uso para completar el login con el segundo factor. Sin `rol`:
    no es una sesion. Devuelve (token, jti); el jti identifica el token en Redis
    (intentos fallidos, ya usado)."""
    jti = str(uuid.uuid4())
    payload = {
        "sub": str(user_id),
        "type": TokenType.mfa.value,
        "iat": int(issued_at),
        "exp": int(issued_at) + expires_in,
        "jti": jti,
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm), jti


def create_google_signup_token(subject: str, email: str, picture: str | None):
    """Token corto que habilita POST /auth/google/complete despues del primer
    login con Google: prueba que el ID token ya se valido, sin tener que
    mandarlo de nuevo (puede vencer mientras el usuario elige su nombre).
    """
    now = datetime.now()
    payload = {
        "sub": subject,
        "email": email,
        "picture": picture,
        "type": TokenType.google_signup.value,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.google_signup_token_expire_minutes)).timestamp()),
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    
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