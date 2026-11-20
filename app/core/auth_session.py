"""Emision de sesiones: el UNICO lugar que emite access y refresh token.

- issue_session: emite la sesion (access + refresh guardado hasheado).
- complete_authentication: decide, una vez verificada la identidad, si se emite la
  sesion o si falta el segundo factor.
"""

import logging
import time
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AccountSuspended
from app.core.security import (
    TokenType,
    create_access_token,
    create_mfa_token,
    create_refresh_token,
    decode_token,
    hash_token,
)
from app.core.two_factor import MFA_TOKEN_EXPIRE_SECONDS
from app.models.models import RefreshToken, TwoFactorStatus, User, UserStatus, UserTwoFactor
from app.schemas.two_factor import MfaChallengeResponse
from app.schemas.users import AuthSession, CreateUserResponse

logger = logging.getLogger(__name__)


def sync_bot_flag(user: User) -> bool:
    """Marca como bot la cuenta si su email esta en BOT_ACCOUNT_EMAILS.

    Solo marca, nunca desmarca: sacar un email de la lista no convierte la cuenta
    en una de usuario (eso se hace a mano en la base). Devuelve True si la cambio;
    el commit lo hace quien llama.
    """
    if user.is_bot or user.email.lower() not in settings.bot_account_email_set:
        return False
    user.is_bot = True
    logger.info(f"Cuenta marcada como bot por configuracion: id={user.id}")
    return True


async def issue_session(db: AsyncSession, user: User) -> AuthSession:
    """Emite access + refresh para `user`, guarda el refresh (hasheado) y commitea.

    No verifica nada: solo se llama cuando la identidad ya esta probada por completo
    (registro, login sin 2FA, o login con el segundo factor ya validado).
    """
    sync_bot_flag(user)
    access_token = create_access_token(user.id, user.role, is_bot=user.is_bot)
    refresh_token = create_refresh_token(user.id, user.role)
    payload_token_refresh = decode_token(refresh_token, TokenType.refresh)

    db.add(
        RefreshToken(
            user_id=user.id,
            token_hash=hash_token(refresh_token),
            expires_at=datetime.fromtimestamp(payload_token_refresh["exp"], tz=timezone.utc),
        )
    )
    await db.commit()
    await db.refresh(user)

    return AuthSession(
        user=CreateUserResponse.model_validate(user),
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


async def complete_authentication(
    db: AsyncSession, user: User
) -> AuthSession | MfaChallengeResponse:
    """Termina un login despues de verificar la identidad del usuario.

    - Cuenta suspendida: AccountSuspended (403), como el login de siempre.
    - Sin 2FA activo (o con un setup pendiente sin confirmar): emite la sesion.
    - Con 2FA activo: NO emite la sesion; devuelve { mfa_required, mfa_token } para
      que el cliente pida el codigo y llame a POST /auth/login/2fa.

    IMPORTANTE: todo login que verifique la identidad por otro medio (por ejemplo,
    el login con Google de SCRUM-47) tiene que terminar llamando a esta funcion y no
    a issue_session directo; si no, saltearia el segundo factor.
    """
    if user.status == UserStatus.suspended:
        logger.warning(f"Login rechazado: cuenta suspendida id={user.id}")
        raise AccountSuspended()

    two_factor_status = (
        await db.execute(
            select(UserTwoFactor.status).where(UserTwoFactor.user_id == user.id)
        )
    ).scalar_one_or_none()

    if two_factor_status != TwoFactorStatus.active:
        return await issue_session(db, user)

    # Tiempo real: PyJWT valida iat/exp contra el reloj real (un iat "futuro" se rechaza).
    mfa_token, _ = create_mfa_token(
        user.id, issued_at=time.time(), expires_in=MFA_TOKEN_EXPIRE_SECONDS
    )
    logger.info(f"Login: identidad verificada, falta el segundo factor: id={user.id}")
    return MfaChallengeResponse(mfa_token=mfa_token, expires_in=MFA_TOKEN_EXPIRE_SECONDS)
