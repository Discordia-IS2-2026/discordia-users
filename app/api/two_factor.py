import logging
import time
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_current_user_id
from app.core.exceptions import (
    InvalidPassword,
    InvalidTwoFactorCode,
    TwoFactorAlreadyEnabled,
    TwoFactorSetupNotPending,
    UserNotFound,
)
from app.core.security import verify_password
from app.core.two_factor import (
    SETUP_PENDING_TTL_SECONDS,
    Clock,
    build_otpauth_uri,
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    verify_totp,
)
from app.db.session import get_db
from app.models.models import MfaRecoveryCode, TwoFactorStatus, User, UserTwoFactor
from app.schemas.two_factor import (
    ProblemDetail,
    TwoFactorConfirmRequest,
    TwoFactorConfirmResponse,
    TwoFactorSetupRequest,
    TwoFactorSetupResponse,
)

logger = logging.getLogger(__name__)

router_two_factor = APIRouter(prefix="/auth/2fa", tags=["Two-factor auth"])


async def get_clock() -> Clock:
    """Reloj del 2FA (segundos desde epoch). Los tests lo reemplazan con
    app.dependency_overrides para simular el paso del tiempo. Es async para que
    FastAPI no lo corra en un thread aparte."""
    return time.time


def _at(clock: Clock) -> datetime:
    return datetime.fromtimestamp(clock(), tz=timezone.utc)


async def _get_user(db: AsyncSession, user_id: str) -> User:
    user = (await db.execute(select(User).where(User.id == user_id))).scalars().first()
    if not user:
        raise UserNotFound()
    return user


async def _get_two_factor_for_update(db: AsyncSession, user_id) -> UserTwoFactor | None:
    # FOR UPDATE: dos setup/confirm simultaneos del mismo usuario se serializan.
    result = await db.execute(
        select(UserTwoFactor).where(UserTwoFactor.user_id == user_id).with_for_update()
    )
    return result.scalars().first()


@router_two_factor.post(
    "/setup",
    response_model=TwoFactorSetupResponse,
    responses={
        401: {"model": ProblemDetail, "description": "Sin sesion o token invalido."},
        403: {"model": ProblemDetail, "description": "Contrasena incorrecta."},
        409: {"model": ProblemDetail, "description": "El 2FA ya esta activo."},
    },
)
async def setup_two_factor(
    request: TwoFactorSetupRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
    clock: Clock = Depends(get_clock),
):
    """Empieza la activacion: genera un secreto nuevo y lo deja pendiente hasta que
    se confirme con un codigo. Un setup anterior sin confirmar se reemplaza."""
    user = await _get_user(db, current_user_id)
    if not verify_password(request.password, user.password_hash):
        logger.warning(f"Setup de 2FA con contrasena incorrecta: user_id={user.id}")
        raise InvalidPassword()

    two_factor = await _get_two_factor_for_update(db, user.id)
    if two_factor and two_factor.status == TwoFactorStatus.active:
        raise TwoFactorAlreadyEnabled()

    secret = generate_totp_secret()
    now = _at(clock)
    if two_factor is None:
        two_factor = UserTwoFactor(user_id=user.id, status=TwoFactorStatus.pending)
        db.add(two_factor)
    two_factor.status = TwoFactorStatus.pending
    two_factor.secret_encrypted = encrypt_secret(secret)
    two_factor.setup_started_at = now
    two_factor.enabled_at = None
    two_factor.last_used_step = None
    two_factor.updated_at = now
    await db.commit()

    logger.info(f"Activacion de 2FA iniciada: user_id={user.id}")
    return TwoFactorSetupResponse(
        otpauth_uri=build_otpauth_uri(secret, user.email), secret=secret
    )


@router_two_factor.post(
    "/confirm",
    response_model=TwoFactorConfirmResponse,
    responses={
        400: {"model": ProblemDetail, "description": "Codigo invalido."},
        401: {"model": ProblemDetail, "description": "Sin sesion o token invalido."},
        409: {
            "model": ProblemDetail,
            "description": "No hay una activacion pendiente, vencio, o el 2FA ya esta activo.",
        },
    },
)
async def confirm_two_factor(
    request: TwoFactorConfirmRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
    clock: Clock = Depends(get_clock),
):
    """Confirma la activacion con un codigo de la app autenticadora: activa el 2FA y
    devuelve los codigos de recuperacion, una sola vez. Todo en una transaccion."""
    user = await _get_user(db, current_user_id)
    two_factor = await _get_two_factor_for_update(db, user.id)

    if two_factor and two_factor.status == TwoFactorStatus.active:
        raise TwoFactorAlreadyEnabled()
    if two_factor is None:
        raise TwoFactorSetupNotPending(
            "No hay una activación de la verificación en dos pasos en curso. Empezá de nuevo."
        )
    now = _at(clock)
    if now - two_factor.setup_started_at > timedelta(seconds=SETUP_PENDING_TTL_SECONDS):
        raise TwoFactorSetupNotPending(
            "La activación venció. Empezá de nuevo para generar un código QR nuevo."
        )

    step = verify_totp(
        decrypt_secret(two_factor.secret_encrypted),
        request.code,
        last_used_step=two_factor.last_used_step,
        clock=clock,
    )
    if step is None:
        logger.warning(f"Codigo de 2FA invalido al confirmar: user_id={user.id}")
        raise InvalidTwoFactorCode()

    two_factor.status = TwoFactorStatus.active
    two_factor.enabled_at = now
    two_factor.last_used_step = step
    two_factor.updated_at = now

    recovery_codes = generate_recovery_codes()
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
    db.add_all(
        MfaRecoveryCode(user_id=user.id, code_hash=hash_recovery_code(code))
        for code in recovery_codes
    )
    await db.commit()

    logger.info(f"2FA activado: user_id={user.id}")
    return TwoFactorConfirmResponse(recovery_codes=recovery_codes)
