import logging
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Response
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import rate_limit
from app.core.dependencies import get_current_user_id
from app.core.exceptions import (
    InvalidPassword,
    InvalidTwoFactorCode,
    FederatedAccount,
    TooManyAttempts,
    TwoFactorAlreadyEnabled,
    TwoFactorNotEnabled,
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
    get_clock,
    generate_totp_secret,
    hash_recovery_code,
    verify_totp,
)
from app.db.session import get_db
from app.models.models import MfaRecoveryCode, TwoFactorStatus, User, UserTwoFactor
from app.schemas.two_factor import (
    ProblemDetail,
    RecoveryCodesResponse,
    TwoFactorConfirmRequest,
    TwoFactorPasswordRequest,
    TwoFactorConfirmResponse,
    TwoFactorSetupRequest,
    TwoFactorSetupResponse,
)

logger = logging.getLogger(__name__)

router_two_factor = APIRouter(prefix="/auth/2fa", tags=["Two-factor auth"])

# Limite por cuenta de fallos al administrar el 2FA (contrasena mala en setup,
# recovery-codes o disable; codigo malo en confirm), compartido por los cuatro
# endpoints. Fail-closed como el login (ver app/core/rate_limit.py).
MANAGE_MAX_FAILURES = 10
MANAGE_WINDOW_SECONDS = 15 * 60


def _manage_key(user_id) -> str:
    return f"mfa_manage_fail:{user_id}"


async def _check_manage_limit(user_id) -> None:
    key = _manage_key(user_id)
    if await rate_limit.failures(key) >= MANAGE_MAX_FAILURES:
        logger.warning(f"Administracion de 2FA bloqueada por intentos fallidos: user_id={user_id}")
        raise TooManyAttempts(await rate_limit.retry_after(key))


async def _register_manage_failure(user_id) -> None:
    await rate_limit.register_failure(_manage_key(user_id), MANAGE_WINDOW_SECONDS)


# Cuentas solo de Google: el segundo factor lo da Google (ver ADR-0002). Los clientes
# no ofrecen estas acciones (GET /users/me trae has_password); esto es para quien
# llame a la API directo.
FEDERATED_SETUP_DETAIL = (
    "Tu cuenta usa Google para iniciar sesión. Para protegerla con verificación en "
    "dos pasos, activala en tu cuenta de Google."
)
FEDERATED_MANAGE_DETAIL = (
    "Tu cuenta usa Google para iniciar sesión y no tiene verificación en dos pasos de "
    "Discordia. Para protegerla, activala en tu cuenta de Google."
)


async def _require_password(user: User, password: str, action: str, federated_detail: str) -> None:
    """Vuelve a pedir la contrasena para una accion sobre el 2FA. Mal: 403 (nunca
    401, ver InvalidPassword) y cuenta como fallo para el limite por cuenta.

    Una cuenta solo de Google (sin contrasena) recibe 409 federated-account con
    `federated_detail`: no hay nada que comparar, asi que no es un intento fallido."""
    if user.password_hash is None:
        logger.info(f"{action} de 2FA rechazado: cuenta solo de Google: user_id={user.id}")
        raise FederatedAccount(federated_detail)
    await _check_manage_limit(user.id)
    if not verify_password(password, user.password_hash):
        await _register_manage_failure(user.id)
        logger.warning(f"{action} de 2FA con contrasena incorrecta: user_id={user.id}")
        raise InvalidPassword()


async def _replace_recovery_codes(db: AsyncSession, user_id) -> list[str]:
    """Borra los codigos de recuperacion del usuario y agrega 10 nuevos (solo los
    hashes). No commitea: va en la transaccion de quien llama. Devuelve los codigos
    en claro para mostrarlos una sola vez."""
    recovery_codes = generate_recovery_codes()
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    db.add_all(
        MfaRecoveryCode(user_id=user_id, code_hash=hash_recovery_code(code))
        for code in recovery_codes
    )
    return recovery_codes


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
        409: {"model": ProblemDetail, "description": "El 2FA ya esta activo, o la cuenta es solo de Google (federated-account)."},
        429: {"model": ProblemDetail, "description": "Demasiados intentos fallidos (con Retry-After)."},
        503: {"model": ProblemDetail, "description": "No se pudo verificar el limite de intentos."},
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
    await _require_password(user, request.password, "Setup", FEDERATED_SETUP_DETAIL)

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
    # Antes del commit: despues, los objetos quedan expirados (expire_on_commit).
    user_id, email = user.id, user.email
    await db.commit()

    logger.info(f"Activacion de 2FA iniciada: user_id={user_id}")
    return TwoFactorSetupResponse(otpauth_uri=build_otpauth_uri(secret, email), secret=secret)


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
        429: {"model": ProblemDetail, "description": "Demasiados intentos fallidos (con Retry-After)."},
        503: {"model": ProblemDetail, "description": "No se pudo verificar el limite de intentos."},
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
    await _check_manage_limit(user.id)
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
        user_id = user.id  # despues del rollback los objetos quedan expirados
        await db.rollback()
        await _register_manage_failure(user_id)
        logger.warning(f"Codigo de 2FA invalido al confirmar: user_id={user_id}")
        raise InvalidTwoFactorCode()

    two_factor.status = TwoFactorStatus.active
    two_factor.enabled_at = now
    two_factor.last_used_step = step
    two_factor.updated_at = now

    user_id = user.id  # despues del commit los objetos quedan expirados
    recovery_codes = await _replace_recovery_codes(db, user_id)
    await db.commit()
    await rate_limit.clear(_manage_key(user_id))

    logger.info(f"2FA activado: user_id={user_id}")
    return TwoFactorConfirmResponse(recovery_codes=recovery_codes)


@router_two_factor.post(
    "/recovery-codes",
    response_model=RecoveryCodesResponse,
    responses={
        401: {"model": ProblemDetail, "description": "Sin sesion o token invalido."},
        403: {"model": ProblemDetail, "description": "Contrasena incorrecta."},
        409: {"model": ProblemDetail, "description": "El 2FA no esta activo, o la cuenta es solo de Google (federated-account)."},
        429: {"model": ProblemDetail, "description": "Demasiados intentos fallidos (con Retry-After)."},
        503: {"model": ProblemDetail, "description": "No se pudo verificar el limite de intentos."},
    },
)
async def regenerate_recovery_codes(
    request: TwoFactorPasswordRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Reemplaza todos los codigos de recuperacion (usados o no) por 10 nuevos y los
    devuelve una sola vez. Todo en una transaccion."""
    user = await _get_user(db, current_user_id)
    await _require_password(
        user, request.password, "Regenerar codigos", FEDERATED_MANAGE_DETAIL
    )

    two_factor = await _get_two_factor_for_update(db, user.id)
    if not two_factor or two_factor.status != TwoFactorStatus.active:
        raise TwoFactorNotEnabled()

    user_id = user.id  # despues del commit los objetos quedan expirados
    recovery_codes = await _replace_recovery_codes(db, user_id)
    await db.commit()

    logger.info(f"Codigos de recuperacion de 2FA regenerados: user_id={user_id}")
    return RecoveryCodesResponse(recovery_codes=recovery_codes)


@router_two_factor.post(
    "/disable",
    status_code=204,
    response_class=Response,
    responses={
        401: {"model": ProblemDetail, "description": "Sin sesion o token invalido."},
        403: {"model": ProblemDetail, "description": "Contrasena incorrecta."},
        409: {"model": ProblemDetail, "description": "No hay 2FA activo ni pendiente, o la cuenta es solo de Google (federated-account)."},
        429: {"model": ProblemDetail, "description": "Demasiados intentos fallidos (con Retry-After)."},
        503: {"model": ProblemDetail, "description": "No se pudo verificar el limite de intentos."},
    },
)
async def disable_two_factor(
    request: TwoFactorPasswordRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """CA5: desactiva el 2FA (o cancela un setup pendiente). Borra el secreto y los
    codigos de recuperacion en una transaccion; el proximo login ya no pide codigo.
    No cierra otras sesiones (fuera de alcance, ver plan)."""
    user = await _get_user(db, current_user_id)
    await _require_password(user, request.password, "Desactivar", FEDERATED_MANAGE_DETAIL)

    two_factor = await _get_two_factor_for_update(db, user.id)
    if not two_factor:
        raise TwoFactorNotEnabled()

    user_id = user.id  # despues del commit los objetos quedan expirados
    await db.execute(delete(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user_id))
    await db.delete(two_factor)
    await db.commit()

    logger.info(f"2FA desactivado: user_id={user_id}")
    return Response(status_code=204)
