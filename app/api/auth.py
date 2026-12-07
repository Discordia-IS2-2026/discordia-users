from fastapi import APIRouter, Depends, BackgroundTasks
from starlette.concurrency import run_in_threadpool
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, func
from sqlalchemy.exc import IntegrityError
from app.db.session import get_db
from app.core.config import settings
from app.core.dependencies import get_current_user_id
import logging
import secrets
import time
from datetime  import datetime, timedelta, timezone
from app.models.models import User, RefreshToken, PasswordResetToken, UserStatus, FederatedIdentity
from app.schemas.users import CreateUserRequest, AuthSession, LoginRequest, LogoutRequest, RefreshRequest, RefreshResponse, ForgotPasswordRequest, ResetPasswordRequest, MessageResponse, GoogleLoginRequest, GoogleAuthenticated, GoogleUsernameRequired, GoogleUsernameRequest, UsernameAvailability
from app.core.security import verify_password, hash_password, create_access_token, decode_token, TokenType, hash_token, create_google_signup_token
from app.core.google import GOOGLE_PROVIDER, GoogleIdentity, verify_google_id_token
from app.core.exceptions import  EmailAlreadyExists, UsernameAlreadyExists, InvalidCredentials, InvalidTokenError, PasswordResetTokenInvalid, TooManyPasswordResetRequests, AccountSuspended
from app.core.email import send_password_reset_email
from app.core.redis_client import revoke_user_sessions
from app.core import rate_limit
from app.core.auth_session import complete_authentication, issue_session, sync_bot_flag
from app.core.exceptions import InvalidTwoFactorCode, MfaTokenInvalid, TooManyAttempts
from app.core.two_factor import (
    Clock,
    decrypt_secret,
    get_clock,
    looks_like_totp_code,
    normalize_recovery_code,
    hash_recovery_code,
    verify_totp,
)
from app.models.models import MfaRecoveryCode, TwoFactorStatus, UserTwoFactor
from app.schemas.two_factor import (
    GoogleMfaRequired,
    LoginTwoFactorRequest,
    LoginTwoFactorResponse,
    MfaChallengeResponse,
    ProblemDetail,
)

logger = logging.getLogger(__name__)

router_auth = APIRouter(prefix="/auth", tags=["Auth"])

@router_auth.post("/register", status_code=201)
async def register(request: CreateUserRequest, db : AsyncSession = Depends(get_db)):

    # El nombre se compara sin distinguir mayusculas (indice ux_users_name_lower).
    query = select(User).where(
        or_(func.lower(User.email) == request.email.lower(), func.lower(User.name) == request.name.lower())
    )

    result = await db.execute(query)
    existiing_user = result.scalars().first()

    if existiing_user:
        if existiing_user.email.lower() == request.email.lower():
            logger.warning(f"Intento de registro con email en uso: {request.email}")
            raise EmailAlreadyExists()

        if existiing_user.name.lower() == request.name.lower():
            logger.warning(f"Intento de registro con username en uso: {request.name}")
            raise UsernameAlreadyExists()

    hashed_password = hash_password(request.password)

    user = User(
        name=request.name,
        email=request.email,
        password_hash=hashed_password
    )
    db.add(user)
    try:
        await db.flush()
    except IntegrityError:
        # Otro registro tomo el mismo email o nombre entre la busqueda y el insert.
        await db.rollback()
        raise UsernameAlreadyExists() if await _is_name_taken(db, request.name) else EmailAlreadyExists()

    # Una cuenta nueva no tiene 2FA: la sesion se emite directo.
    session = await issue_session(db, user)

    logger.info(f"Usuario registrado exitosamente: id={user.id}")

    return session


@router_auth.post(
    "/login",
    response_model=AuthSession | MfaChallengeResponse,
    responses={
        401: {"model": ProblemDetail, "description": "Email o contrasena incorrectos."},
        403: {"model": ProblemDetail, "description": "Cuenta suspendida."},
    },
)
async def login(request: LoginRequest, db: AsyncSession = Depends(get_db)):
    """Con 2FA activo no emite la sesion: responde { mfa_required, mfa_token, expires_in }
    y el cliente la completa con POST /auth/login/2fa. Sin 2FA, la sesion como siempre."""

    query = select(User).where(func.lower(User.email) == request.email.lower())
    result = await db.execute(query)
    user = result.scalars().first()

    # Una cuenta creada con Google no tiene contraseña: responde igual que una
    # contraseña incorrecta. Si quiere entrar por email, la define con "olvidé mi contraseña".
    if (not user) or (user.password_hash is None) or (not verify_password(request.password, user.password_hash)):
        logger.warning(f"Intento de login fallido para: {request.email}")
        raise InvalidCredentials()

    result = await complete_authentication(db, user)
    if isinstance(result, AuthSession):
        logger.info(f"Login exitoso: id={user.id}")
    return result


# Limites de intentos fallidos del segundo factor (por cuenta y por mfa_token).
MFA_ACCOUNT_MAX_FAILURES = 10
MFA_ACCOUNT_WINDOW_SECONDS = 15 * 60
MFA_TOKEN_MAX_FAILURES = 5


def _mfa_account_key(user_id) -> str:
    return f"mfa_fail:{user_id}"


def _mfa_token_failures_key(jti: str) -> str:
    return f"mfa_token_fail:{jti}"


def _mfa_token_used_key(jti: str) -> str:
    return f"mfa_token_used:{jti}"


@router_auth.post(
    "/login/2fa",
    response_model=LoginTwoFactorResponse,
    responses={
        400: {"model": ProblemDetail, "description": "Codigo incorrecto, vencido o ya usado."},
        401: {
            "model": ProblemDetail,
            "description": "mfa_token invalido, vencido, ya usado o bloqueado (hay que volver a loguearse).",
        },
        403: {"model": ProblemDetail, "description": "Cuenta suspendida."},
        429: {
            "model": ProblemDetail,
            "description": "Demasiados intentos fallidos para la cuenta (con Retry-After).",
        },
        503: {"model": ProblemDetail, "description": "No se pudo verificar el limite de intentos."},
    },
)
async def login_two_factor(
    request: LoginTwoFactorRequest,
    db: AsyncSession = Depends(get_db),
    clock: Clock = Depends(get_clock),
):
    """Segundo paso del login: el mfa_token del primero y un codigo TOTP o de
    recuperacion. Publica (sin Authorization): un 401 aca no dispara el refresh."""
    try:
        payload = decode_token(request.mfa_token, TokenType.mfa)
    except InvalidTokenError:
        raise MfaTokenInvalid() from None
    user_id, jti, expires_at = payload.get("sub"), payload.get("jti"), payload.get("exp")
    if not user_id or not jti:
        raise MfaTokenInvalid()

    # Un solo uso, y a los MFA_TOKEN_MAX_FAILURES fallos el token queda bloqueado.
    if await rate_limit.exists(_mfa_token_used_key(jti)):
        raise MfaTokenInvalid()
    if await rate_limit.failures(_mfa_token_failures_key(jti)) >= MFA_TOKEN_MAX_FAILURES:
        raise MfaTokenInvalid()
    account_key = _mfa_account_key(user_id)
    if await rate_limit.failures(account_key) >= MFA_ACCOUNT_MAX_FAILURES:
        logger.warning(f"Login con 2FA bloqueado por intentos fallidos: user_id={user_id}")
        raise TooManyAttempts(await rate_limit.retry_after(account_key))

    user = (await db.execute(select(User).where(User.id == user_id))).scalars().first()
    if not user:
        raise MfaTokenInvalid()
    if user.status == UserStatus.suspended:
        logger.warning(f"Login con 2FA rechazado: cuenta suspendida id={user.id}")
        raise AccountSuspended()

    two_factor = (
        await db.execute(
            select(UserTwoFactor).where(UserTwoFactor.user_id == user.id).with_for_update()
        )
    ).scalars().first()
    if not two_factor or two_factor.status != TwoFactorStatus.active:
        # Desactivo el 2FA entre los dos pasos: este mfa_token ya no tiene sentido.
        raise MfaTokenInvalid()

    recovery_code_used = False
    accepted = False
    if looks_like_totp_code(request.code):
        step = verify_totp(
            decrypt_secret(two_factor.secret_encrypted),
            request.code,
            last_used_step=two_factor.last_used_step,
            clock=clock,
        )
        if step is not None:
            two_factor.last_used_step = step
            accepted = True
    elif normalize_recovery_code(request.code) is not None:
        recovery = (
            await db.execute(
                select(MfaRecoveryCode)
                .where(
                    MfaRecoveryCode.user_id == user.id,
                    MfaRecoveryCode.code_hash == hash_recovery_code(request.code),
                    MfaRecoveryCode.used_at.is_(None),
                )
                .with_for_update()
            )
        ).scalars().first()
        if recovery:
            recovery.used_at = datetime.now(timezone.utc)
            recovery_code_used = accepted = True

    # Lo que queda de vida del mfa_token, en tiempo real (el JWT se valida contra el
    # reloj real, no contra el inyectado del TOTP).
    token_ttl = max(int(expires_at - time.time()), 1)
    if not accepted:
        await db.rollback()  # deja los objetos expirados: se usa user_id, no user.id
        token_failures = await rate_limit.register_failure(
            _mfa_token_failures_key(jti), token_ttl
        )
        account_failures = await rate_limit.register_failure(
            account_key, MFA_ACCOUNT_WINDOW_SECONDS
        )
        logger.warning(
            f"Codigo de 2FA invalido en el login: user_id={user_id} "
            f"fallos_del_token={token_failures} fallos_de_la_cuenta={account_failures}"
        )
        raise InvalidTwoFactorCode()

    # Marca el mfa_token como usado antes de emitir la sesion: si dos requests con el
    # mismo token llegan juntos, solo uno gana el SET NX.
    if not await rate_limit.mark_once(_mfa_token_used_key(jti), token_ttl):
        await db.rollback()
        raise MfaTokenInvalid()

    remaining = None
    if recovery_code_used:
        # La sesion no hace autoflush (app/db/session.py): sin esto, el conteo no ve
        # el used_at recien puesto y cuenta el codigo como disponible.
        await db.flush()
        remaining = (
            await db.execute(
                select(func.count())
                .select_from(MfaRecoveryCode)
                .where(MfaRecoveryCode.user_id == user.id, MfaRecoveryCode.used_at.is_(None))
            )
        ).scalar_one()

    session = await issue_session(db, user)
    await rate_limit.clear(account_key)
    logger.info(
        f"Login con 2FA exitoso: user_id={user.id} codigo_de_recuperacion={recovery_code_used}"
    )
    return LoginTwoFactorResponse(
        **session.model_dump(),
        recovery_code_used=recovery_code_used,
        recovery_codes_remaining=remaining,
    )


@router_auth.post("/logout", status_code=204)
async def logout(
    request: LogoutRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    token_hash = hash_token(request.refresh_token)
    query = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    result = await db.execute(query)
    refresh_token_db = result.scalars().first()

    if (refresh_token_db and refresh_token_db.revoked_at is None and str(refresh_token_db.user_id) == current_user_id):
        refresh_token_db.revoked_at = datetime.now(timezone.utc)
        await db.commit()

    return None


@router_auth.post("/refresh")
async def refresh(request: RefreshRequest, db: AsyncSession = Depends(get_db)):

    payload = decode_token(request.refresh_token, TokenType.refresh)

    token_hash = hash_token(request.refresh_token)
    query = select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    result = await db.execute(query)
    refresh_token_db = result.scalars().first()

    if not refresh_token_db or not refresh_token_db.is_valid:
        raise InvalidTokenError("El refresh token es invalido o ya fue revocado.")

    # Aunque el token tenga validez, una cuenta suspendida no puede obtener nuevos access tokens.
    user_result = await db.execute(select(User).where(User.id == refresh_token_db.user_id))
    user = user_result.scalars().first()
    if not user:
        raise InvalidTokenError("El refresh token es invalido o ya fue revocado.")
    if user.status == UserStatus.suspended:
        logger.warning(f"Refresh rechazado: cuenta suspendida id={payload['sub']}")
        raise AccountSuspended()

    # El claim "bot" sale de la base y no del refresh token: asi una cuenta marcada
    # como bot despues del login lo recibe en la proxima renovacion.
    # Se lee antes del commit: despues el objeto queda expirado y leerlo haria IO.
    marked = sync_bot_flag(user)
    is_bot = user.is_bot
    if marked:
        await db.commit()
    access_token = create_access_token(payload["sub"], payload["rol"], is_bot=is_bot)

    logger.info(f"Sesion renovada: id={payload['sub']}")

    #Reutilizo el token, no lo roto hasta que no expire .
    return RefreshResponse(
        access_token=access_token,
        refresh_token=request.refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


@router_auth.post("/password/forgot", status_code=202)
async def forgot_password(
    request: ForgotPasswordRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    query = select(User).where(func.lower(User.email) == request.email.lower())
    result = await db.execute(query)
    user = result.scalars().first()

    if user:
        user_id = user.id
        user_email = user.email

        window_start = datetime.now(timezone.utc) - timedelta(minutes=settings.password_reset_window_minutes)
        count_query = select(func.count()).select_from(PasswordResetToken).where(
            PasswordResetToken.user_id == user_id,
            PasswordResetToken.created_at >= window_start,
        )
        result = await db.execute(count_query)
        requests_in_window = result.scalar_one()

        if requests_in_window >= settings.password_reset_max_requests:
            logger.warning(f"Limite de solicitudes de recuperacion de contraseña superado: user_id={user_id}")
            raise TooManyPasswordResetRequests()

        raw_token = secrets.token_urlsafe(32)
        reset_token_db = PasswordResetToken(
            user_id=user_id,
            token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=settings.password_reset_token_expire_minutes),
        )
        db.add(reset_token_db)
        await db.commit()

        link = f"{settings.frontend_base_url}/reset-password?token={raw_token}"
        background_tasks.add_task(send_password_reset_email, user_email, link)

        logger.info(f"Solicitud de recuperacion de contraseña generada: user_id={user_id}")

    return MessageResponse(
        message="Si el correo esta registrado, vas a recibir un email con instrucciones para recuperar tu contraseña."
    )


@router_auth.post("/password/reset")
async def reset_password(request: ResetPasswordRequest, db: AsyncSession = Depends(get_db)):
    token_hash = hash_token(request.token)
    query = select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
    result = await db.execute(query)
    reset_token_db = result.scalars().first()

    if not reset_token_db or not reset_token_db.is_valid:
        logger.warning("Intento de reset de contraseña con token invalido, expirado o ya usado.")
        raise PasswordResetTokenInvalid()

    query_user = select(User).where(User.id == reset_token_db.user_id)
    result = await db.execute(query_user)
    user = result.scalars().first()
    user_id = user.id

    user.password_hash = hash_password(request.new_password)
    reset_token_db.used_at = datetime.now(timezone.utc)

    revoke_query = select(RefreshToken).where(
        RefreshToken.user_id == user_id,
        RefreshToken.revoked_at.is_(None),
    )
    result = await db.execute(revoke_query)
    active_refresh_tokens = result.scalars().all()

    for refresh_token_db in active_refresh_tokens:
        refresh_token_db.revoked_at = datetime.now(timezone.utc)

    await db.commit()
    
    await revoke_user_sessions(user_id)

    logger.info(f"Contraseña actualizada exitosamente: user_id={user_id}")

    return MessageResponse(message="Tu contraseña fue actualizada correctamente.")


### Login con Google

async def _find_or_link_google_user(db: AsyncSession, subject: str, email: str) -> User | None:
    """Busca la cuenta de una identidad de Google.

    1. Si la identidad ya estaba vinculada, devuelve ese usuario.
    2. CA2: si hay una cuenta con el mismo email, vincula la identidad a esa cuenta
       (sin pedir la contraseña: Google ya verifico el email). El vinculo se commitea
       aca: con 2FA activo no se emite sesion, y sin commit se perderia. No da acceso
       por si solo, porque todo login con Google termina en complete_authentication.
    3. Si no hay nada, devuelve None: hay que crear la cuenta (CA1).
    """
    identity_query = select(User).join(FederatedIdentity).where(
        FederatedIdentity.provider == GOOGLE_PROVIDER,
        FederatedIdentity.provider_subject == subject,
    )
    user = (await db.execute(identity_query)).scalars().first()
    if user:
        return user

    query = select(User).where(func.lower(User.email) == email.lower())
    user = (await db.execute(query)).scalars().first()
    if not user:
        return None

    # Una cuenta suspendida no se vincula: se rechaza antes de tocar nada.
    if user.status == UserStatus.suspended:
        logger.warning(f"Login con Google rechazado: cuenta suspendida id={user.id}")
        raise AccountSuspended()

    user_id = user.id  # despues del commit los objetos quedan expirados
    db.add(FederatedIdentity(user_id=user_id, provider=GOOGLE_PROVIDER, provider_subject=subject, email=email))
    try:
        await db.commit()
    except IntegrityError:
        # Otro request vinculo la misma identidad entre la busqueda y el insert.
        await db.rollback()
        return (await db.execute(identity_query)).scalars().one()
    await db.refresh(user)
    logger.info(f"Identidad de Google vinculada a cuenta existente: id={user_id}")
    return user


async def _authenticate_google_user(db: AsyncSession, user: User) -> AuthSession | MfaChallengeResponse:
    """Termina un login con Google como el de contraseña: suspension y 2FA incluidos."""
    user_id = user.id
    result = await complete_authentication(db, user)
    if isinstance(result, MfaChallengeResponse):
        logger.info(f"Login con Google: se pide el segundo factor: user_id={user_id}")
    else:
        logger.info(f"Login con Google exitoso: id={user_id}")
    return result


async def _is_name_taken(db: AsyncSession, name: str) -> bool:
    result = await db.execute(select(User.id).where(func.lower(User.name) == name.lower()))
    return result.first() is not None


async def _suggest_name(db: AsyncSession, identity: GoogleIdentity) -> str:
    base = (identity.given_name or identity.name or identity.email.split("@")[0]).strip()[:32] or "usuario"
    if not await _is_name_taken(db, base):
        return base
    for _ in range(5):
        candidate = f"{base}{secrets.randbelow(9000) + 1000}"
        if not await _is_name_taken(db, candidate):
            return candidate
    return f"{base}{secrets.token_hex(3)}"


def _decode_signup_token(signup_token: str) -> dict:
    return decode_token(signup_token, TokenType.google_signup)


@router_auth.post(
    "/google",
    response_model=GoogleAuthenticated | GoogleUsernameRequired | GoogleMfaRequired,
    responses={
        401: {"model": ProblemDetail, "description": "ID token de Google invalido."},
        403: {"model": ProblemDetail, "description": "Cuenta suspendida."},
        503: {"model": ProblemDetail, "description": "No se pudo contactar a Google."},
    },
)
async def login_with_google(request: GoogleLoginRequest, db: AsyncSession = Depends(get_db)):
    """Login con Google. `status` indica el resultado: `authenticated` (la sesion),
    `username_required` (primer ingreso: falta elegir el nombre) o `mfa_required`
    (2FA activo: completar con POST /auth/login/2fa, igual que /auth/login)."""
    # La descarga de las claves de Google es bloqueante (urllib).
    identity = await run_in_threadpool(verify_google_id_token, request.id_token)

    user = await _find_or_link_google_user(db, identity.subject, identity.email)

    if user is None:
        # CA1: primer ingreso. La cuenta se crea en /auth/google/complete, cuando elige el nombre.
        logger.info("Login con Google sin cuenta previa: se pide nombre de usuario")
        return GoogleUsernameRequired(
            signup_token=create_google_signup_token(identity.subject, identity.email, identity.picture),
            email=identity.email,
            suggested_name=await _suggest_name(db, identity),
            avatar_url=identity.picture,
        )

    result = await _authenticate_google_user(db, user)
    if isinstance(result, MfaChallengeResponse):
        return GoogleMfaRequired(mfa_token=result.mfa_token, expires_in=result.expires_in)
    return GoogleAuthenticated(session=result)


@router_auth.post("/google/username-check")
async def check_google_username(request: GoogleUsernameRequest, db: AsyncSession = Depends(get_db)):
    # Exige el signup token para que no sirva como enumerador anonimo de nombres.
    _decode_signup_token(request.signup_token)
    return UsernameAvailability(name=request.name, available=not await _is_name_taken(db, request.name))


@router_auth.post(
    "/google/complete",
    status_code=201,
    response_model=AuthSession | MfaChallengeResponse,
    responses={
        401: {"model": ProblemDetail, "description": "Signup token invalido o vencido."},
        403: {"model": ProblemDetail, "description": "Cuenta suspendida."},
        409: {"model": ProblemDetail, "description": "El nombre de usuario ya esta en uso."},
    },
)
async def complete_google_signup(request: GoogleUsernameRequest, db: AsyncSession = Depends(get_db)):
    """Crea la cuenta y devuelve la sesion. Si la identidad o el email ya tienen cuenta
    se entra a esa cuenta, con las mismas respuestas que /auth/login: la sesion o, con
    2FA activo, { mfa_required, mfa_token, expires_in }."""
    payload = _decode_signup_token(request.signup_token)
    subject, email = payload["sub"], payload["email"]

    # Si entretanto la identidad o el email ya tienen cuenta (doble envio, o se
    # registro con contraseña en otra pestaña), se entra a esa cuenta.
    user = await _find_or_link_google_user(db, subject, email)
    if user is not None:
        return await _authenticate_google_user(db, user)

    if await _is_name_taken(db, request.name):
        logger.warning(f"Alta con Google con username en uso: {request.name}")
        raise UsernameAlreadyExists()

    user = User(name=request.name, email=email, password_hash=None, avatar_url=payload.get("picture"))
    db.add(user)
    try:
        await db.flush()
        db.add(FederatedIdentity(user_id=user.id, provider=GOOGLE_PROVIDER, provider_subject=subject, email=email))
        await db.flush()
    except IntegrityError:
        # Otro request creo la cuenta (mismo email o misma identidad) entre la busqueda y el insert.
        await db.rollback()
        user = await _find_or_link_google_user(db, subject, email)
        if user is None:
            # No era el email ni la identidad: otro tomo el nombre en ese instante.
            if await _is_name_taken(db, request.name):
                raise UsernameAlreadyExists()
            raise
        return await _authenticate_google_user(db, user)

    user_id = user.id
    session = await complete_authentication(db, user)
    logger.info(f"Usuario registrado con Google: id={user_id}")
    return session
