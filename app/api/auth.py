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
from datetime  import datetime, timedelta, timezone
from app.models.models import User, RefreshToken, PasswordResetToken, UserStatus, FederatedIdentity
from app.schemas.users import CreateUserRequest, CreateUserResponse, AuthSession, LoginRequest, LogoutRequest, RefreshRequest, RefreshResponse, ForgotPasswordRequest, ResetPasswordRequest, MessageResponse, GoogleLoginRequest, GoogleAuthenticated, GoogleUsernameRequired, GoogleUsernameRequest, UsernameAvailability
from app.core.security import verify_password, hash_password, create_access_token, create_refresh_token, decode_token, TokenType, hash_token, create_google_signup_token
from app.core.google import GOOGLE_PROVIDER, GoogleIdentity, verify_google_id_token
from app.core.exceptions import  EmailAlreadyExists, UsernameAlreadyExists, InvalidCredentials, InvalidTokenError, PasswordResetTokenInvalid, TooManyPasswordResetRequests, AccountSuspended
from app.core.email import send_password_reset_email
from app.core.redis_client import revoke_user_sessions

logger = logging.getLogger(__name__)

router_auth = APIRouter(prefix="/auth", tags=["Auth"])

@router_auth.post("/register", status_code=201)
async def register(request: CreateUserRequest, db : AsyncSession = Depends(get_db)):

    query = select(User).where(or_(func.lower(User.email) == request.email.lower(), User.name == request.name))

    result = await db.execute(query)
    existiing_user = result.scalars().first()

    if existiing_user:
        if existiing_user.email.lower() == request.email.lower():
            logger.warning(f"Intento de registro con email en uso: {request.email}")
            raise EmailAlreadyExists()

        if existiing_user.name == request.name:
            logger.warning(f"Intento de registro con username en uso: {request.name}")
            raise UsernameAlreadyExists()

    hashed_password = hash_password(request.password)

    user = User(
        name=request.name,
        email=request.email,
        password_hash=hashed_password
    )
    db.add(user)
    await db.flush()

    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token(user.id, user.role)
    payload_token_refresh = decode_token(refresh_token, TokenType.refresh)


    refresh_token_db = RefreshToken(
            user_id=user.id,
            token_hash=hash_token(refresh_token),
            expires_at=datetime.fromtimestamp(payload_token_refresh["exp"], tz=timezone.utc),
        )

    db.add(refresh_token_db)

    await db.commit()
    await db.refresh(user)
    await db.refresh(refresh_token_db)


    logger.info(f"Usuario registrado exitosamente: id={user.id}")

    userCreate = CreateUserResponse.model_validate(user)


    return AuthSession(user=userCreate, access_token=access_token, refresh_token=refresh_token, expires_in=settings.access_token_expire_minutes * 60)
    
@router_auth.post("/login")
async def register(request: LoginRequest, db : AsyncSession = Depends(get_db)):   

    query = select(User).where(func.lower(User.email) == request.email.lower())
    result = await db.execute(query)
    user = result.scalars().first()

    # Una cuenta creada con Google no tiene contraseña: responde igual que una
    # contraseña incorrecta. Si quiere entrar por email, la define con "olvidé mi contraseña".
    if (not user) or (user.password_hash is None) or (not verify_password(request.password, user.password_hash)):
        logger.warning(f"Intento de login fallido para: {request.email}")
        raise InvalidCredentials()

    if user.status == UserStatus.suspended:
        logger.warning(f"Login rechazado: cuenta suspendida para {request.email}")
        raise AccountSuspended()

    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token(user.id, user.role)
    payload_token_refresh = decode_token(refresh_token, TokenType.refresh)

    refresh_token_db = RefreshToken(
        user_id=user.id,
        token_hash=hash_token(refresh_token),
        expires_at=datetime.fromtimestamp(payload_token_refresh["exp"], tz=timezone.utc),
    )

    db.add(refresh_token_db)
    await db.commit()
    await db.refresh(user)
    await db.refresh(refresh_token_db)

    logger.info(f"Login exitoso: id={user.id}")
    userResponse = CreateUserResponse.model_validate(user)

    return AuthSession(
        user=userResponse,
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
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

    access_token = create_access_token(payload["sub"], payload["rol"])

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

async def _create_session(db: AsyncSession, user: User) -> AuthSession:
    """Emite access + refresh token igual que /auth/login y hace commit."""
    access_token = create_access_token(user.id, user.role)
    refresh_token = create_refresh_token(user.id, user.role)
    payload_token_refresh = decode_token(refresh_token, TokenType.refresh)

    db.add(RefreshToken(
        user_id=user.id,
        token_hash=hash_token(refresh_token),
        expires_at=datetime.fromtimestamp(payload_token_refresh["exp"], tz=timezone.utc),
    ))
    await db.commit()
    await db.refresh(user)

    return AuthSession(
        user=CreateUserResponse.model_validate(user),
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


async def _find_or_link_google_user(db: AsyncSession, subject: str, email: str) -> User | None:
    """Busca la cuenta de una identidad de Google.

    1. Si la identidad ya estaba vinculada, devuelve ese usuario.
    2. CA2: si hay una cuenta con el mismo email, vincula la identidad a esa cuenta
       (sin pedir la contraseña: Google ya verifico el email).
    3. Si no hay nada, devuelve None: hay que crear la cuenta (CA1).
    """
    query = select(User).join(FederatedIdentity).where(
        FederatedIdentity.provider == GOOGLE_PROVIDER,
        FederatedIdentity.provider_subject == subject,
    )
    user = (await db.execute(query)).scalars().first()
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

    db.add(FederatedIdentity(user_id=user.id, provider=GOOGLE_PROVIDER, provider_subject=subject, email=email))
    await db.flush()
    logger.info(f"Identidad de Google vinculada a cuenta existente: id={user.id}")
    return user


async def _is_name_taken(db: AsyncSession, name: str) -> bool:
    result = await db.execute(select(User.id).where(User.name == name))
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


@router_auth.post("/google", response_model=GoogleAuthenticated | GoogleUsernameRequired)
async def login_with_google(request: GoogleLoginRequest, db: AsyncSession = Depends(get_db)):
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

    if user.status == UserStatus.suspended:
        logger.warning(f"Login con Google rechazado: cuenta suspendida id={user.id}")
        raise AccountSuspended()

    session = await _create_session(db, user)
    logger.info(f"Login con Google exitoso: id={user.id}")
    return GoogleAuthenticated(session=session)


@router_auth.post("/google/username-check")
async def check_google_username(request: GoogleUsernameRequest, db: AsyncSession = Depends(get_db)):
    # Exige el signup token para que no sirva como enumerador anonimo de nombres.
    _decode_signup_token(request.signup_token)
    return UsernameAvailability(name=request.name, available=not await _is_name_taken(db, request.name))


@router_auth.post("/google/complete", status_code=201)
async def complete_google_signup(request: GoogleUsernameRequest, db: AsyncSession = Depends(get_db)):
    payload = _decode_signup_token(request.signup_token)
    subject, email = payload["sub"], payload["email"]

    # Si entretanto la identidad o el email ya tienen cuenta (doble envio, o se
    # registro con contraseña en otra pestaña), se entra a esa cuenta.
    user = await _find_or_link_google_user(db, subject, email)
    if user is not None:
        if user.status == UserStatus.suspended:
            raise AccountSuspended()
        return await _create_session(db, user)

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
            raise
        return await _create_session(db, user)

    session = await _create_session(db, user)
    logger.info(f"Usuario registrado con Google: id={user.id}")
    return session
