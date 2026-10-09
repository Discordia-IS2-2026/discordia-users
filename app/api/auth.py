from fastapi import APIRouter, Depends, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, func
from app.db.session import get_db
from app.core.config import settings
from app.core.dependencies import get_current_user_id
import logging
import secrets
from datetime  import datetime, timedelta, timezone
from app.models.models import User, RefreshToken, PasswordResetToken, UserStatus
from app.schemas.users import CreateUserRequest, CreateUserResponse, AuthSession, LoginRequest, LogoutRequest, RefreshRequest, RefreshResponse, ForgotPasswordRequest, ResetPasswordRequest, MessageResponse
from app.core.security import verify_password, hash_password, create_access_token, create_refresh_token, decode_token, TokenType, hash_token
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

    if (not user) or (not verify_password(request.password, user.password_hash)):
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