from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_, func
from app.db.session import get_db
from app.core.config import settings
from app.core.dependencies import get_current_user_id
import logging
from datetime  import datetime, timezone
from app.models.models import User, RefreshToken
from app.schemas.users import CreateUserRequest, CreateUserResponse, AuthSession, LoginRequest, LogoutRequest, RefreshRequest, RefreshResponse
from app.core.security import verify_password, hash_password, create_access_token, create_refresh_token, decode_token, TokenType, hash_token
from app.core.exceptions import  EmailAlreadyExists, UsernameAlreadyExists, InvalidCredentials, InvalidTokenError

logger = logging.getLogger("__name__")

router_auth = APIRouter(prefix="/auth", tags=["Auth"])

@router_auth.post("/register")
async def register(request: CreateUserRequest, db : AsyncSession = Depends(get_db)):

    query = select(User).where(or_(func.lower(User.email) == request.email.lower(), User.name == request.name))

    result = await db.execute(query)
    existiing_user = result.scalars().first()

    if existiing_user:
        if existiing_user.email == request.email:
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

    access_token = create_access_token(payload["sub"], payload["rol"])

    logger.info(f"Sesion renovada: id={payload['sub']}")

    #Reutilizo el token, no lo roto hasta que no expire .
    return RefreshResponse(
        access_token=access_token,
        refresh_token=request.refresh_token, 
        expires_in=settings.access_token_expire_minutes * 60,
    )