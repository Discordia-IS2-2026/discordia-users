import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.exceptions import RequestValidationError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError

from app.db.session import get_db
from app.core.dependencies import get_current_user_id
from app.models.models import TwoFactorStatus, User, UserStatus, UserTwoFactor
from app.schemas.users import (
    AppearanceResponse,
    SoundsResponse,
    UserProfileResponse,
    UpdateAppearanceRequest,
    UpdateSoundsRequest,
    UpdateUserRequest,
    PublicUserResponse,
    PublicUserProfileResponse,
)
from app.core.exceptions import ProfileUnavailable, UserNotFound, UsernameAlreadyExists

router_users = APIRouter(prefix="/users", tags=["Users"])


async def _own_profile(db: AsyncSession, user: User) -> UserProfileResponse:
    """Perfil propio: los datos del usuario, el estado de su 2FA y si tiene contraseña."""
    status = (
        await db.execute(
            select(UserTwoFactor.status).where(UserTwoFactor.user_id == user.id)
        )
    ).scalar_one_or_none()
    return UserProfileResponse.model_validate(user).model_copy(
        update={
            "two_factor_enabled": status == TwoFactorStatus.active,
            "has_password": user.password_hash is not None,
            "appearance": _appearance(user),
            "sounds": _sounds(user),
        }
    )


def _appearance(user: User) -> AppearanceResponse:
    return AppearanceResponse(
        theme=user.theme,
        custom_accent=user.custom_theme_accent,
        custom_background=user.custom_theme_background,
    )

def _sounds(user: User) -> SoundsResponse:
    return SoundsResponse(
        call_ringtone=user.call_ringtone,
        call_ringtone_start=user.call_ringtone_start,
        message_sound=user.message_sound,
    )


MAX_IDS_PER_REQUEST = 100


def _invalid_ids(msg: str) -> RequestValidationError:
    return RequestValidationError([{"type": "value_error", "loc": ("query", "ids"), "msg": msg}])


def _parse_ids(raw_ids: str) -> list[uuid.UUID]:
    parts = [part.strip() for part in raw_ids.split(",") if part.strip()]
    if not parts:
        raise _invalid_ids("El parametro 'ids' no puede estar vacio.")

    try:
        # dict.fromkeys deduplica preservando el orden
        ids = list(dict.fromkeys(uuid.UUID(part) for part in parts))
    except ValueError:
        raise _invalid_ids("El parametro 'ids' debe ser una lista de UUIDs separados por coma.")

    if len(ids) > MAX_IDS_PER_REQUEST:
        raise _invalid_ids(f"Se pueden pedir como maximo {MAX_IDS_PER_REQUEST} usuarios por request.")

    return ids


@router_users.get("", response_model=list[PublicUserResponse])
async def get_users_by_ids(
    ids: str = Query(..., description="UUIDs separados por coma"),
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Perfiles publicos (id, nombre, avatar) de varios usuarios.

    Los ids inexistentes o de cuentas suspendidas se omiten de la respuesta en
    lugar de devolver 404, asi el cliente puede resolver autores de mensajes
    en una sola llamada.
    """
    user_ids = _parse_ids(ids)

    result = await db.execute(
        select(User).where(
            User.id.in_(user_ids),
            User.status == UserStatus.active,
        )
    )
    users = result.scalars().all()

    return [PublicUserResponse.model_validate(user) for user in users]


@router_users.get("/me", response_model=UserProfileResponse)
async def get_me(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    query = select(User).where(User.id == current_user_id)
    result = await db.execute(query)
    user = result.scalars().first()

    if not user:
        raise UserNotFound()

    return await _own_profile(db, user)


@router_users.put("/me", response_model=UserProfileResponse)
async def update_me(
    request: UpdateUserRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    query = select(User).where(User.id == current_user_id)
    result = await db.execute(query)
    user = result.scalars().first()

    if not user:
        raise UserNotFound()

    # Cambiar el nombre a uno que ya usa otra cuenta (sin distinguir mayusculas)
    # da 409. Cambiar solo las mayusculas del propio nombre esta permitido.
    if request.name.lower() != user.name.lower():
        taken = (
            await db.execute(
                select(User.id).where(func.lower(User.name) == request.name.lower(), User.id != user.id)
            )
        ).first()
        if taken:
            raise UsernameAlreadyExists()

    user.name = request.name
    user.bio = request.bio
    user.avatar_url = request.avatar_url
    # None o texto vacio elimina el estado personalizado (CA3).
    user.custom_status = request.custom_status
    user.custom_status_emoji = request.custom_status_emoji

    try:
        await db.commit()
    except IntegrityError:
        # Otro request tomo el mismo nombre entre la verificacion y el commit.
        await db.rollback()
        raise UsernameAlreadyExists()
    await db.refresh(user)

    return await _own_profile(db, user)


@router_users.put("/me/appearance", response_model=AppearanceResponse)
async def update_my_appearance(
    request: UpdateAppearanceRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Cambia el tema del cliente. Separado de PUT /users/me para que editar el
    perfil (que reemplaza todos sus campos) no pise el tema elegido."""
    query = select(User).where(User.id == current_user_id)
    user = (await db.execute(query)).scalars().first()

    if not user:
        raise UserNotFound()

    user.theme = request.theme
    # Los colores se guardan si vienen; pasar a un tema predefinido sin mandarlos
    # conserva el ultimo tema personalizado.
    if request.custom_accent is not None:
        user.custom_theme_accent = request.custom_accent.lower()
    if request.custom_background is not None:
        user.custom_theme_background = request.custom_background.lower()

    await db.commit()
    await db.refresh(user)

    return _appearance(user)


@router_users.put("/me/sounds", response_model=SoundsResponse)
async def update_my_sounds(
    request: UpdateSoundsRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Cambia el tono de llamada y el sonido de mensaje. Separado de PUT /users/me
    (igual que el tema) para que editar el perfil no pise los sonidos elegidos."""
    query = select(User).where(User.id == current_user_id)
    user = (await db.execute(query)).scalars().first()

    if not user:
        raise UserNotFound()

    user.call_ringtone = request.call_ringtone
    user.call_ringtone_start = request.call_ringtone_start
    user.message_sound = request.message_sound

    await db.commit()
    await db.refresh(user)

    return _sounds(user)


@router_users.get("/{user_id}", response_model=PublicUserProfileResponse)
async def get_public_profile(
    user_id: uuid.UUID,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Perfil publico de otro usuario (CA1).

    Devuelve unicamente nombre, foto, descripcion y estado personalizado: nunca
    email ni mensajes directos (CA2). Las cuentas inexistentes o no disponibles,
    incluidas las suspendidas, responden 404 para no exponer datos privados ni
    el estado interno de la cuenta (CA3).
    """
    result = await db.execute(
        select(User).where(
            User.id == user_id,
            User.status == UserStatus.active,
        )
    )
    user = result.scalars().first()

    if not user:
        raise ProfileUnavailable()

    return PublicUserProfileResponse.model_validate(user)
