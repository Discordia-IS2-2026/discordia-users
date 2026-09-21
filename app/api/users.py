from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.db.session import get_db
from app.core.dependencies import get_current_user_id
from app.models.models import User
from app.schemas.users import UserProfileResponse, UpdateUserRequest
from app.core.exceptions import UserNotFound

router_users = APIRouter(prefix="/users", tags=["Users"])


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

    return UserProfileResponse.model_validate(user)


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

    user.name = request.name
    user.bio = request.bio
    user.avatar_url = request.avatar_url

    await db.commit()
    await db.refresh(user)

    return UserProfileResponse.model_validate(user)
