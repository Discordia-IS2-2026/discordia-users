import base64
import json
import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from fastapi.exceptions import RequestValidationError
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_current_staff_id
from app.core.exceptions import (
    AlreadySuspendedError,
    NotSuspendedError,
    SelfSuspensionError,
    TargetIsStaffError,
    UserNotFound,
)
from app.core.redis_client import revoke_user_sessions
from app.db.session import get_db
from app.models.models import RefreshToken, User, UserRole, UserStatus
from app.schemas.users import AdminUserResponse, AdminUsersPage, SuspendUserRequest

logger = logging.getLogger(__name__)

router_admin = APIRouter(prefix="/admin", tags=["Admin"])

DEFAULT_LIMIT = 50
MAX_LIMIT = 100


def _invalid_cursor() -> RequestValidationError:
    return RequestValidationError(
        [
            {
                "type": "value_error",
                "loc": ("query", "cursor"),
                "msg": "El cursor no es valido.",
            }
        ]
    )


def _encode_cursor(user: User) -> str:
    raw = json.dumps({"created_at": user.created_at.isoformat(), "id": str(user.id)})
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _decode_cursor(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        raw = json.loads(base64.urlsafe_b64decode(cursor.encode()))
        return datetime.fromisoformat(raw["created_at"]), uuid.UUID(raw["id"])
    except Exception:
        raise _invalid_cursor()


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router_admin.get("/users", response_model=AdminUsersPage)
async def list_users(
    q: str | None = Query(default=None, min_length=1, max_length=320),
    status: UserStatus | None = Query(default=None),
    limit: int = Query(default=DEFAULT_LIMIT, ge=1, le=MAX_LIMIT),
    cursor: str | None = Query(default=None),
    staff_id: str = Depends(get_current_staff_id),
    db: AsyncSession = Depends(get_db),
):
    """Listado de usuarios para staff, filtrable por email/nombre y estado.

    Orden estable por (created_at, id) descendente: el cursor es opaco y
    salta a la siguiente fila sin importar si dos usuarios compartan timestamp.
    """
    filter_conditions = []

    if q is not None:
        term = f"%{_escape_like(q)}%"
        filter_conditions.append(
            or_(User.name.ilike(term, escape="\\"), User.email.ilike(term, escape="\\"))
        )

    if status is not None:
        filter_conditions.append(User.status == status)

    # Se decodifica primero para fallar con 400 sin tocar la base.
    cursor_point = _decode_cursor(cursor) if cursor is not None else None

    # El total se calcula solo con q/status: el cursor es un corte de pagina,
    # no un criterio de busqueda.
    total = (
        await db.execute(
            select(func.count()).select_from(User).where(*filter_conditions)
        )
    ).scalar_one()

    page_conditions = list(filter_conditions)

    if cursor_point is not None:
        created_at, user_id = cursor_point
        page_conditions.append(
            or_(
                User.created_at < created_at,
                and_(User.created_at == created_at, User.id < user_id),
            )
        )

    # Se pide una fila de mas para saber si hay pagina siguiente sin COUNT extra.
    result = await db.execute(
        select(User)
        .where(*page_conditions)
        .order_by(User.created_at.desc(), User.id.desc())
        .limit(limit + 1)
    )
    users = list(result.scalars().all())

    has_more = len(users) > limit
    page = users[:limit]

    next_cursor = _encode_cursor(page[-1]) if has_more and page else None

    logger.info(f"Listado de usuarios consultado: staff_id={staff_id} total={total}")

    return AdminUsersPage(
        data=[AdminUserResponse.model_validate(user) for user in page],
        nextCursor=next_cursor,
        total=total,
    )


@router_admin.post("/users/{user_id}/suspend", response_model=AdminUserResponse)
async def suspend_user(
    user_id: uuid.UUID,
    request: SuspendUserRequest,
    staff_id: str = Depends(get_current_staff_id),
    db: AsyncSession = Depends(get_db),
):
    """Suspende una cuenta a nivel plataforma (CA1/CA2 del ticket de suspensión).

    Además de marcar la fila, revoca todos los refresh tokens activos del
    usuario y escribe la marca de revocacion en Redis: cualquier access token
    ya emitido pasa a ser invalido en la proxima request (el Gateway lo chequea
    con checkRevocation) y el refresh falla, asi la sesion activa se corta.
    """
    if user_id == uuid.UUID(staff_id):
        raise SelfSuspensionError()

    result = await db.execute(select(User).where(User.id == user_id))
    target = result.scalars().first()

    if not target:
        raise UserNotFound()
    if target.role == UserRole.staff:
        raise TargetIsStaffError()
    if target.status == UserStatus.suspended:
        raise AlreadySuspendedError()

    now = datetime.now(timezone.utc)

    target.status = UserStatus.suspended
    target.suspended_at = now
    target.suspended_by = uuid.UUID(staff_id)
    target.suspended_reason = request.reason

    result = await db.execute(
        select(RefreshToken).where(
            RefreshToken.user_id == target.id,
            RefreshToken.revoked_at.is_(None),
        )
    )
    for refresh_token_db in result.scalars().all():
        refresh_token_db.revoked_at = now

    await db.commit()
    await db.refresh(target)

    await revoke_user_sessions(str(target.id))

    logger.info(
        f"Cuenta suspendida: staff_id={staff_id} user_id={target.id} "
        f"reason={request.reason!r}"
    )

    return AdminUserResponse.model_validate(target)


@router_admin.post("/users/{user_id}/reactivate", response_model=AdminUserResponse)
async def reactivate_user(
    user_id: uuid.UUID,
    staff_id: str = Depends(get_current_staff_id),
    db: AsyncSession = Depends(get_db),
):
    """Reactiva una cuenta suspendida (CA1 del ticket de reactivación).

    Solo revierte el estado de la cuenta y limpia la trazabilidad de la
    suspensión. No toca las sesiones: los refresh tokens del usuario quedaron
    revocados al suspenderse, así que vuelve a iniciar sesión para obtener un
    par nuevo. Como el perfil público se sirve filtrando por status active, la
    cuenta vuelve a ser visible automáticamente.
    """
    result = await db.execute(select(User).where(User.id == user_id))
    target = result.scalars().first()

    if not target:
        raise UserNotFound()
    if target.status != UserStatus.suspended:
        raise NotSuspendedError()

    target.status = UserStatus.active
    target.suspended_at = None
    target.suspended_by = None
    target.suspended_reason = None

    await db.commit()
    await db.refresh(target)

    logger.info(f"Cuenta reactivada: staff_id={staff_id} user_id={target.id}")

    return AdminUserResponse.model_validate(target)
