"""API de amigos (US Amigos).

Endpoints, todos del usuario autenticado:

    GET    /users/me/friends                         amigos + solicitudes entrantes y salientes
    GET    /users/me/friends/{user_id}               relacion con un usuario (para el boton del perfil)
    POST   /users/me/friends/requests                mandar solicitud (por username o user_id)
    POST   /users/me/friends/requests/{id}/accept    aceptar una solicitud entrante
    DELETE /users/me/friends/{user_id}               rechazar, cancelar o eliminar amigo

Modelo: una fila de `friendships` por par (ver app/models/models.py). Cada
cambio encola un evento en el outbox en la misma transaccion; el relay lo
publica en RabbitMQ y discordia-notifications se lo avisa al otro usuario por
socket. Los eventos son avisos: el cliente vuelve a pedir GET /users/me/friends.

Concurrencia: toda operacion sobre un par toma la fila con SELECT ... FOR UPDATE
(o la crea con INSERT ... ON CONFLICT DO NOTHING). Dos solicitudes cruzadas
(A->B y B->A al mismo tiempo) terminan en una amistad aceptada, no en dos filas.
"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.dependencies import get_current_user_id
from app.core.direct_blocks import is_blocked_either_way
from app.core.events import enqueue_event
from app.core.exceptions import FriendshipError
from app.db.session import get_db
from app.models.models import Friendship, FriendshipStatus, User, UserStatus
from app.schemas.friends import (
    FriendEntry,
    FriendRequestCreate,
    FriendRequestResult,
    FriendsResponse,
    RelationshipResponse,
)
from app.schemas.users import PublicUserResponse

logger = logging.getLogger(__name__)

router_friends = APIRouter(prefix="/users/me/friends", tags=["Friends"])

# Limite de solicitudes salientes sin responder: frena el spam de solicitudes.
MAX_PENDING_OUTGOING = 100

# Tipos de evento (routing keys en el exchange discordia.users).
FRIEND_REQUEST_CREATED = "friend.request.created"
FRIEND_REQUEST_ACCEPTED = "friend.request.accepted"
FRIEND_REMOVED = "friend.removed"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _not_found() -> FriendshipError:
    # Mismo error para "no existe" y "esta suspendido": no se expone el estado de la cuenta.
    return FriendshipError(404, "user_not_found", "No encontramos a ese usuario.")


async def _active_user(db: AsyncSession, *, user_id: uuid.UUID | None = None, username: str | None = None) -> User:
    query = select(User).where(User.status == UserStatus.active)
    if user_id is not None:
        query = query.where(User.id == user_id)
    else:
        # Nombre exacto sin distinguir mayusculas: usa el indice ux_users_name_lower.
        query = query.where(func.lower(User.name) == username.lower())
    user = (await db.execute(query)).scalars().first()
    if user is None:
        raise _not_found()
    return user


async def _locked_pair(db: AsyncSession, me: uuid.UUID, other: uuid.UUID) -> Friendship | None:
    """La fila del par, bloqueada hasta el commit (o None si no hay relacion)."""
    low, high = Friendship.pair(me, other)
    return (
        await db.execute(
            select(Friendship)
            .where(Friendship.user_low_id == low, Friendship.user_high_id == high)
            .with_for_update()
        )
    ).scalar_one_or_none()


def _relationship(row: Friendship | None, me: uuid.UUID) -> str:
    if row is None:
        return "none"
    if row.status == FriendshipStatus.accepted:
        return "friends"
    return "outgoing" if row.requester_id == me else "incoming"


async def _ensure_not_blocked(authorization: str, other: uuid.UUID) -> None:
    if await is_blocked_either_way(authorization, other):
        # No se dice quien bloqueo a quien.
        raise FriendshipError(
            403, "friend_request_blocked", "No podés enviarle una solicitud de amistad a este usuario."
        )


@router_friends.get("", response_model=FriendsResponse)
async def list_friends(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Amigos y solicitudes pendientes en una sola respuesta, ordenados por nombre.

    Las cuentas suspendidas no aparecen (como en GET /users?ids=), pero la fila
    se conserva: si la cuenta se reactiva, la amistad vuelve.
    """
    me = uuid.UUID(current_user_id)
    other_id = func.coalesce(
        func.nullif(Friendship.user_low_id, me), Friendship.user_high_id
    )
    rows = (
        await db.execute(
            select(Friendship, User)
            .join(User, User.id == other_id)
            .where(
                or_(Friendship.user_low_id == me, Friendship.user_high_id == me),
                User.status == UserStatus.active,
            )
            .order_by(func.lower(User.name))
        )
    ).all()

    result = FriendsResponse(friends=[], incoming=[], outgoing=[])
    for friendship, user in rows:
        relation = _relationship(friendship, me)
        since = friendship.accepted_at if relation == "friends" else friendship.created_at
        entry = FriendEntry(user=PublicUserResponse.model_validate(user), since=since or friendship.created_at)
        getattr(result, relation).append(entry)
    return result


@router_friends.get("/{user_id}", response_model=RelationshipResponse)
async def get_relationship(
    user_id: uuid.UUID,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Relacion con un usuario: decide que boton mostrar en su perfil."""
    me = uuid.UUID(current_user_id)
    low, high = Friendship.pair(me, user_id)
    row = (
        await db.execute(
            select(Friendship).where(Friendship.user_low_id == low, Friendship.user_high_id == high)
        )
    ).scalar_one_or_none()
    return RelationshipResponse(user_id=user_id, status=_relationship(row, me) if user_id != me else "none")


@router_friends.post(
    "/requests",
    response_model=FriendRequestResult,
    status_code=status.HTTP_201_CREATED,
)
async def send_friend_request(
    request: FriendRequestCreate,
    response: Response,
    authorization: str | None = Header(default=None),
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Manda una solicitud. Respuestas:

    - 201 outgoing: solicitud nueva (evento friend.request.created).
    - 200 outgoing: ya estaba enviada (idempotente, sin evento).
    - 200 friends: el otro ya me habia mandado una: se acepta (friend.request.accepted).
    - 400 cannot_friend_self / cannot_friend_bot, 404 user_not_found,
      403 friend_request_blocked, 409 already_friends, 429 too_many_pending_requests,
      503 block_check_unavailable.
    """
    me = uuid.UUID(current_user_id)
    target = await _active_user(db, user_id=request.user_id, username=request.username)
    if target.id == me:
        raise FriendshipError(400, "cannot_friend_self", "No podés agregarte a vos mismo.")
    if target.is_bot:
        raise FriendshipError(400, "cannot_friend_bot", "No podés agregar a un bot como amigo.")
    # Se copian antes de cualquier commit/rollback: despues el objeto expira.
    target_id = target.id
    target_profile = PublicUserResponse.model_validate(target)
    # Antes de tomar el lock: la consulta a messaging es por red y no debe frenar la fila.
    await _ensure_not_blocked(authorization or "", target_id)

    low, high = Friendship.pair(me, target_id)
    now = _now()
    inserted = (
        await db.execute(
            insert(Friendship)
            .values(
                user_low_id=low,
                user_high_id=high,
                requester_id=me,
                status=FriendshipStatus.pending,
                created_at=now,
            )
            .on_conflict_do_nothing(index_elements=["user_low_id", "user_high_id"])
            .returning(Friendship.user_low_id)
        )
    ).first()

    if inserted is not None:
        # Fila nueva: recien ahora se cuenta el limite (la fila propia ya esta incluida).
        pending = (
            await db.execute(
                select(func.count())
                .select_from(Friendship)
                .where(Friendship.requester_id == me, Friendship.status == FriendshipStatus.pending)
            )
        ).scalar_one()
        if pending > MAX_PENDING_OUTGOING:
            await db.rollback()
            raise FriendshipError(
                429,
                "too_many_pending_requests",
                f"Tenés {MAX_PENDING_OUTGOING} solicitudes sin responder. Esperá a que respondan o cancelá alguna.",
            )
        enqueue_event(
            db,
            FRIEND_REQUEST_CREATED,
            {"requesterId": str(me), "addresseeId": str(target_id), "createdAt": _iso(now)},
        )
        await db.commit()
        logger.info("friend_request_created requester=%s addressee=%s", me, target_id)
        return FriendRequestResult(user=target_profile, status="outgoing")

    # Ya habia una fila: la tomamos con lock para decidir sin carreras.
    row = await _locked_pair(db, me, target_id)
    if row is None:  # pragma: no cover - la borraron entre el INSERT y el SELECT
        await db.rollback()
        raise FriendshipError(409, "friendship_changed", "La relación cambió mientras tanto. Probá de nuevo.")

    relation = _relationship(row, me)
    if relation == "friends":
        await db.rollback()
        raise FriendshipError(409, "already_friends", "Ya son amigos.")
    if relation == "outgoing":
        await db.rollback()
        response.status_code = status.HTTP_200_OK
        return FriendRequestResult(user=target_profile, status="outgoing")

    # incoming: el otro ya me la habia mandado. Mandarle una equivale a aceptar.
    await _accept(db, row, me, now)
    response.status_code = status.HTTP_200_OK
    return FriendRequestResult(user=target_profile, status="friends")


async def _accept(db: AsyncSession, row: Friendship, me: uuid.UUID, now: datetime) -> None:
    row.status = FriendshipStatus.accepted
    row.accepted_at = now
    requester = row.requester_id
    enqueue_event(
        db,
        FRIEND_REQUEST_ACCEPTED,
        {"requesterId": str(requester), "addresseeId": str(me), "acceptedAt": _iso(now)},
    )
    await db.commit()
    logger.info("friend_request_accepted requester=%s addressee=%s", requester, me)


@router_friends.post("/requests/{user_id}/accept", response_model=FriendRequestResult)
async def accept_friend_request(
    user_id: uuid.UUID,
    authorization: str | None = Header(default=None),
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Acepta la solicitud que me mando user_id. Si ya son amigos responde 200 igual
    (idempotente, sin evento). Sin solicitud entrante: 404 friend_request_not_found."""
    me = uuid.UUID(current_user_id)
    if user_id == me:
        raise FriendshipError(404, "friend_request_not_found", "No hay una solicitud de ese usuario.")
    requester = await _active_user(db, user_id=user_id)
    profile = PublicUserResponse.model_validate(requester)
    await _ensure_not_blocked(authorization or "", user_id)

    row = await _locked_pair(db, me, user_id)
    relation = _relationship(row, me)
    if relation == "friends":
        await db.rollback()
        return FriendRequestResult(user=profile, status="friends")
    if relation != "incoming":
        await db.rollback()
        raise FriendshipError(404, "friend_request_not_found", "No hay una solicitud de ese usuario.")

    await _accept(db, row, me, _now())
    return FriendRequestResult(user=profile, status="friends")


@router_friends.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_friendship(
    user_id: uuid.UUID,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Borra la relacion, sea cual sea: rechazar (incoming), cancelar (outgoing) o
    eliminar amigo (friends). Sin relacion responde 204 igual (idempotente).

    No consulta bloqueos: es lo que llama el cliente justo despues de bloquear a
    alguien, para que la amistad no sobreviva al bloqueo.
    """
    me = uuid.UUID(current_user_id)
    row = await _locked_pair(db, me, user_id)
    if row is None:
        await db.rollback()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    relation = _relationship(row, me)
    reason = {"friends": "removed", "outgoing": "cancelled", "incoming": "declined"}[relation]
    await db.delete(row)
    enqueue_event(
        db,
        FRIEND_REMOVED,
        {"userId": str(me), "otherUserId": str(user_id), "reason": reason, "removedAt": _iso(_now())},
    )
    await db.commit()
    logger.info("friendship_removed user=%s other=%s reason=%s", me, user_id, reason)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
