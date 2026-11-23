"""Links de invitacion de amistad (US Amigos: link de invitacion).

Endpoints:

    POST   /users/me/friends/invites                mi link activo (lo crea si no hay)
    DELETE /users/me/friends/invites                revoca todos mis links
    GET    /users/friend-invites/{code}             de quien es el link (vista previa)
    POST   /users/friend-invites/{code}/accept      aceptar: quedan amigos al instante

Por que un link y no solo el nombre: sirve para invitar a alguien que todavia
no te conoce el nombre exacto (o que todavia no tiene cuenta: el login lo
devuelve al link). Quien crea el link da su consentimiento de antemano, por eso
aceptarlo no deja una solicitud pendiente sino una amistad aceptada.

Reglas, como en Discord: el link vence a los 7 dias (INVITE_TTL), lo puede usar
cualquier cantidad de personas y se puede revocar. Un link vencido, revocado o
de una cuenta suspendida responde 404 friend_invite_not_found, sin decir cual
de las tres cosas paso. Los bloqueos valen igual que en las solicitudes.

No hace falta un evento nuevo: aceptar encola el mismo friend.request.accepted
que aceptar una solicitud, y notifications ya se lo avisa a los dos por socket.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Header, Response, status
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.friends import (
    FRIEND_REQUEST_ACCEPTED,
    _ensure_not_blocked,
    _iso,
    _locked_pair,
    _now,
    _relationship,
)
from app.core.dependencies import get_current_user_id
from app.core.events import enqueue_event
from app.core.exceptions import FriendshipError
from app.db.session import get_db
from app.models.models import FriendInvite, Friendship, FriendshipStatus, User, UserStatus
from app.schemas.friends import FriendInvitePreview, FriendInviteResponse, FriendRequestResult
from app.schemas.users import PublicUserResponse

logger = logging.getLogger(__name__)

# Dos routers: crear/revocar son "mis" links; ver/aceptar son los de otro.
router_my_friend_invites = APIRouter(prefix="/users/me/friends/invites", tags=["Friends"])
router_friend_invites = APIRouter(prefix="/users/friend-invites", tags=["Friends"])

INVITE_TTL = timedelta(days=7)
# Si mi link activo vence en menos de esto, POST crea uno nuevo en vez de
# devolverlo: no tiene sentido compartir un link que vence en un rato.
REUSE_MIN_REMAINING = timedelta(days=1)
# Largo maximo de un codigo valido (los generados tienen 22 caracteres).
MAX_CODE_LENGTH = 64


def _invite_not_found() -> FriendshipError:
    return FriendshipError(
        404, "friend_invite_not_found", "Este link de invitación no es válido, venció o fue revocado."
    )


async def _active_invite(db: AsyncSession, code: str) -> tuple[FriendInvite, User]:
    """El link activo y su dueño (activo). Cualquier otro caso: 404."""
    if not code or len(code) > MAX_CODE_LENGTH:
        raise _invite_not_found()
    row = (
        await db.execute(
            select(FriendInvite, User)
            .join(User, User.id == FriendInvite.inviter_id)
            .where(FriendInvite.code == code, User.status == UserStatus.active)
        )
    ).first()
    if row is None or not row[0].is_active(_now()):
        raise _invite_not_found()
    return row[0], row[1]


@router_my_friend_invites.post("", response_model=FriendInviteResponse)
async def get_or_create_my_invite(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Devuelve mi link activo, o crea uno si no tengo (o si vence en menos de un dia).

    Es POST porque puede crear. Volver a llamarlo da el mismo link: el boton
    "Invitar con link" se puede apretar las veces que sea.
    """
    me = uuid.UUID(current_user_id)
    user = await db.get(User, me)
    if user is None or user.is_bot:
        raise FriendshipError(400, "cannot_friend_bot", "Una cuenta bot no puede tener amigos.")

    now = _now()
    current = (
        await db.execute(
            select(FriendInvite)
            .where(
                FriendInvite.inviter_id == me,
                FriendInvite.revoked_at.is_(None),
                FriendInvite.expires_at > now + REUSE_MIN_REMAINING,
            )
            .order_by(FriendInvite.expires_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if current is not None:
        return FriendInviteResponse(code=current.code, expires_at=current.expires_at)

    # Los valores se arman antes del commit: despues el objeto expira.
    created = FriendInviteResponse(code=secrets.token_urlsafe(16), expires_at=now + INVITE_TTL)
    db.add(FriendInvite(code=created.code, inviter_id=me, created_at=now, expires_at=created.expires_at))
    await db.commit()
    logger.info("friend_invite_created inviter=%s", me)
    return created


@router_my_friend_invites.delete("", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_my_invites(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Revoca todos mis links activos (por si se compartio donde no debia).
    El proximo POST crea uno nuevo. Idempotente."""
    me = uuid.UUID(current_user_id)
    await db.execute(
        update(FriendInvite)
        .where(FriendInvite.inviter_id == me, FriendInvite.revoked_at.is_(None))
        .values(revoked_at=_now())
    )
    await db.commit()
    logger.info("friend_invites_revoked inviter=%s", me)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router_friend_invites.get("/{code}", response_model=FriendInvitePreview)
async def preview_invite(
    code: str,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Vista previa del link: quien invita y la relacion que ya tengo con esa persona.
    Requiere sesion, como la vista previa de invitaciones a servidores."""
    me = uuid.UUID(current_user_id)
    invite, inviter = await _active_invite(db, code)
    if inviter.id == me:
        relation = "self"
    else:
        low, high = Friendship.pair(me, inviter.id)
        row = (
            await db.execute(
                select(Friendship).where(Friendship.user_low_id == low, Friendship.user_high_id == high)
            )
        ).scalar_one_or_none()
        relation = _relationship(row, me)
    return FriendInvitePreview(
        inviter=PublicUserResponse.model_validate(inviter), expires_at=invite.expires_at, status=relation
    )


@router_friend_invites.post("/{code}/accept", response_model=FriendRequestResult)
async def accept_invite(
    code: str,
    authorization: str | None = Header(default=None),
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    """Acepta el link: quedan amigos. Respuestas:

    - 200 friends: amistad nueva, o una solicitud pendiente (en cualquier
      sentido) que pasa a aceptada; ambas con evento friend.request.accepted.
      Si ya eran amigos, 200 igual (idempotente, sin evento).
    - 400 cannot_friend_self (mi propio link) / cannot_friend_bot,
      404 friend_invite_not_found, 403 friend_request_blocked,
      503 block_check_unavailable.
    """
    me = uuid.UUID(current_user_id)
    invite, inviter = await _active_invite(db, code)
    inviter_id = inviter.id
    if inviter_id == me:
        raise FriendshipError(400, "cannot_friend_self", "Este es tu propio link de invitación.")
    acceptor = await db.get(User, me)
    if acceptor is None or acceptor.is_bot:
        raise FriendshipError(400, "cannot_friend_bot", "Una cuenta bot no puede tener amigos.")
    # Se copian antes de cualquier commit/rollback: despues los objetos expiran.
    profile = PublicUserResponse.model_validate(inviter)
    invite_code = invite.code
    # Antes de tomar locks: la consulta a messaging es por red.
    await _ensure_not_blocked(authorization or "", inviter_id)

    low, high = Friendship.pair(me, inviter_id)
    now = _now()
    inserted = (
        await db.execute(
            insert(Friendship)
            .values(
                user_low_id=low,
                user_high_id=high,
                # requester = quien invito: fue el que pidio la amistad, con el link.
                requester_id=inviter_id,
                status=FriendshipStatus.accepted,
                created_at=now,
                accepted_at=now,
            )
            .on_conflict_do_nothing(index_elements=["user_low_id", "user_high_id"])
            .returning(Friendship.user_low_id)
        )
    ).first()

    if inserted is None:
        row = await _locked_pair(db, me, inviter_id)
        if row is not None and row.status == FriendshipStatus.accepted:
            await db.rollback()
            return FriendRequestResult(user=profile, status="friends")
        if row is None:  # pragma: no cover - la borraron entre el INSERT y el SELECT
            await db.rollback()
            raise FriendshipError(409, "friendship_changed", "La relación cambió mientras tanto. Probá de nuevo.")
        # Habia una solicitud pendiente (de cualquiera de los dos): el link la acepta.
        row.status = FriendshipStatus.accepted
        row.accepted_at = now

    await db.execute(
        update(FriendInvite).where(FriendInvite.code == invite_code).values(uses=FriendInvite.uses + 1)
    )
    enqueue_event(
        db,
        FRIEND_REQUEST_ACCEPTED,
        {"requesterId": str(inviter_id), "addresseeId": str(me), "acceptedAt": _iso(now)},
    )
    await db.commit()
    logger.info("friend_invite_accepted inviter=%s acceptor=%s", inviter_id, me)
    return FriendRequestResult(user=profile, status="friends")
