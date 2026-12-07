"""US Amigos, link de invitacion: crear, revocar, vista previa y aceptar."""

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, update

from app.api import friend_invites as invites_api
from app.api import friends as friends_api
from app.models.models import FriendInvite, Friendship, FriendshipStatus, OutboxEvent, User, UserStatus

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201, response.text
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


def _id(session):
    return session["user"]["id"]


async def _events(db_session):
    rows = (await db_session.execute(select(OutboxEvent).order_by(OutboxEvent.created_at))).scalars().all()
    return [(row.type, row.payload) for row in rows]


async def _my_invite(client, session):
    response = await client.post("/users/me/friends/invites", headers=_auth(session))
    assert response.status_code == 200, response.text
    return response.json()


async def _accept(client, session, code):
    return await client.post(f"/users/friend-invites/{code}/accept", headers=_auth(session))


async def _preview(client, session, code):
    return await client.get(f"/users/friend-invites/{code}", headers=_auth(session))


async def _friendship(db_session):
    return (await db_session.execute(select(Friendship))).scalars().all()


@pytest.fixture
async def pair(client):
    ana = await _register(client, "Ana", "invites_ana@test.com")
    beto = await _register(client, "Beto", "invites_beto@test.com")
    return ana, beto


class TestCreateAndRevoke:
    async def test_requires_authentication(self, client):
        assert (await client.post("/users/me/friends/invites")).status_code == 401
        assert (await client.get("/users/friend-invites/abc")).status_code == 401

    async def test_creates_a_7_day_link_and_reuses_it(self, client, pair):
        ana, _ = pair
        first = await _my_invite(client, ana)
        second = await _my_invite(client, ana)

        assert first["code"] == second["code"]
        assert len(first["code"]) >= 20
        expires = datetime.fromisoformat(first["expires_at"])
        remaining = expires - datetime.now(timezone.utc)
        assert timedelta(days=6, hours=23) < remaining <= timedelta(days=7)

    async def test_link_about_to_expire_is_replaced(self, client, db_session, pair):
        ana, _ = pair
        old = await _my_invite(client, ana)
        await db_session.execute(
            update(FriendInvite)
            .where(FriendInvite.code == old["code"])
            .values(expires_at=datetime.now(timezone.utc) + timedelta(hours=2))
        )
        await db_session.commit()

        new = await _my_invite(client, ana)
        assert new["code"] != old["code"]

    async def test_revoke_invalidates_and_next_post_creates_another(self, client, pair):
        ana, beto = pair
        old = await _my_invite(client, ana)

        response = await client.delete("/users/me/friends/invites", headers=_auth(ana))
        assert response.status_code == 204
        assert (await _preview(client, beto, old["code"])).status_code == 404
        assert (await _accept(client, beto, old["code"])).json()["code"] == "friend_invite_not_found"
        assert (await _my_invite(client, ana))["code"] != old["code"]
        # Idempotente.
        assert (await client.delete("/users/me/friends/invites", headers=_auth(ana))).status_code == 204

    async def test_revoke_does_not_hit_delete_friend_route(self, client, pair):
        # DELETE /users/me/friends/invites no debe caer en /{user_id} (422).
        ana, _ = pair
        assert (await client.delete("/users/me/friends/invites", headers=_auth(ana))).status_code == 204

    async def test_bot_cannot_create(self, client, db_session, pair):
        ana, _ = pair
        await db_session.execute(update(User).where(User.id == uuid.UUID(_id(ana))).values(is_bot=True))
        await db_session.commit()
        response = await client.post("/users/me/friends/invites", headers=_auth(ana))
        assert response.status_code == 400
        assert response.json()["code"] == "cannot_friend_bot"


class TestPreview:
    async def test_shows_inviter_without_email_and_relationship(self, client, pair):
        ana, beto = pair
        invite = await _my_invite(client, ana)

        response = await _preview(client, beto, invite["code"])
        assert response.status_code == 200
        body = response.json()
        assert body["inviter"]["id"] == _id(ana)
        assert "email" not in body["inviter"]
        assert body["status"] == "none"

        assert (await _preview(client, ana, invite["code"])).json()["status"] == "self"

    async def test_unknown_expired_or_suspended_is_404(self, client, db_session, pair):
        ana, beto = pair
        assert (await _preview(client, beto, "no-existe")).status_code == 404
        assert (await _preview(client, beto, "x" * 200)).status_code == 404

        invite = await _my_invite(client, ana)
        await db_session.execute(update(User).where(User.id == uuid.UUID(_id(ana))).values(status=UserStatus.suspended))
        await db_session.commit()
        suspended = await _preview(client, beto, invite["code"])
        assert suspended.status_code == 404
        assert suspended.json()["code"] == "friend_invite_not_found"

        await db_session.execute(update(User).where(User.id == uuid.UUID(_id(ana))).values(status=UserStatus.active))
        await db_session.execute(
            update(FriendInvite)
            .where(FriendInvite.code == invite["code"])
            .values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        )
        await db_session.commit()
        assert (await _preview(client, beto, invite["code"])).status_code == 404


class TestAccept:
    async def test_makes_them_friends_and_enqueues_accepted(self, client, db_session, pair):
        ana, beto = pair
        invite = await _my_invite(client, ana)

        response = await _accept(client, beto, invite["code"])
        assert response.status_code == 200
        assert response.json() == {"user": response.json()["user"], "status": "friends"}
        assert response.json()["user"]["id"] == _id(ana)

        rows = await _friendship(db_session)
        assert len(rows) == 1 and rows[0].status == FriendshipStatus.accepted
        assert str(rows[0].requester_id) == _id(ana)
        events = await _events(db_session)
        assert [event_type for event_type, _ in events] == ["friend.request.accepted"]
        assert events[0][1]["requesterId"] == _id(ana)
        assert events[0][1]["addresseeId"] == _id(beto)

        friends = await client.get("/users/me/friends", headers=_auth(ana))
        assert [entry["user"]["id"] for entry in friends.json()["friends"]] == [_id(beto)]
        uses = (await db_session.execute(select(FriendInvite.uses))).scalar_one()
        assert uses == 1

    async def test_link_works_for_many_people(self, client, pair):
        ana, beto = pair
        caro = await _register(client, "Caro", "invites_caro@test.com")
        invite = await _my_invite(client, ana)
        assert (await _accept(client, beto, invite["code"])).status_code == 200
        assert (await _accept(client, caro, invite["code"])).status_code == 200
        friends = await client.get("/users/me/friends", headers=_auth(ana))
        assert len(friends.json()["friends"]) == 2

    async def test_already_friends_is_idempotent_without_event(self, client, db_session, pair):
        ana, beto = pair
        invite = await _my_invite(client, ana)
        await _accept(client, beto, invite["code"])
        before = len(await _events(db_session))

        again = await _accept(client, beto, invite["code"])
        assert again.status_code == 200 and again.json()["status"] == "friends"
        assert len(await _events(db_session)) == before

    @pytest.mark.parametrize("who_requested", ["inviter", "acceptor"])
    async def test_pending_request_either_way_becomes_friendship(self, client, db_session, pair, who_requested):
        ana, beto = pair
        sender, receiver = (ana, beto) if who_requested == "inviter" else (beto, ana)
        await client.post("/users/me/friends/requests", headers=_auth(sender), json={"user_id": _id(receiver)})
        invite = await _my_invite(client, ana)

        response = await _accept(client, beto, invite["code"])
        assert response.status_code == 200 and response.json()["status"] == "friends"
        rows = await _friendship(db_session)
        assert len(rows) == 1 and rows[0].status == FriendshipStatus.accepted
        assert [t for t, _ in await _events(db_session)] == ["friend.request.created", "friend.request.accepted"]

    async def test_own_link_is_400(self, client, pair):
        ana, _ = pair
        invite = await _my_invite(client, ana)
        response = await _accept(client, ana, invite["code"])
        assert response.status_code == 400
        assert response.json()["code"] == "cannot_friend_self"

    async def test_bot_cannot_accept(self, client, db_session, pair):
        ana, beto = pair
        invite = await _my_invite(client, ana)
        await db_session.execute(update(User).where(User.id == uuid.UUID(_id(beto))).values(is_bot=True))
        await db_session.commit()
        response = await _accept(client, beto, invite["code"])
        assert response.status_code == 400
        assert response.json()["code"] == "cannot_friend_bot"

    async def test_blocked_is_403_and_saves_nothing(self, client, db_session, pair, monkeypatch):
        ana, beto = pair
        invite = await _my_invite(client, ana)
        seen = {}

        async def blocked(authorization, other):
            seen["other"] = other
            return True

        monkeypatch.setattr(friends_api, "is_blocked_either_way", blocked)
        response = await _accept(client, beto, invite["code"])

        assert response.status_code == 403
        assert response.json()["code"] == "friend_request_blocked"
        assert str(seen["other"]) == _id(ana)
        assert await _friendship(db_session) == []
        assert await _events(db_session) == []

    async def test_concurrent_accepts_make_one_friendship_and_one_event(self, client, db_session, pair):
        ana, beto = pair
        invite = await _my_invite(client, ana)
        results = await asyncio.gather(*[_accept(client, beto, invite["code"]) for _ in range(3)])
        assert all(r.status_code == 200 for r in results)
        assert len(await _friendship(db_session)) == 1
        assert [t for t, _ in await _events(db_session)] == ["friend.request.accepted"]

    def test_ttl_is_7_days(self):
        assert invites_api.INVITE_TTL == timedelta(days=7)
