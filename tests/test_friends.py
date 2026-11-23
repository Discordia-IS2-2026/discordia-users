"""US Amigos: solicitudes, aceptar, rechazar/cancelar/eliminar y eventos del outbox."""

import asyncio
import uuid

import httpx
import pytest
from sqlalchemy import select, update

from app.api import friends as friends_api
from app.core import direct_blocks
from app.core.config import settings
from app.models.models import Friendship, FriendshipStatus, OutboxEvent, User, UserStatus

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


async def _request(client, sender, **body):
    return await client.post("/users/me/friends/requests", headers=_auth(sender), json=body)


@pytest.fixture
async def pair(client):
    ana = await _register(client, "Ana", "friends_ana@test.com")
    beto = await _register(client, "Beto", "friends_beto@test.com")
    return ana, beto


class TestSendRequest:
    async def test_requires_authentication(self, client):
        response = await client.post("/users/me/friends/requests", json={"username": "x"})
        assert response.status_code == 401

    async def test_by_username_is_case_insensitive_and_enqueues_event(self, client, db_session, pair):
        ana, beto = pair
        response = await _request(client, ana, username="  bETO ")

        assert response.status_code == 201
        body = response.json()
        assert body["status"] == "outgoing"
        assert body["user"]["id"] == _id(beto)
        assert "email" not in body["user"]

        events = await _events(db_session)
        assert len(events) == 1
        event_type, payload = events[0]
        assert event_type == "friend.request.created"
        assert payload["requesterId"] == _id(ana)
        assert payload["addresseeId"] == _id(beto)
        assert payload["createdAt"].endswith("Z")

    async def test_by_user_id(self, client, pair):
        ana, beto = pair
        response = await _request(client, ana, user_id=_id(beto))
        assert response.status_code == 201

    async def test_requires_exactly_one_target(self, client, pair):
        ana, beto = pair
        assert (await _request(client, ana)).status_code == 400
        both = await _request(client, ana, username="Beto", user_id=_id(beto))
        assert both.status_code == 400

    async def test_repeating_is_idempotent_without_new_event(self, client, db_session, pair):
        ana, _ = pair
        await _request(client, ana, username="Beto")
        again = await _request(client, ana, username="Beto")

        assert again.status_code == 200
        assert again.json()["status"] == "outgoing"
        assert len(await _events(db_session)) == 1

    async def test_crossed_request_accepts_the_pending_one(self, client, db_session, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        response = await _request(client, beto, username="Ana")

        assert response.status_code == 200
        assert response.json()["status"] == "friends"
        rows = (await db_session.execute(select(Friendship))).scalars().all()
        assert len(rows) == 1 and rows[0].status == FriendshipStatus.accepted
        types = [event_type for event_type, _ in await _events(db_session)]
        assert types == ["friend.request.created", "friend.request.accepted"]

    async def test_simultaneous_crossed_requests_end_as_one_friendship(self, client, db_session, pair):
        ana, beto = pair
        for _ in range(5):
            first, second = await asyncio.gather(
                _request(client, ana, username="Beto"), _request(client, beto, username="Ana")
            )
            assert sorted([first.json()["status"], second.json()["status"]]) == ["friends", "outgoing"]
            rows = (await db_session.execute(select(Friendship))).scalars().all()
            assert len(rows) == 1 and rows[0].status == FriendshipStatus.accepted
            await client.delete(f"/users/me/friends/{_id(beto)}", headers=_auth(ana))
            db_session.expire_all()

    async def test_already_friends_is_409(self, client, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        await _request(client, beto, username="Ana")

        response = await _request(client, ana, username="Beto")
        assert response.status_code == 409
        assert response.json()["code"] == "already_friends"

    async def test_cannot_friend_yourself(self, client, pair):
        ana, _ = pair
        response = await _request(client, ana, username="ana")
        assert response.status_code == 400
        assert response.json()["code"] == "cannot_friend_self"

    async def test_cannot_friend_a_bot(self, client, db_session, pair):
        ana, beto = pair
        await db_session.execute(update(User).where(User.id == uuid.UUID(_id(beto))).values(is_bot=True))
        await db_session.commit()

        response = await _request(client, ana, username="Beto")
        assert response.status_code == 400
        assert response.json()["code"] == "cannot_friend_bot"

    async def test_unknown_and_suspended_users_look_the_same(self, client, db_session, pair):
        ana, beto = pair
        unknown = await _request(client, ana, username="nadie")
        await db_session.execute(
            update(User).where(User.id == uuid.UUID(_id(beto))).values(status=UserStatus.suspended)
        )
        await db_session.commit()
        suspended = await _request(client, ana, username="Beto")

        assert unknown.status_code == suspended.status_code == 404
        assert unknown.json()["code"] == suspended.json()["code"] == "user_not_found"

    async def test_blocked_either_way_is_403_and_saves_nothing(self, client, db_session, pair, monkeypatch):
        ana, _ = pair
        seen = {}

        async def blocked(authorization, other):
            seen["authorization"] = authorization
            return True

        monkeypatch.setattr(friends_api, "is_blocked_either_way", blocked)
        response = await _request(client, ana, username="Beto")

        assert response.status_code == 403
        assert response.json()["code"] == "friend_request_blocked"
        # Se consulta a messaging con el token del propio usuario.
        assert seen["authorization"] == f"Bearer {ana['access_token']}"
        assert (await db_session.execute(select(Friendship))).first() is None
        assert await _events(db_session) == []

    async def test_pending_limit(self, client, db_session, pair, monkeypatch):
        ana, _ = pair
        await _register(client, "Caro", "friends_caro@test.com")
        monkeypatch.setattr(friends_api, "MAX_PENDING_OUTGOING", 1)

        assert (await _request(client, ana, username="Beto")).status_code == 201
        response = await _request(client, ana, username="Caro")

        assert response.status_code == 429
        assert response.json()["code"] == "too_many_pending_requests"
        assert len((await db_session.execute(select(Friendship))).all()) == 1


class TestAccept:
    async def test_accepts_incoming_request(self, client, db_session, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")

        response = await client.post(f"/users/me/friends/requests/{_id(ana)}/accept", headers=_auth(beto))

        assert response.status_code == 200
        assert response.json() == {"user": response.json()["user"], "status": "friends"}
        accepted = [p for t, p in await _events(db_session) if t == "friend.request.accepted"]
        assert accepted == [
            {"requesterId": _id(ana), "addresseeId": _id(beto), "acceptedAt": accepted[0]["acceptedAt"]}
        ]

    async def test_requester_cannot_accept_its_own_request(self, client, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")

        response = await client.post(f"/users/me/friends/requests/{_id(beto)}/accept", headers=_auth(ana))
        assert response.status_code == 404
        assert response.json()["code"] == "friend_request_not_found"

    async def test_accepting_twice_is_idempotent(self, client, db_session, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        path = f"/users/me/friends/requests/{_id(ana)}/accept"
        await client.post(path, headers=_auth(beto))
        again = await client.post(path, headers=_auth(beto))

        assert again.status_code == 200
        types = [event_type for event_type, _ in await _events(db_session)]
        assert types.count("friend.request.accepted") == 1

    async def test_blocked_after_request_cannot_accept(self, client, pair, monkeypatch):
        ana, beto = pair
        await _request(client, ana, username="Beto")

        async def blocked(authorization, other):
            return True

        monkeypatch.setattr(friends_api, "is_blocked_either_way", blocked)
        response = await client.post(f"/users/me/friends/requests/{_id(ana)}/accept", headers=_auth(beto))
        assert response.status_code == 403


class TestRemove:
    @pytest.mark.parametrize(
        "who_deletes, accept_first, reason",
        [("requester", False, "cancelled"), ("addressee", False, "declined"), ("addressee", True, "removed")],
    )
    async def test_delete_reasons(self, client, db_session, pair, who_deletes, accept_first, reason):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        if accept_first:
            await client.post(f"/users/me/friends/requests/{_id(ana)}/accept", headers=_auth(beto))
        me, other = (ana, beto) if who_deletes == "requester" else (beto, ana)

        response = await client.delete(f"/users/me/friends/{_id(other)}", headers=_auth(me))

        assert response.status_code == 204
        assert (await db_session.execute(select(Friendship))).first() is None
        removed = [p for t, p in await _events(db_session) if t == "friend.removed"]
        assert len(removed) == 1
        assert removed[0]["userId"] == _id(me)
        assert removed[0]["otherUserId"] == _id(other)
        assert removed[0]["reason"] == reason

    async def test_delete_without_relationship_is_idempotent(self, client, db_session, pair):
        ana, beto = pair
        response = await client.delete(f"/users/me/friends/{_id(beto)}", headers=_auth(ana))
        assert response.status_code == 204
        assert await _events(db_session) == []

    async def test_can_send_again_after_decline(self, client, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        await client.delete(f"/users/me/friends/{_id(ana)}", headers=_auth(beto))

        assert (await _request(client, ana, username="Beto")).status_code == 201


class TestListAndRelationship:
    async def test_lists_friends_incoming_and_outgoing(self, client, db_session, pair):
        ana, beto = pair
        caro = await _register(client, "Caro", "friends_caro@test.com")
        dani = await _register(client, "dani", "friends_dani@test.com")
        await _request(client, ana, username="Beto")  # Ana -> Beto, pendiente
        await _request(client, caro, username="Ana")  # Caro -> Ana, pendiente
        await _request(client, dani, username="Ana")  # Dani -> Ana, aceptada
        await client.post(f"/users/me/friends/requests/{_id(dani)}/accept", headers=_auth(ana))

        body = (await client.get("/users/me/friends", headers=_auth(ana))).json()

        assert [e["user"]["name"] for e in body["friends"]] == ["dani"]
        assert [e["user"]["name"] for e in body["incoming"]] == ["Caro"]
        assert [e["user"]["name"] for e in body["outgoing"]] == ["Beto"]
        assert all("since" in e for group in body.values() for e in group)

        other_side = (await client.get("/users/me/friends", headers=_auth(beto))).json()
        assert [e["user"]["id"] for e in other_side["incoming"]] == [_id(ana)]

    async def test_suspended_friends_are_hidden(self, client, db_session, pair):
        ana, beto = pair
        await _request(client, ana, username="Beto")
        await db_session.execute(
            update(User).where(User.id == uuid.UUID(_id(beto))).values(status=UserStatus.suspended)
        )
        await db_session.commit()

        body = (await client.get("/users/me/friends", headers=_auth(ana))).json()
        assert body == {"friends": [], "incoming": [], "outgoing": []}

    async def test_relationship_from_both_sides(self, client, pair):
        ana, beto = pair

        async def status(me, other):
            response = await client.get(f"/users/me/friends/{_id(other)}", headers=_auth(me))
            assert response.status_code == 200
            return response.json()["status"]

        assert await status(ana, beto) == "none"
        await _request(client, ana, username="Beto")
        assert (await status(ana, beto), await status(beto, ana)) == ("outgoing", "incoming")
        await client.post(f"/users/me/friends/requests/{_id(ana)}/accept", headers=_auth(beto))
        assert (await status(ana, beto), await status(beto, ana)) == ("friends", "friends")


class TestBlockCheckClient:
    """El cliente HTTP contra discordia-messaging (app/core/direct_blocks.py)."""

    @pytest.fixture
    def messaging(self, monkeypatch):
        monkeypatch.setattr(settings, "messaging_service_url", "http://messaging.test")
        state = {"handler": None, "requests": []}
        real_client = httpx.AsyncClient

        def fake_client(**kwargs):
            def handle(request):
                state["requests"].append(request)
                return state["handler"](request)

            return real_client(transport=httpx.MockTransport(handle), **kwargs)

        monkeypatch.setattr(direct_blocks.httpx, "AsyncClient", fake_client)
        return state

    async def test_disabled_without_url(self, monkeypatch):
        monkeypatch.setattr(settings, "messaging_service_url", "")
        assert await direct_blocks.is_blocked_either_way("Bearer x", uuid.uuid4()) is False

    @pytest.mark.parametrize("can_send, expected", [(True, False), (False, True)])
    async def test_uses_can_send(self, messaging, can_send, expected):
        other = uuid.uuid4()
        messaging["handler"] = lambda request: httpx.Response(200, json={"blocked": False, "canSend": can_send})

        assert await direct_blocks.is_blocked_either_way("Bearer tok", other) is expected
        sent = messaging["requests"][0]
        assert str(sent.url) == f"http://messaging.test/direct-messages/blocks/{other}"
        assert sent.headers["authorization"] == "Bearer tok"

    @pytest.mark.parametrize(
        "response",
        [httpx.Response(500), httpx.Response(200, json=[]), httpx.Response(200, text="no json")],
    )
    async def test_fails_closed(self, messaging, response):
        messaging["handler"] = lambda request: response
        with pytest.raises(Exception) as error:
            await direct_blocks.is_blocked_either_way("Bearer tok", uuid.uuid4())
        assert getattr(error.value, "code", None) == "block_check_unavailable"
        assert error.value.status_code == 503

    async def test_network_error_returns_503_from_the_api(self, client, pair, messaging):
        ana, _ = pair

        def boom(request):
            raise httpx.ConnectError("down", request=request)

        messaging["handler"] = boom
        response = await _request(client, ana, username="Beto")
        assert response.status_code == 503
        assert response.json()["code"] == "block_check_unavailable"
