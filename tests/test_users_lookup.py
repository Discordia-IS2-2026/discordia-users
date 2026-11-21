import uuid

from sqlalchemy import select

from app.models.models import User

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


class TestGetUsersByIds:
    async def test_without_authorization_header_returns_401(self, client):
        response = await client.get("/users", params={"ids": str(uuid.uuid4())})

        assert response.status_code == 401

    async def test_returns_public_profiles_without_email(self, client):
        ana = await _register(client, "Ana Perez", "lookup_ana@test.com")
        beto = await _register(client, "Beto Gomez", "lookup_beto@test.com")

        response = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": f"{ana['user']['id']},{beto['user']['id']}"},
        )

        assert response.status_code == 200
        body = response.json()
        names_by_id = {user["id"]: user["name"] for user in body}
        assert names_by_id == {ana["user"]["id"]: "Ana Perez", beto["user"]["id"]: "Beto Gomez"}
        for user in body:
            assert set(user.keys()) == {
                "id",
                "name",
                "avatar_url",
                "custom_status",
                "custom_status_emoji",
                "is_bot",
            }
            assert user["is_bot"] is False

    async def test_marks_bot_accounts(self, client, db_session):
        """El front ofrece los comandos del bot si algun miembro tiene is_bot."""
        ana = await _register(client, "Ana", "lookup_bot_ana@test.com")
        bot = await _register(client, "MusicBot", "lookup_bot@test.com")
        fila = (
            await db_session.execute(
                select(User).where(User.id == uuid.UUID(bot["user"]["id"]))
            )
        ).scalars().first()
        fila.is_bot = True
        await db_session.commit()

        response = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": f"{ana['user']['id']},{bot['user']['id']}"},
        )

        assert response.status_code == 200
        is_bot_by_id = {user["id"]: user["is_bot"] for user in response.json()}
        assert is_bot_by_id == {ana["user"]["id"]: False, bot["user"]["id"]: True}

        perfil = await client.get(f"/users/{bot['user']['id']}", headers=_auth(ana))
        assert perfil.json()["is_bot"] is True

    async def test_unknown_ids_are_omitted(self, client):
        ana = await _register(client, "Ana", "lookup_unknown@test.com")

        response = await client.get(
            "/users",
            headers=_auth(ana),
            params={"ids": f"{ana['user']['id']},{uuid.uuid4()}"},
        )

        assert response.status_code == 200
        assert [user["id"] for user in response.json()] == [ana["user"]["id"]]

    async def test_duplicated_ids_return_the_user_once(self, client):
        ana = await _register(client, "Ana", "lookup_dup@test.com")
        ana_id = ana["user"]["id"]

        response = await client.get(
            "/users", headers=_auth(ana), params={"ids": f"{ana_id},{ana_id}"}
        )

        assert response.status_code == 200
        assert len(response.json()) == 1

    async def test_invalid_uuid_returns_400(self, client):
        ana = await _register(client, "Ana", "lookup_invalid@test.com")

        response = await client.get(
            "/users", headers=_auth(ana), params={"ids": "no-es-un-uuid"}
        )

        assert response.status_code == 400
        assert response.json()["status"] == 400

    async def test_empty_ids_returns_400(self, client):
        ana = await _register(client, "Ana", "lookup_empty@test.com")

        response = await client.get("/users", headers=_auth(ana), params={"ids": " , "})

        assert response.status_code == 400

    async def test_missing_ids_returns_400(self, client):
        ana = await _register(client, "Ana", "lookup_missing@test.com")

        response = await client.get("/users", headers=_auth(ana))

        assert response.status_code == 400

    async def test_more_than_max_ids_returns_400(self, client):
        ana = await _register(client, "Ana", "lookup_max@test.com")
        ids = ",".join(str(uuid.uuid4()) for _ in range(101))

        response = await client.get("/users", headers=_auth(ana), params={"ids": ids})

        assert response.status_code == 400

    async def test_me_endpoint_still_works(self, client):
        ana = await _register(client, "Ana", "lookup_me@test.com")

        response = await client.get("/users/me", headers=_auth(ana))

        assert response.status_code == 200
        assert response.json()["email"] == "lookup_me@test.com"

    async def test_un_usuario_suspendido_no_expone_su_perfil(self, client, db_session):
        """CA1: el perfil público de un suspendido deja de estar disponible."""
        observador = await _register(client, "Observador", "look_obs@test.com")
        suspendido = await _register(client, "Suspendido", "look_susp@test.com")

        fila = (
            (
                await db_session.execute(
                    select(User).where(
                        User.id == uuid.UUID(suspendido["user"]["id"])
                    )
                )
            )
            .scalars()
            .first()
        )
        fila.status = "suspended"
        await db_session.commit()

        response = await client.get(
            "/users",
            headers=_auth(observador),
            params={"ids": suspendido["user"]["id"]},
        )

        assert response.status_code == 200
        assert response.json() == []
