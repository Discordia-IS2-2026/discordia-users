import uuid

from sqlalchemy import select

from app.models.models import User, UserStatus

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


class TestPublicProfile:
    async def test_without_authorization_header_returns_401(self, client):
        response = await client.get(f"/users/{uuid.uuid4()}")

        assert response.status_code == 401

    async def test_returns_only_public_fields(self, client):
        ana = await _register(client, "Ana Perez", "public_ana@test.com")
        beto = await _register(client, "Beto Gomez", "public_beto@test.com")

        await client.put(
            "/users/me",
            headers=_auth(beto),
            json={
                "name": "Beto Gomez",
                "bio": "Descripcion publica",
                "avatar_url": "https://media.discordia.test/beto.png",
            },
        )

        response = await client.get(
            f"/users/{beto['user']['id']}",
            headers=_auth(ana),
        )

        assert response.status_code == 200
        assert response.json() == {
            "id": beto["user"]["id"],
            "name": "Beto Gomez",
            "avatar_url": "https://media.discordia.test/beto.png",
            "bio": "Descripcion publica",
        }

    async def test_unknown_user_returns_profile_unavailable(self, client):
        ana = await _register(client, "Ana", "public_unknown@test.com")

        response = await client.get(
            f"/users/{uuid.uuid4()}",
            headers=_auth(ana),
        )

        assert response.status_code == 404
        assert response.json()["type"].endswith("/profile-unavailable")
        assert response.json()["detail"] == "El perfil no está disponible."

    async def test_suspended_user_is_not_available(self, client, db_session):
        ana = await _register(client, "Ana", "public_obs@test.com")
        suspendido = await _register(client, "Suspendido", "public_susp@test.com")

        user = (
            (
                await db_session.execute(
                    select(User).where(User.id == uuid.UUID(suspendido["user"]["id"]))
                )
            )
            .scalars()
            .first()
        )
        user.status = UserStatus.suspended
        await db_session.commit()

        response = await client.get(
            f"/users/{suspendido['user']['id']}",
            headers=_auth(ana),
        )

        assert response.status_code == 404
        assert response.json()["type"].endswith("/profile-unavailable")

    async def test_invalid_uuid_returns_400(self, client):
        ana = await _register(client, "Ana", "public_invalid@test.com")

        response = await client.get("/users/no-es-un-uuid", headers=_auth(ana))

        assert response.status_code == 400
