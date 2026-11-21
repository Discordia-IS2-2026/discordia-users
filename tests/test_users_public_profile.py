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
            "custom_status": None,
            "custom_status_emoji": None,
            "is_bot": False,
        }
        # CA2: el contrato publico no tiene campos privados ni de mensajeria.
        assert set(response.json()) == {
            "id",
            "name",
            "avatar_url",
            "bio",
            "custom_status",
            "custom_status_emoji",
            "is_bot",
        }

    async def test_does_not_expose_email_or_private_fields(self, client):
        ana = await _register(client, "Ana", "privacy_ana@test.com")
        beto = await _register(client, "Beto Privado", "privacy_beto@test.com")

        response = await client.get(
            f"/users/{beto['user']['id']}",
            headers=_auth(ana),
        )

        assert response.status_code == 200
        body = response.json()
        assert "email" not in body
        assert "role" not in body
        assert "status" not in body
        assert "created_at" not in body
        # CA2: no se exponen mensajes directos ni conversaciones.
        assert "messages" not in body
        assert "direct_messages" not in body
        assert "conversations" not in body
        assert beto["user"]["email"] not in str(body)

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
        assert response.json()["detail"] == "El perfil no está disponible."
        # CA3: el cuerpo de error no filtra ningun dato del perfil suspendido.
        assert "email" not in response.text
        assert suspendido["user"]["email"] not in response.text

    async def test_invalid_uuid_returns_400(self, client):
        ana = await _register(client, "Ana", "public_invalid@test.com")

        response = await client.get("/users/no-es-un-uuid", headers=_auth(ana))

        assert response.status_code == 400
