import uuid

from sqlalchemy import select

from app.core.security import create_access_token
from app.models.models import User

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


async def _make_staff(client, db_session, name, email):
    session = await _register(client, name, email)
    user_id = uuid.UUID(session["user"]["id"])

    user = (
        (await db_session.execute(select(User).where(User.id == user_id)))
        .scalars()
        .first()
    )
    user.role = "staff"
    await db_session.commit()

    token = create_access_token(str(user_id), "staff")
    return {"Authorization": f"Bearer {token}"}


class TestRefreshSuccess:
    async def test_refresh_with_valid_token_returns_200_and_does_not_rotate_it(self, client):
        user = await _register(client, "refresh_ok", "refresh_ok@test.com")

        response = await client.post(
            "/auth/refresh", json={"refresh_token": user["refresh_token"]}
        )

        assert response.status_code == 200
        body = response.json()
        assert isinstance(body["expires_in"], int)
        assert body["refresh_token"] == user["refresh_token"]


class TestRefreshFailure:
    async def test_refresh_with_revoked_token_returns_401(self, client):
        user = await _register(client, "refresh_revoked", "refresh_revoked@test.com")

        logout_response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {user['access_token']}"},
            json={"refresh_token": user["refresh_token"]},
        )
        assert logout_response.status_code == 204

        # un refresh token revocado tiene que ser rechazado
        # consultando la DB, no solo validando la firma del JWT.
        response = await client.post(
            "/auth/refresh", json={"refresh_token": user["refresh_token"]}
        )

        assert response.status_code == 401

    async def test_refresh_with_malformed_token_returns_401(self, client):
        response = await client.post(
            "/auth/refresh", json={"refresh_token": "esto-no-es-un-jwt"}
        )

        assert response.status_code == 401


class TestRefreshCuentaSuspendida:
    async def test_suspended_account_with_valid_token_cannot_refresh(self, client, db_session):
        """Defensa en profundidad: el estado se chequea además de la firma."""
        user = await _register(client, "susp_refresh", "susp_refresh@test.com")

        fila = (
            (
                await db_session.execute(
                    select(User).where(User.id == uuid.UUID(user["user"]["id"]))
                )
            )
            .scalars()
            .first()
        )
        fila.status = "suspended"
        await db_session.commit()

        response = await client.post(
            "/auth/refresh", json={"refresh_token": user["refresh_token"]}
        )

        assert response.status_code == 403
        assert (
            response.json()["type"]
            == "https://api.discordia.com/problems/account-suspended"
        )

    async def test_refresh_after_real_suspension_returns_401(self, client, db_session):
        """Al suspender se revocan los refresh tokens, así que el refresh falla."""
        headers = await _make_staff(
            client, db_session, "susp_refresh_staff", "susp_refresh_staff@test.com"
        )
        user = await _register(client, "susp_real", "susp_real@test.com")

        suspend_response = await client.post(
            f"/admin/users/{user['user']['id']}/suspend",
            headers=headers,
            json={"reason": "Violación de términos"},
        )
        assert suspend_response.status_code == 200

        response = await client.post(
            "/auth/refresh", json={"refresh_token": user["refresh_token"]}
        )

        assert response.status_code == 401
