from sqlalchemy import select

from app.core.security import hash_token
from app.models.models import RefreshToken

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


async def _get_refresh_token_row(db_session, raw_refresh_token):
    token_hash = hash_token(raw_refresh_token)
    result = await db_session.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    return result.scalars().first()


class TestLogout:
    async def test_logout_without_authorization_header_returns_401(self, client):
        response = await client.post("/auth/logout", json={"refresh_token": "irrelevante"})

        assert response.status_code == 401

    async def test_logout_with_another_users_refresh_token_does_not_revoke_it(self, client, db_session):
        user_a = await _register(client, "logout_a", "logout_a@test.com")
        user_b = await _register(client, "logout_b", "logout_b@test.com")

        response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {user_a['access_token']}"},
            json={"refresh_token": user_b["refresh_token"]},
        )

        assert response.status_code == 204

        refresh_token_row = await _get_refresh_token_row(db_session, user_b["refresh_token"])
        assert refresh_token_row is not None
        assert refresh_token_row.revoked_at is None

    async def test_logout_with_own_refresh_token_revokes_it(self, client, db_session):
        user = await _register(client, "logout_c", "logout_c@test.com")

        response = await client.post(
            "/auth/logout",
            headers={"Authorization": f"Bearer {user['access_token']}"},
            json={"refresh_token": user["refresh_token"]},
        )

        assert response.status_code == 204

        refresh_token_row = await _get_refresh_token_row(db_session, user["refresh_token"])
        assert refresh_token_row is not None
        assert refresh_token_row.revoked_at is not None
