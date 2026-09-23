VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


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
