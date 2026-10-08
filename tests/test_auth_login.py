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


class TestLoginSuccess:
    async def test_login_with_correct_credentials_returns_200(self, client):
        await _register(client, "login_ok", "login_ok@test.com")

        response = await client.post(
            "/auth/login",
            json={"email": "login_ok@test.com", "password": VALID_PASSWORD},
        )

        assert response.status_code == 200
        body = response.json()
        assert "access_token" in body
        assert "refresh_token" in body
        assert isinstance(body["expires_in"], int)


class TestLoginFailure:
    async def test_wrong_password_and_unknown_email_return_identical_error(self, client):
        await _register(client, "login_fail", "login_fail@test.com")

        wrong_password_response = await client.post(
            "/auth/login",
            json={"email": "login_fail@test.com", "password": "OtraCosa9"},
        )
        unknown_email_response = await client.post(
            "/auth/login",
            json={"email": "no-existe@test.com", "password": VALID_PASSWORD},
        )

        assert wrong_password_response.status_code == 401
        assert unknown_email_response.status_code == 401
        #no debe filtrarse cual campo estaba mal.
        assert wrong_password_response.json() == unknown_email_response.json()


class TestLoginCuentaSuspendida:
    async def test_suspended_account_cannot_login(self, client, db_session):
        """CA1: una cuenta suspendida no puede iniciar sesión."""
        user = await _register(client, "Suspendida Login", "login_suspended@test.com")

        fila = (
            (
                await db_session.execute(
                    select(User).where(
                        User.id == uuid.UUID(user["user"]["id"])
                    )
                )
            )
            .scalars()
            .first()
        )
        fila.status = "suspended"
        await db_session.commit()

        response = await client.post(
            "/auth/login",
            json={"email": "login_suspended@test.com", "password": VALID_PASSWORD},
        )

        assert response.status_code == 403
        body = response.json()
        assert body["type"] == "https://api.discordia.com/problems/account-suspended"
