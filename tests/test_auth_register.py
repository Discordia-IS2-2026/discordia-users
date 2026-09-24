import uuid

import pytest
from sqlalchemy import select

from app.models.models import RefreshToken

VALID_PASSWORD = "Abcdefg1"


class TestRegisterSuccess:
    async def test_register_returns_201_with_full_auth_session(self, client):
        response = await client.post(
            "/auth/register",
            json={"name": "ana", "email": "ana@test.com", "password": VALID_PASSWORD},
        )

        assert response.status_code == 201
        body = response.json()

        assert "user" in body
        assert "access_token" in body
        assert "refresh_token" in body
        assert "expires_in" in body

        assert isinstance(body["expires_in"], int)
        assert not isinstance(body["expires_in"], bool)

    async def test_register_creates_refresh_token_with_non_null_user_id(self, client, db_session):
        response = await client.post(
            "/auth/register",
            json={"name": "bruno", "email": "bruno@test.com", "password": VALID_PASSWORD},
        )
        assert response.status_code == 201
        user_id = uuid.UUID(response.json()["user"]["id"])

        result = await db_session.execute(
            select(RefreshToken).where(RefreshToken.user_id == user_id)
        )
        refresh_token_row = result.scalars().first()

        assert refresh_token_row is not None
        assert refresh_token_row.user_id is not None
        assert refresh_token_row.user_id == user_id


class TestRegisterEmailCaseInsensitivity:
    async def test_register_same_email_different_case_returns_409_not_500(self, client):
        first = await client.post(
            "/auth/register",
            json={"name": "carla", "email": "carla@test.com", "password": VALID_PASSWORD},
        )
        assert first.status_code == 201

        second = await client.post(
            "/auth/register",
            json={"name": "carla2", "email": "Carla@Test.com", "password": VALID_PASSWORD},
        )

        assert second.status_code == 409
        assert second.json()["detail"] == "The email is already registered."


class TestRegisterInvalidEmail:
    async def test_register_with_malformed_email_returns_400(self, client):
        response = await client.post(
            "/auth/register",
            json={"name": "dario", "email": "no-es-un-email", "password": VALID_PASSWORD},
        )

        assert response.status_code == 400


class TestRegisterPasswordRequirements:
    @pytest.mark.parametrize(
        "password, expected_detail",
        [
            ("Ab1", "La contraseña debe tener al menos 8 caracteres"),
            ("abcdefg1", "La contraseña debe contener una mayuscula"),
            ("ABCDEFG1", "La contraseña debe contener una minuscula"),
            ("Abcdefgh", "La contraseña debe contener un numero"),
        ],
    )
    async def test_register_with_weak_password_returns_400_with_specific_detail(
        self, client, password, expected_detail
    ):
        response = await client.post(
            "/auth/register",
            json={"name": "emilia", "email": "emilia@test.com", "password": password},
        )

        assert response.status_code == 400
        assert response.json()["detail"] == expected_detail
