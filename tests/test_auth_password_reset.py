from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

from sqlalchemy import select

from app.core.config import settings
from app.core.security import hash_token
from app.models.models import PasswordResetToken

VALID_PASSWORD = "Abcdefg1"
NEW_PASSWORD = "Zyxwvut2"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _mock_email(monkeypatch):
    captured = []
    monkeypatch.setattr(
        "app.api.auth.send_password_reset_email",
        lambda to_email, link: captured.append((to_email, link)),
    )
    return captured


def _extract_token(link: str) -> str:
    query = parse_qs(urlparse(link).query)
    return query["token"][0]


class TestForgotPassword:
    async def test_existing_and_unknown_email_return_identical_response(self, client, monkeypatch):
        _mock_email(monkeypatch)
        await _register(client, "forgot_a", "forgot_a@test.com")

        existing_response = await client.post(
            "/auth/password/forgot", json={"email": "forgot_a@test.com"}
        )
        unknown_response = await client.post(
            "/auth/password/forgot", json={"email": "no-existe@test.com"}
        )

        assert existing_response.status_code == 202
        assert unknown_response.status_code == 202
        assert existing_response.json() == unknown_response.json()

    async def test_creates_token_expiring_in_about_one_hour(self, client, db_session, monkeypatch):
        _mock_email(monkeypatch)
        user = await _register(client, "forgot_b", "forgot_b@test.com")

        response = await client.post(
            "/auth/password/forgot", json={"email": "forgot_b@test.com"}
        )
        assert response.status_code == 202

        result = await db_session.execute(
            select(PasswordResetToken).where(
                PasswordResetToken.user_id == user["user"]["id"]
            )
        )
        token_row = result.scalars().first()
        assert token_row is not None

        expected_expiry = datetime.now(timezone.utc) + timedelta(
            minutes=settings.password_reset_token_expire_minutes
        )
        delta_seconds = abs((token_row.expires_at - expected_expiry).total_seconds())
        assert delta_seconds < 120

    async def test_requests_over_the_limit_return_429(self, client, monkeypatch):
        _mock_email(monkeypatch)
        await _register(client, "forgot_c", "forgot_c@test.com")

        for _ in range(settings.password_reset_max_requests):
            response = await client.post(
                "/auth/password/forgot", json={"email": "forgot_c@test.com"}
            )
            assert response.status_code == 202

        over_limit_response = await client.post(
            "/auth/password/forgot", json={"email": "forgot_c@test.com"}
        )
        assert over_limit_response.status_code == 429


class TestResetPassword:
    async def test_valid_token_resets_password_and_cannot_be_reused(self, client, monkeypatch):
        captured_links = _mock_email(monkeypatch)
        await _register(client, "reset_a", "reset_a@test.com")

        forgot_response = await client.post(
            "/auth/password/forgot", json={"email": "reset_a@test.com"}
        )
        assert forgot_response.status_code == 202
        raw_token = _extract_token(captured_links[-1][1])

        reset_payload = {
            "token": raw_token,
            "new_password": NEW_PASSWORD,
            "new_password_confirmation": NEW_PASSWORD,
        }

        first_reset = await client.post("/auth/password/reset", json=reset_payload)
        assert first_reset.status_code == 200

        second_reset = await client.post("/auth/password/reset", json=reset_payload)
        assert second_reset.status_code == 410

    async def test_expired_token_returns_410(self, client, db_session, monkeypatch):
        captured_links = _mock_email(monkeypatch)
        await _register(client, "reset_b", "reset_b@test.com")

        forgot_response = await client.post(
            "/auth/password/forgot", json={"email": "reset_b@test.com"}
        )
        assert forgot_response.status_code == 202
        raw_token = _extract_token(captured_links[-1][1])

        token_hash = hash_token(raw_token)
        result = await db_session.execute(
            select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash)
        )
        token_row = result.scalars().first()
        token_row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
        await db_session.commit()

        response = await client.post(
            "/auth/password/reset",
            json={
                "token": raw_token,
                "new_password": NEW_PASSWORD,
                "new_password_confirmation": NEW_PASSWORD,
            },
        )
        assert response.status_code == 410
