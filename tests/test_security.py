from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.core.config import settings
from app.core.exceptions import InvalidTokenError
from app.core.security import (
    TokenType,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_password,
)


class TestPasswordHashing:
    def test_verify_password_with_correct_password_returns_true(self):
        hashed = hash_password("Abcdefg1")
        assert verify_password("Abcdefg1", hashed) is True

    def test_verify_password_with_incorrect_password_returns_false(self):
        hashed = hash_password("Abcdefg1")
        assert verify_password("OtraCosa2", hashed) is False

    def test_hash_password_uses_a_different_salt_each_time(self):
        first_hash = hash_password("Abcdefg1")
        second_hash = hash_password("Abcdefg1")
        assert first_hash != second_hash
        # ambos siguen siendo validos para la misma password
        assert verify_password("Abcdefg1", first_hash) is True
        assert verify_password("Abcdefg1", second_hash) is True


class TestTokens:
    def test_create_and_decode_access_token(self):
        token = create_access_token("user-123", "user")
        payload = decode_token(token, TokenType.access)

        assert payload["sub"] == "user-123"
        assert payload["rol"] == "user"
        assert payload["type"] == "access"

    def test_create_and_decode_refresh_token(self):
        token = create_refresh_token("user-123", "user")
        payload = decode_token(token, TokenType.refresh)

        assert payload["sub"] == "user-123"
        assert payload["rol"] == "user"
        assert payload["type"] == "refresh"

    def test_decode_token_rejects_access_token_as_refresh(self):
        access_token = create_access_token("user-123", "user")

        with pytest.raises(InvalidTokenError):
            decode_token(access_token, TokenType.refresh)

    def test_decode_token_rejects_refresh_token_as_access(self):
        refresh_token = create_refresh_token("user-123", "user")

        with pytest.raises(InvalidTokenError):
            decode_token(refresh_token, TokenType.access)

    def test_decode_token_rejects_tampered_signature(self):
        token = create_access_token("user-123", "user")
        last_char = token[-1]
        tampered_char = "a" if last_char != "a" else "b"
        tampered_token = token[:-1] + tampered_char

        with pytest.raises(InvalidTokenError):
            decode_token(tampered_token, TokenType.access)

    def test_decode_token_rejects_expired_token(self):
        now = datetime.now(timezone.utc)
        payload = {
            "sub": "user-123",
            "rol": "user",
            "type": TokenType.access.value,
            "iat": int((now - timedelta(minutes=20)).timestamp()),
            "exp": int((now - timedelta(minutes=10)).timestamp()),
        }
        expired_token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)

        with pytest.raises(InvalidTokenError):
            decode_token(expired_token, TokenType.access)


class TestHashToken:
    def test_hash_token_is_deterministic(self):
        raw_token = "un-refresh-token-cualquiera"
        assert hash_token(raw_token) == hash_token(raw_token)

    def test_hash_token_differs_for_different_inputs(self):
        assert hash_token("token-a") != hash_token("token-b")
