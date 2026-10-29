from urllib.parse import parse_qs, unquote, urlparse

import pyotp
import pytest
from cryptography.fernet import Fernet
from pydantic import ValidationError

from app.core.config import Settings, settings
from app.core.exceptions import TwoFactorSecretUnreadable
from app.core.two_factor import (
    RECOVERY_CODE_ALPHABET,
    RECOVERY_CODE_COUNT,
    TOTP_PERIOD_SECONDS,
    build_otpauth_uri,
    decrypt_secret,
    encrypt_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    normalize_recovery_code,
    time_step,
    verify_recovery_code,
    verify_totp,
)

# Un instante fijo en la mitad de un paso de 30 s: el reloj se inyecta.
NOW = 1_800_000_015.0
STEP = time_step(NOW)


def code_at_step(secret: str, step: int) -> str:
    return pyotp.TOTP(secret).at(step * TOTP_PERIOD_SECONDS)


class TestSecretEncryption:
    def test_encrypt_and_decrypt_return_the_same_secret(self):
        secret = generate_totp_secret()
        encrypted = encrypt_secret(secret)

        assert encrypted != secret
        assert secret not in encrypted
        assert decrypt_secret(encrypted) == secret

    def test_decrypt_with_another_key_fails(self):
        encrypted = encrypt_secret(generate_totp_secret())
        other_key = Fernet.generate_key().decode()

        with pytest.raises(TwoFactorSecretUnreadable):
            decrypt_secret(encrypted, key=other_key)

    def test_decrypt_tampered_value_fails(self):
        encrypted = encrypt_secret(generate_totp_secret())
        tampered = encrypted[:-4] + ("AAAA" if not encrypted.endswith("AAAA") else "BBBB")

        with pytest.raises(TwoFactorSecretUnreadable):
            decrypt_secret(tampered)

    def test_generated_secrets_are_base32_and_unique(self):
        secrets = {generate_totp_secret() for _ in range(20)}

        assert len(secrets) == 20
        for secret in secrets:
            assert len(secret) == 32
            assert set(secret) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")


class TestOtpauthUri:
    def test_uri_has_issuer_account_and_secret(self):
        secret = generate_totp_secret()
        uri = build_otpauth_uri(secret, "ana@example.com")
        parsed = urlparse(uri)
        query = parse_qs(parsed.query)

        assert parsed.scheme == "otpauth"
        assert parsed.netloc == "totp"
        assert unquote(parsed.path) == "/Discordia:ana@example.com"
        assert query["secret"] == [secret]
        assert query["issuer"] == ["Discordia"]


class TestVerifyTotp:
    @pytest.mark.parametrize("offset", [-1, 0, 1])
    def test_codes_of_the_previous_current_and_next_step_are_valid(self, offset):
        secret = generate_totp_secret()

        assert (
            verify_totp(
                secret,
                code_at_step(secret, STEP + offset),
                last_used_step=None,
                clock=lambda: NOW,
            )
            == STEP + offset
        )

    @pytest.mark.parametrize("offset", [-2, 2])
    def test_codes_two_steps_away_are_rejected(self, offset):
        secret = generate_totp_secret()

        assert (
            verify_totp(
                secret,
                code_at_step(secret, STEP + offset),
                last_used_step=None,
                clock=lambda: NOW,
            )
            is None
        )

    def test_a_code_of_the_already_used_step_is_rejected(self):
        secret = generate_totp_secret()
        code = code_at_step(secret, STEP)

        used = verify_totp(secret, code, last_used_step=None, clock=lambda: NOW)
        assert used == STEP
        # El mismo codigo otra vez (mismo paso): anti-repeticion.
        assert verify_totp(secret, code, last_used_step=used, clock=lambda: NOW) is None

    def test_a_code_of_a_step_before_the_last_used_is_rejected(self):
        secret = generate_totp_secret()
        previous = code_at_step(secret, STEP - 1)

        # Ya se uso el paso actual: el del paso anterior (aunque este en la ventana) no vale.
        assert verify_totp(secret, previous, last_used_step=STEP, clock=lambda: NOW) is None

    def test_a_newer_step_is_still_accepted_after_using_one(self):
        secret = generate_totp_secret()

        assert (
            verify_totp(
                secret,
                code_at_step(secret, STEP + 1),
                last_used_step=STEP,
                clock=lambda: NOW,
            )
            == STEP + 1
        )

    def test_a_wrong_code_is_rejected(self):
        secret = generate_totp_secret()
        valid = {code_at_step(secret, STEP + offset) for offset in (-1, 0, 1)}
        wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in valid)

        assert verify_totp(secret, wrong, last_used_step=None, clock=lambda: NOW) is None

    @pytest.mark.parametrize(
        "code", ["", "12345", "1234567", "12a456", "abcdef", "12-345", None, 123456]
    )
    def test_invalid_formats_are_rejected_without_errors(self, code):
        secret = generate_totp_secret()

        assert verify_totp(secret, code, last_used_step=None, clock=lambda: NOW) is None

    def test_spaces_inside_the_code_are_ignored(self):
        secret = generate_totp_secret()
        code = code_at_step(secret, STEP)

        assert (
            verify_totp(secret, f"{code[:3]} {code[3:]}", last_used_step=None, clock=lambda: NOW)
            == STEP
        )

    def test_the_clock_is_injectable(self):
        secret = generate_totp_secret()
        later = NOW + 10 * TOTP_PERIOD_SECONDS
        code = code_at_step(secret, time_step(later))

        assert verify_totp(secret, code, last_used_step=None, clock=lambda: NOW) is None
        assert verify_totp(secret, code, last_used_step=None, clock=lambda: later) == time_step(later)


class TestRecoveryCodes:
    def test_generates_ten_distinct_readable_codes(self):
        codes = generate_recovery_codes()

        assert len(codes) == RECOVERY_CODE_COUNT == 10
        assert len(set(codes)) == 10
        for code in codes:
            groups = code.split("-")
            assert [len(group) for group in groups] == [4, 4, 4, 4]
            assert set("".join(groups)) <= set(RECOVERY_CODE_ALPHABET)

    def test_hash_verifies_the_right_code_and_rejects_another(self):
        first, second = generate_recovery_codes(2)
        first_hash = hash_recovery_code(first)

        assert verify_recovery_code(first, first_hash) is True
        assert verify_recovery_code(second, first_hash) is False

    def test_the_hash_never_contains_the_code(self):
        for code in generate_recovery_codes():
            code_hash = hash_recovery_code(code)
            normalized = normalize_recovery_code(code)

            assert len(code_hash) == 64
            assert code not in code_hash
            assert normalized not in code_hash

    def test_lowercase_and_without_dashes_still_verify(self):
        code = generate_recovery_codes(1)[0]
        code_hash = hash_recovery_code(code)

        assert verify_recovery_code(code.lower(), code_hash) is True
        assert verify_recovery_code(code.replace("-", ""), code_hash) is True
        assert verify_recovery_code(code.replace("-", " "), code_hash) is True

    @pytest.mark.parametrize("code", ["", "ABCD-EFGH", "ABCD-EFGH-JKMN-PQR0", None, 42])
    def test_invalid_formats_do_not_verify_and_do_not_raise(self, code):
        assert verify_recovery_code(code, "0" * 64) is False

    def test_hashing_an_invalid_code_raises(self):
        with pytest.raises(ValueError):
            hash_recovery_code("not-a-code")


class TestEncryptionKeyConfig:
    def test_the_configured_key_is_a_valid_fernet_key(self):
        Fernet(settings.totp_encryption_key.encode())

    def test_an_invalid_key_fails_with_a_clear_message(self, monkeypatch):
        monkeypatch.setenv("TOTP_ENCRYPTION_KEY", "no-es-una-clave")

        with pytest.raises(ValidationError) as error:
            Settings()

        message = str(error.value)
        assert "TOTP_ENCRYPTION_KEY no es una clave Fernet valida" in message
        # El mensaje nunca repite el valor recibido.
        assert "no-es-una-clave" not in message

    def test_a_missing_key_fails_naming_the_variable(self, monkeypatch):
        monkeypatch.delenv("TOTP_ENCRYPTION_KEY", raising=False)

        with pytest.raises(ValidationError) as error:
            Settings(_env_file=None)

        assert "TOTP_ENCRYPTION_KEY" in str(error.value)
