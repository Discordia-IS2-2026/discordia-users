import logging
import time
import uuid

import pyotp
import pytest
from sqlalchemy import select

from app.api.two_factor import get_clock
from app.core.two_factor import (
    SETUP_PENDING_TTL_SECONDS,
    TOTP_PERIOD_SECONDS,
    decrypt_secret,
    time_step,
    verify_recovery_code,
)
from app.main import app
from app.models.models import MfaRecoveryCode, TwoFactorStatus, UserTwoFactor

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name, email, password=VALID_PASSWORD):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": password}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


async def _setup(client, session, password=VALID_PASSWORD):
    return await client.post(
        "/auth/2fa/setup", headers=_auth(session), json={"password": password}
    )


async def _confirm(client, session, code):
    return await client.post(
        "/auth/2fa/confirm", headers=_auth(session), json={"code": code}
    )


async def _two_factor_row(db_session, user_id):
    db_session.expire_all()
    result = await db_session.execute(
        select(UserTwoFactor).where(UserTwoFactor.user_id == uuid.UUID(user_id))
    )
    return result.scalars().first()


async def _recovery_rows(db_session, user_id):
    db_session.expire_all()
    result = await db_session.execute(
        select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == uuid.UUID(user_id))
    )
    return result.scalars().all()


@pytest.fixture
def frozen_clock():
    """Reloj del 2FA controlable: clock.now = <epoch> mueve el tiempo."""

    class Clock:
        now = time.time()

    async def override():
        return lambda: Clock.now

    app.dependency_overrides[get_clock] = override
    yield Clock
    app.dependency_overrides.pop(get_clock, None)


def _code_now(secret, at=None):
    return pyotp.TOTP(secret).at(at if at is not None else time.time())


class TestSetup:
    async def test_correct_password_returns_uri_and_secret_and_leaves_it_pending(
        self, client, db_session
    ):
        ana = await _register(client, "Ana", "2fa_setup_ok@test.com")

        response = await _setup(client, ana)

        assert response.status_code == 200
        body = response.json()
        assert set(body) == {"otpauth_uri", "secret"}
        assert body["otpauth_uri"].startswith("otpauth://totp/Discordia:")
        assert "2fa_setup_ok%40test.com" in body["otpauth_uri"]
        assert f"secret={body['secret']}" in body["otpauth_uri"]

        row = await _two_factor_row(db_session, ana["user"]["id"])
        assert row.status == TwoFactorStatus.pending
        assert row.enabled_at is None
        # En la base, cifrado: no el secreto en claro, pero se descifra al mismo.
        assert body["secret"] not in row.secret_encrypted
        assert decrypt_secret(row.secret_encrypted) == body["secret"]

    async def test_wrong_password_returns_403_and_changes_nothing(self, client, db_session):
        ana = await _register(client, "Ana", "2fa_setup_badpwd@test.com")

        response = await _setup(client, ana, password="OtraCosa9")

        assert response.status_code == 403
        assert response.json()["type"].endswith("/invalid-password")
        assert await _two_factor_row(db_session, ana["user"]["id"]) is None

    async def test_without_session_is_rejected(self, client):
        response = await client.post("/auth/2fa/setup", json={"password": VALID_PASSWORD})

        assert response.status_code == 401

    async def test_a_second_setup_replaces_the_first_secret(self, client, db_session):
        ana = await _register(client, "Ana", "2fa_setup_twice@test.com")
        first = (await _setup(client, ana)).json()["secret"]
        second = (await _setup(client, ana)).json()["secret"]
        assert first != second

        row = await _two_factor_row(db_session, ana["user"]["id"])
        assert decrypt_secret(row.secret_encrypted) == second

        # Un codigo del primer secreto ya no sirve (salvo que coincida por azar con uno
        # valido del segundo, 1 en ~300.000: se descarta ese caso).
        now = time.time()
        valid_second = {
            pyotp.TOTP(second).at(now + offset * TOTP_PERIOD_SECONDS) for offset in (-1, 0, 1)
        }
        first_code = _code_now(first, now)
        if first_code not in valid_second:
            assert (await _confirm(client, ana, first_code)).status_code == 400

        assert (await _confirm(client, ana, _code_now(second))).status_code == 200

    async def test_with_two_factor_already_active_returns_409(self, client):
        ana = await _register(client, "Ana", "2fa_setup_active@test.com")
        secret = (await _setup(client, ana)).json()["secret"]
        assert (await _confirm(client, ana, _code_now(secret))).status_code == 200

        response = await _setup(client, ana)

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-already-enabled")


class TestConfirm:
    async def test_valid_code_activates_and_returns_ten_codes_stored_only_hashed(
        self, client, db_session
    ):
        ana = await _register(client, "Ana", "2fa_confirm_ok@test.com")
        secret = (await _setup(client, ana)).json()["secret"]

        now = time.time()
        response = await _confirm(client, ana, _code_now(secret, now))

        assert response.status_code == 200
        codes = response.json()["recovery_codes"]
        assert len(codes) == 10
        assert len(set(codes)) == 10

        row = await _two_factor_row(db_session, ana["user"]["id"])
        assert row.status == TwoFactorStatus.active
        assert row.enabled_at is not None
        # El paso aceptado queda guardado (anti-repeticion para el login).
        assert row.last_used_step in {time_step(now) + offset for offset in (-1, 0, 1)}

        stored = await _recovery_rows(db_session, ana["user"]["id"])
        assert len(stored) == 10
        hashes = [r.code_hash for r in stored]
        for code in codes:
            assert all(code not in h and code.replace("-", "") not in h for h in hashes)
            assert sum(verify_recovery_code(code, h) for h in hashes) == 1
        assert all(r.used_at is None for r in stored)

    async def test_invalid_code_returns_400_and_stays_pending(self, client, db_session):
        ana = await _register(client, "Ana", "2fa_confirm_bad@test.com")
        secret = (await _setup(client, ana)).json()["secret"]
        valid = {
            pyotp.TOTP(secret).at(time.time() + offset * TOTP_PERIOD_SECONDS)
            for offset in (-1, 0, 1)
        }
        wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in valid)

        for code in (wrong, "abcdef", "12345", ""):
            response = await _confirm(client, ana, code)
            assert response.status_code == 400
            assert response.json()["type"].endswith("/invalid-mfa-code")

        row = await _two_factor_row(db_session, ana["user"]["id"])
        assert row.status == TwoFactorStatus.pending
        assert await _recovery_rows(db_session, ana["user"]["id"]) == []

    async def test_without_setup_returns_409(self, client):
        ana = await _register(client, "Ana", "2fa_confirm_nosetup@test.com")

        response = await _confirm(client, ana, "123456")

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-setup-not-pending")
        assert "Empezá de nuevo" in response.json()["detail"]

    async def test_expired_setup_returns_409(self, client, db_session, frozen_clock):
        ana = await _register(client, "Ana", "2fa_confirm_expired@test.com")
        secret = (await _setup(client, ana)).json()["secret"]

        frozen_clock.now += SETUP_PENDING_TTL_SECONDS + 1
        response = await _confirm(client, ana, _code_now(secret, frozen_clock.now))

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-setup-not-pending")
        assert "venció" in response.json()["detail"]
        row = await _two_factor_row(db_session, ana["user"]["id"])
        assert row.status == TwoFactorStatus.pending

    async def test_just_before_expiring_it_still_works(self, client, frozen_clock):
        ana = await _register(client, "Ana", "2fa_confirm_in_time@test.com")
        secret = (await _setup(client, ana)).json()["secret"]

        frozen_clock.now += SETUP_PENDING_TTL_SECONDS - 1
        response = await _confirm(client, ana, _code_now(secret, frozen_clock.now))

        assert response.status_code == 200

    async def test_confirm_when_already_active_returns_409(self, client):
        ana = await _register(client, "Ana", "2fa_confirm_twice@test.com")
        secret = (await _setup(client, ana)).json()["secret"]
        assert (await _confirm(client, ana, _code_now(secret))).status_code == 200

        response = await _confirm(client, ana, _code_now(secret))

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-already-enabled")

    async def test_without_session_is_rejected(self, client):
        response = await client.post("/auth/2fa/confirm", json={"code": "123456"})

        assert response.status_code == 401


class TestProfileFlag:
    async def test_own_profile_shows_two_factor_enabled_false_then_true(self, client):
        ana = await _register(client, "Ana", "2fa_profile@test.com")

        before = await client.get("/users/me", headers=_auth(ana))
        assert before.json()["two_factor_enabled"] is False

        secret = (await _setup(client, ana)).json()["secret"]
        pending = await client.get("/users/me", headers=_auth(ana))
        assert pending.json()["two_factor_enabled"] is False

        assert (await _confirm(client, ana, _code_now(secret))).status_code == 200
        after = await client.get("/users/me", headers=_auth(ana))
        assert after.json()["two_factor_enabled"] is True

        # PUT /users/me devuelve el mismo perfil propio.
        updated = await client.put(
            "/users/me",
            headers=_auth(ana),
            json={"name": "Ana", "bio": None, "avatar_url": None, "custom_status": None},
        )
        assert updated.json()["two_factor_enabled"] is True

    async def test_public_profiles_do_not_expose_it(self, client):
        ana = await _register(client, "Ana", "2fa_public_ana@test.com")
        beto = await _register(client, "Beto Gomez", "2fa_public_beto@test.com")
        secret = (await _setup(client, beto)).json()["secret"]
        assert (await _confirm(client, beto, _code_now(secret))).status_code == 200

        profile = await client.get(f"/users/{beto['user']['id']}", headers=_auth(ana))
        listing = await client.get(
            "/users", params={"ids": beto["user"]["id"]}, headers=_auth(ana)
        )

        assert profile.status_code == 200
        assert "two_factor_enabled" not in profile.json()
        assert all("two_factor_enabled" not in item for item in listing.json())


class TestLogging:
    async def test_never_logs_the_secret_the_uri_or_the_codes(self, client, caplog):
        caplog.set_level(logging.INFO)
        ana = await _register(client, "Ana", "2fa_logs@test.com")

        setup = (await _setup(client, ana)).json()
        await _confirm(client, ana, "000000" if _code_now(setup["secret"]) != "000000" else "111111")
        confirmed = await _confirm(client, ana, _code_now(setup["secret"]))
        codes = confirmed.json()["recovery_codes"]

        logs = "\n".join(record.getMessage() for record in caplog.records)
        assert "2FA activado" in logs
        assert setup["secret"] not in logs
        assert setup["otpauth_uri"] not in logs
        assert all(code not in logs for code in codes)
