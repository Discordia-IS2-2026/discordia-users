import logging
import time
import uuid

import pyotp
import pytest
from sqlalchemy import select

from app.core.two_factor import TOTP_PERIOD_SECONDS, get_clock
from app.main import app
from app.models.models import MfaRecoveryCode, TwoFactorStatus, UserTwoFactor

VALID_PASSWORD = "Abcdefg1"
WRONG_PASSWORD = "OtraCosa9"
SESSION_KEYS = {"user", "access_token", "refresh_token", "expires_in"}


@pytest.fixture
def clock():
    """Reloj del 2FA controlable: cada login/2fa con TOTP usa un paso nuevo."""

    class Clock:
        now = time.time()

    async def override():
        return lambda: Clock.now

    app.dependency_overrides[get_clock] = override
    yield Clock
    app.dependency_overrides.pop(get_clock, None)


async def _register(client, email):
    response = await client.post(
        "/auth/register", json={"name": "Ana", "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


def _code(secret, at):
    return pyotp.TOTP(secret).at(at)


async def _setup(client, session, password=VALID_PASSWORD):
    return await client.post("/auth/2fa/setup", headers=_auth(session), json={"password": password})


async def _enable(client, session, clock):
    secret = (await _setup(client, session)).json()["secret"]
    confirmed = await client.post(
        "/auth/2fa/confirm", headers=_auth(session), json={"code": _code(secret, clock.now)}
    )
    assert confirmed.status_code == 200
    clock.now += TOTP_PERIOD_SECONDS
    return secret, confirmed.json()["recovery_codes"]


async def _regenerate(client, session, password=VALID_PASSWORD):
    return await client.post(
        "/auth/2fa/recovery-codes", headers=_auth(session), json={"password": password}
    )


async def _disable(client, session, password=VALID_PASSWORD):
    return await client.post(
        "/auth/2fa/disable", headers=_auth(session), json={"password": password}
    )


async def _login(client, email):
    response = await client.post("/auth/login", json={"email": email, "password": VALID_PASSWORD})
    assert response.status_code == 200
    return response.json()


async def _login_2fa(client, mfa_token, code):
    return await client.post("/auth/login/2fa", json={"mfa_token": mfa_token, "code": code})


async def _rows(db_session, user_id):
    db_session.expire_all()
    uid = uuid.UUID(user_id)
    two_factor = (
        await db_session.execute(select(UserTwoFactor).where(UserTwoFactor.user_id == uid))
    ).scalars().first()
    codes = (
        await db_session.execute(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == uid))
    ).scalars().all()
    return two_factor, codes


class TestDisable:
    async def test_ca5_disable_turns_it_off_and_the_next_login_is_direct(
        self, client, clock, db_session
    ):
        ana = await _register(client, "manage_disable@test.com")
        await _enable(client, ana, clock)

        response = await _disable(client, ana)

        assert response.status_code == 204
        assert response.content == b""
        login = await _login(client, "manage_disable@test.com")
        assert set(login) == SESSION_KEYS
        assert "mfa_required" not in login
        me = await client.get("/users/me", headers=_auth(login))
        assert me.json()["two_factor_enabled"] is False
        two_factor, codes = await _rows(db_session, ana["user"]["id"])
        assert two_factor is None
        assert codes == []

    async def test_wrong_password_is_403_and_it_stays_active(self, client, clock, db_session):
        ana = await _register(client, "manage_disable_badpwd@test.com")
        await _enable(client, ana, clock)

        response = await _disable(client, ana, WRONG_PASSWORD)

        assert response.status_code == 403
        assert response.json()["type"].endswith("/invalid-password")
        two_factor, codes = await _rows(db_session, ana["user"]["id"])
        assert two_factor.status == TwoFactorStatus.active
        assert len(codes) == 10

    async def test_without_two_factor_is_409(self, client):
        ana = await _register(client, "manage_disable_none@test.com")

        response = await _disable(client, ana)

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-not-enabled")

    async def test_a_pending_setup_is_cancelled(self, client, db_session):
        ana = await _register(client, "manage_disable_pending@test.com")
        assert (await _setup(client, ana)).status_code == 200

        response = await _disable(client, ana)

        assert response.status_code == 204
        two_factor, _ = await _rows(db_session, ana["user"]["id"])
        assert two_factor is None

    async def test_without_session_is_rejected(self, client):
        response = await client.post("/auth/2fa/disable", json={"password": VALID_PASSWORD})

        assert response.status_code == 401

    async def test_an_mfa_token_issued_before_disabling_is_rejected_after(self, client, clock):
        ana = await _register(client, "manage_disable_token@test.com")
        secret, _ = await _enable(client, ana, clock)
        mfa_token = (await _login(client, "manage_disable_token@test.com"))["mfa_token"]

        assert (await _disable(client, ana)).status_code == 204
        response = await _login_2fa(client, mfa_token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_logs_two_factor_disabled(self, client, clock, caplog):
        ana = await _register(client, "manage_disable_log@test.com")
        await _enable(client, ana, clock)
        caplog.set_level(logging.INFO)

        assert (await _disable(client, ana)).status_code == 204

        assert f"2FA desactivado: user_id={ana['user']['id']}" in caplog.text
        assert VALID_PASSWORD not in caplog.text


class TestRegenerateRecoveryCodes:
    async def test_returns_ten_new_codes_and_only_the_new_ones_work(
        self, client, clock, db_session
    ):
        ana = await _register(client, "manage_regen@test.com")
        _, old_codes = await _enable(client, ana, clock)

        response = await _regenerate(client, ana)

        assert response.status_code == 200
        new_codes = response.json()["recovery_codes"]
        assert len(new_codes) == 10 and len(set(new_codes)) == 10
        assert not set(new_codes) & set(old_codes)
        _, stored = await _rows(db_session, ana["user"]["id"])
        assert len(stored) == 10
        assert all(r.used_at is None for r in stored)

        old = await _login_2fa(
            client, (await _login(client, "manage_regen@test.com"))["mfa_token"], old_codes[0]
        )
        assert old.status_code == 400
        new = await _login_2fa(
            client, (await _login(client, "manage_regen@test.com"))["mfa_token"], new_codes[0]
        )
        assert new.status_code == 200
        assert new.json()["recovery_codes_remaining"] == 9

    async def test_after_using_one_regenerating_gives_ten_again(self, client, clock):
        ana = await _register(client, "manage_regen_used@test.com")
        _, codes = await _enable(client, ana, clock)
        used = await _login_2fa(
            client, (await _login(client, "manage_regen_used@test.com"))["mfa_token"], codes[0]
        )
        assert used.json()["recovery_codes_remaining"] == 9

        new_codes = (await _regenerate(client, ana)).json()["recovery_codes"]
        assert len(new_codes) == 10

        again = await _login_2fa(
            client, (await _login(client, "manage_regen_used@test.com"))["mfa_token"], new_codes[0]
        )
        assert again.status_code == 200
        assert again.json()["recovery_codes_remaining"] == 9

    async def test_wrong_password_is_403(self, client, clock):
        ana = await _register(client, "manage_regen_badpwd@test.com")
        await _enable(client, ana, clock)

        response = await _regenerate(client, ana, WRONG_PASSWORD)

        assert response.status_code == 403
        assert response.json()["type"].endswith("/invalid-password")

    async def test_without_two_factor_is_409(self, client):
        ana = await _register(client, "manage_regen_none@test.com")

        response = await _regenerate(client, ana)

        assert response.status_code == 409
        assert response.json()["type"].endswith("/mfa-not-enabled")

    async def test_with_only_a_pending_setup_is_409(self, client):
        ana = await _register(client, "manage_regen_pending@test.com")
        await _setup(client, ana)

        response = await _regenerate(client, ana)

        assert response.status_code == 409

    async def test_without_session_is_rejected(self, client):
        response = await client.post(
            "/auth/2fa/recovery-codes", json={"password": VALID_PASSWORD}
        )

        assert response.status_code == 401

    async def test_never_logs_the_codes(self, client, clock, caplog):
        ana = await _register(client, "manage_regen_log@test.com")
        await _enable(client, ana, clock)
        caplog.set_level(logging.INFO)

        codes = (await _regenerate(client, ana)).json()["recovery_codes"]

        assert "Codigos de recuperacion de 2FA regenerados" in caplog.text
        assert all(code not in caplog.text for code in codes)


class TestSharedManageRateLimit:
    async def test_ten_wrong_passwords_across_the_endpoints_give_429(self, client, clock):
        ana = await _register(client, "manage_rl@test.com")
        await _enable(client, ana, clock)

        attempts = [
            lambda: _setup(client, ana, WRONG_PASSWORD),
            lambda: _regenerate(client, ana, WRONG_PASSWORD),
            lambda: _disable(client, ana, WRONG_PASSWORD),
        ]
        for i in range(10):
            response = await attempts[i % 3]()
            # setup con 2FA activo y contrasena mala: primero se valida la contrasena.
            assert response.status_code == 403

        for blocked in (
            await _setup(client, ana),
            await _regenerate(client, ana),
            await _disable(client, ana),
            await client.post("/auth/2fa/confirm", headers=_auth(ana), json={"code": "123456"}),
        ):
            assert blocked.status_code == 429
            assert blocked.json()["type"].endswith("/too-many-attempts")
            assert int(blocked.headers["Retry-After"]) > 0


class TestFullCycle:
    async def test_setup_confirm_login_totp_recovery_regenerate_disable(self, client, clock):
        email = "manage_cycle@test.com"
        ana = await _register(client, email)

        # Activar.
        setup = await _setup(client, ana)
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        confirm = await client.post(
            "/auth/2fa/confirm", headers=_auth(ana), json={"code": _code(secret, clock.now)}
        )
        assert confirm.status_code == 200
        recovery_codes = confirm.json()["recovery_codes"]
        clock.now += TOTP_PERIOD_SECONDS

        # Cerrar sesion y volver a entrar: ahora pide el segundo factor.
        logout = await client.post(
            "/auth/logout", headers=_auth(ana), json={"refresh_token": ana["refresh_token"]}
        )
        assert logout.status_code == 204
        challenge = await _login(client, email)
        assert challenge["mfa_required"] is True

        # Con TOTP.
        with_totp = await _login_2fa(client, challenge["mfa_token"], _code(secret, clock.now))
        assert with_totp.status_code == 200
        assert with_totp.json()["recovery_code_used"] is False
        session = with_totp.json()
        clock.now += TOTP_PERIOD_SECONDS

        # Con un codigo de recuperacion.
        with_recovery = await _login_2fa(
            client, (await _login(client, email))["mfa_token"], recovery_codes[0]
        )
        assert with_recovery.status_code == 200
        assert with_recovery.json()["recovery_codes_remaining"] == 9

        # Regenerar.
        regenerated = await _regenerate(client, session)
        assert regenerated.status_code == 200
        assert len(regenerated.json()["recovery_codes"]) == 10

        # Desactivar: el login vuelve a ser directo.
        assert (await _disable(client, session)).status_code == 204
        final = await _login(client, email)
        assert set(final) == SESSION_KEYS
        me = await client.get("/users/me", headers=_auth(final))
        assert me.json()["two_factor_enabled"] is False
