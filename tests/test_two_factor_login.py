import base64
import json
import logging
import time
import uuid

import jwt
import pyotp
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import delete, update

from app.core import rate_limit
from app.core.config import settings
from app.core.security import create_mfa_token
from app.core.two_factor import MFA_TOKEN_EXPIRE_SECONDS, TOTP_PERIOD_SECONDS, get_clock
from app.main import app
from app.models.models import User, UserStatus, UserTwoFactor

VALID_PASSWORD = "Abcdefg1"
SESSION_KEYS = {"user", "access_token", "refresh_token", "expires_in"}


@pytest.fixture
def clock():
    """Reloj del 2FA controlable (confirm, login y login/2fa lo usan)."""

    class Clock:
        now = time.time()

    async def override():
        return lambda: Clock.now

    app.dependency_overrides[get_clock] = override
    yield Clock
    app.dependency_overrides.pop(get_clock, None)


async def _register(client, name, email):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201
    return response.json()


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


def _code(secret, at):
    return pyotp.TOTP(secret).at(at)


async def _enable_two_factor(client, session, clock):
    """Activa el 2FA en el instante clock.now (consume ese paso) y avanza un paso."""
    secret = (
        await client.post(
            "/auth/2fa/setup", headers=_auth(session), json={"password": VALID_PASSWORD}
        )
    ).json()["secret"]
    confirmed = await client.post(
        "/auth/2fa/confirm", headers=_auth(session), json={"code": _code(secret, clock.now)}
    )
    assert confirmed.status_code == 200
    clock.now += TOTP_PERIOD_SECONDS
    return secret, confirmed.json()["recovery_codes"]


async def _login(client, email):
    return await client.post("/auth/login", json={"email": email, "password": VALID_PASSWORD})


async def _mfa_token(client, email):
    response = await _login(client, email)
    assert response.status_code == 200
    return response.json()["mfa_token"]


async def _login_2fa(client, mfa_token, code):
    return await client.post("/auth/login/2fa", json={"mfa_token": mfa_token, "code": code})


def _claims(token):
    return jwt.decode(token, options={"verify_signature": False})


class TestLoginStep:
    async def test_without_two_factor_the_login_is_exactly_as_before(self, client):
        await _register(client, "Ana", "login2fa_none@test.com")

        response = await _login(client, "login2fa_none@test.com")

        assert response.status_code == 200
        assert set(response.json()) == SESSION_KEYS

    async def test_register_still_returns_the_session(self, client):
        response = await client.post(
            "/auth/register",
            json={"name": "Ana", "email": "login2fa_reg@test.com", "password": VALID_PASSWORD},
        )

        assert response.status_code == 201
        assert set(response.json()) == SESSION_KEYS

    async def test_with_a_pending_setup_the_login_is_as_without_two_factor(self, client):
        ana = await _register(client, "Ana", "login2fa_pending@test.com")
        await client.post("/auth/2fa/setup", headers=_auth(ana), json={"password": VALID_PASSWORD})

        response = await _login(client, "login2fa_pending@test.com")

        assert response.status_code == 200
        assert set(response.json()) == SESSION_KEYS

    async def test_with_two_factor_active_returns_the_challenge_and_no_session(
        self, client, clock
    ):
        ana = await _register(client, "Ana", "login2fa_active@test.com")
        await _enable_two_factor(client, ana, clock)

        response = await _login(client, "login2fa_active@test.com")

        assert response.status_code == 200
        body = response.json()
        assert body["mfa_required"] is True
        assert body["expires_in"] == 300
        assert "access_token" not in body and "refresh_token" not in body
        claims = _claims(body["mfa_token"])
        assert claims["type"] == "mfa"
        assert claims["sub"] == ana["user"]["id"]
        assert claims["exp"] - claims["iat"] == 300
        assert claims["jti"]
        assert "rol" not in claims

    async def test_wrong_password_is_still_401_before_any_second_factor(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_badpwd@test.com")
        await _enable_two_factor(client, ana, clock)

        response = await client.post(
            "/auth/login", json={"email": "login2fa_badpwd@test.com", "password": "OtraCosa9"}
        )

        assert response.status_code == 401
        assert response.json()["type"].endswith("/invalid-credentials")


class TestTotp:
    async def test_ca2_valid_code_gives_a_working_session(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_ok@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_ok@test.com")

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 200
        body = response.json()
        assert SESSION_KEYS <= set(body)
        assert body["recovery_code_used"] is False
        assert body["recovery_codes_remaining"] is None
        me = await client.get("/users/me", headers=_auth(body))
        assert me.status_code == 200
        assert me.json()["id"] == ana["user"]["id"]

    async def test_ca3_wrong_code_is_400_without_session(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_wrong@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_wrong@test.com")
        valid = {_code(secret, clock.now + o * TOTP_PERIOD_SECONDS) for o in (-1, 0, 1)}
        wrong = next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in valid)

        response = await _login_2fa(client, token, wrong)

        assert response.status_code == 400
        assert response.json()["type"].endswith("/invalid-mfa-code")
        assert "access_token" not in response.json()

    async def test_ca3_a_code_two_steps_old_is_400(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_old@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        clock.now += 3 * TOTP_PERIOD_SECONDS
        token = await _mfa_token(client, "login2fa_old@test.com")

        response = await _login_2fa(
            client, token, _code(secret, clock.now - 2 * TOTP_PERIOD_SECONDS)
        )

        assert response.status_code == 400

    async def test_ca3_the_same_code_twice_is_rejected_the_second_time(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_replay@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        code = _code(secret, clock.now)
        first = await _mfa_token(client, "login2fa_replay@test.com")
        second = await _mfa_token(client, "login2fa_replay@test.com")

        assert (await _login_2fa(client, first, code)).status_code == 200
        replay = await _login_2fa(client, second, code)

        assert replay.status_code == 400
        assert replay.json()["type"].endswith("/invalid-mfa-code")

    async def test_the_code_used_at_activation_cannot_be_used_to_log_in(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_confirmstep@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_confirmstep@test.com")

        # El paso de confirm ya esta gastado aunque siga en la ventana de +-1.
        response = await _login_2fa(
            client, token, _code(secret, clock.now - TOTP_PERIOD_SECONDS)
        )

        assert response.status_code == 400


class TestMfaToken:
    async def test_ca3_expired_token_is_401(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_expired@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        # Emitido hace 6 minutos (vida de 5): ya vencio. El reloj del JWT es el real,
        # asi que se "inyecta" con el instante de emision.
        token, _ = create_mfa_token(
            ana["user"]["id"], issued_at=time.time() - 6 * 60, expires_in=MFA_TOKEN_EXPIRE_SECONDS
        )

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_ca3_tampered_token_is_401(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_tamper@test.com")
        beto = await _register(client, "Beto Gomez", "login2fa_tamper_b@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_tamper@test.com")
        header, payload, signature = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        claims["sub"] = beto["user"]["id"]
        forged_payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()

        response = await _login_2fa(
            client, f"{header}.{forged_payload}.{signature}", _code(secret, clock.now)
        )

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_another_user_token_only_checks_that_user_code(self, client, clock):
        # Un mfa_token legitimo de otra cuenta exige el codigo de ESA cuenta: con el
        # codigo de Ana no entra (400) y nunca da la sesion de Ana.
        ana = await _register(client, "Ana", "login2fa_other_a@test.com")
        beto = await _register(client, "Beto Gomez", "login2fa_other_b@test.com")
        ana_secret, _ = await _enable_two_factor(client, ana, clock)
        clock.now -= TOTP_PERIOD_SECONDS
        await _enable_two_factor(client, beto, clock)
        beto_token = await _mfa_token(client, "login2fa_other_b@test.com")

        response = await _login_2fa(client, beto_token, _code(ana_secret, clock.now))

        assert response.status_code in (400, 200)
        if response.status_code == 200:  # 1 en 10^6: el codigo coincidio por azar
            assert response.json()["user"]["id"] == beto["user"]["id"]

    async def test_an_access_token_is_not_a_valid_mfa_token(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_access@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)

        response = await _login_2fa(client, ana["access_token"], _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_the_mfa_token_is_rejected_as_a_session(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_bearer@test.com")
        await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_bearer@test.com")
        bearer = {"Authorization": f"Bearer {token}"}

        assert (await client.get("/users/me", headers=bearer)).status_code == 401
        assert (
            await client.post("/auth/2fa/setup", headers=bearer, json={"password": VALID_PASSWORD})
        ).status_code == 401
        assert (
            await client.post("/auth/refresh", json={"refresh_token": token})
        ).status_code == 401

    async def test_the_mfa_token_is_single_use(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_once@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_once@test.com")
        assert (await _login_2fa(client, token, _code(secret, clock.now))).status_code == 200

        clock.now += TOTP_PERIOD_SECONDS
        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_suspended_between_steps_gets_the_suspended_rejection(
        self, client, clock, db_session
    ):
        ana = await _register(client, "Ana", "login2fa_susp@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_susp@test.com")
        await db_session.execute(
            update(User)
            .where(User.id == uuid.UUID(ana["user"]["id"]))
            .values(status=UserStatus.suspended)
        )
        await db_session.commit()

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 403
        assert response.json()["type"].endswith("/account-suspended")

    async def test_two_factor_removed_between_steps_invalidates_the_token(
        self, client, clock, db_session
    ):
        ana = await _register(client, "Ana", "login2fa_removed@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_removed@test.com")
        await db_session.execute(
            delete(UserTwoFactor).where(UserTwoFactor.user_id == uuid.UUID(ana["user"]["id"]))
        )
        await db_session.commit()

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")


class TestRecoveryCodes:
    async def test_ca4_a_recovery_code_logs_in_and_reports_the_remaining(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_rec@test.com")
        _, codes = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_rec@test.com")

        response = await _login_2fa(client, token, codes[0])

        assert response.status_code == 200
        body = response.json()
        assert body["recovery_code_used"] is True
        assert body["recovery_codes_remaining"] == 9
        assert (await client.get("/users/me", headers=_auth(body))).status_code == 200

    async def test_ca4_the_same_recovery_code_twice_is_rejected(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_rec_twice@test.com")
        _, codes = await _enable_two_factor(client, ana, clock)
        first = await _mfa_token(client, "login2fa_rec_twice@test.com")
        assert (await _login_2fa(client, first, codes[0])).status_code == 200

        second = await _mfa_token(client, "login2fa_rec_twice@test.com")
        response = await _login_2fa(client, second, codes[0])

        assert response.status_code == 400
        assert response.json()["type"].endswith("/invalid-mfa-code")

    @pytest.mark.parametrize(
        "transform",
        [
            lambda c: c,
            lambda c: c.lower(),
            lambda c: c.replace("-", ""),
            lambda c: c.replace("-", "").lower(),
            lambda c: c.replace("-", " "),
        ],
    )
    async def test_ca4_dashes_and_case_do_not_matter(self, client, clock, transform):
        ana = await _register(client, "Ana", f"login2fa_rec_fmt_{uuid.uuid4().hex[:8]}@test.com")
        _, codes = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, ana["user"]["email"])

        response = await _login_2fa(client, token, transform(codes[3]))

        assert response.status_code == 200
        assert response.json()["recovery_code_used"] is True

    async def test_another_user_recovery_code_does_not_work(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_rec_a@test.com")
        beto = await _register(client, "Beto Gomez", "login2fa_rec_b@test.com")
        await _enable_two_factor(client, ana, clock)
        clock.now -= TOTP_PERIOD_SECONDS
        _, beto_codes = await _enable_two_factor(client, beto, clock)
        token = await _mfa_token(client, "login2fa_rec_a@test.com")

        response = await _login_2fa(client, token, beto_codes[0])

        assert response.status_code == 400


class TestRateLimit:
    async def _wrong(self, secret, clock):
        valid = {_code(secret, clock.now + o * TOTP_PERIOD_SECONDS) for o in (-1, 0, 1)}
        return next(f"{n:06d}" for n in range(1_000_000) if f"{n:06d}" not in valid)

    async def test_five_failures_invalidate_the_mfa_token(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_rl_token@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_rl_token@test.com")
        wrong = await self._wrong(secret, clock)

        for _ in range(5):
            assert (await _login_2fa(client, token, wrong)).status_code == 400

        # Aun con el codigo correcto: ese mfa_token ya no sirve.
        response = await _login_2fa(client, token, _code(secret, clock.now))
        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

        # Volviendo a loguearse se puede.
        fresh = await _mfa_token(client, "login2fa_rl_token@test.com")
        assert (await _login_2fa(client, fresh, _code(secret, clock.now))).status_code == 200

    async def test_ten_failures_per_account_give_429_with_retry_after(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_rl_account@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        wrong = await self._wrong(secret, clock)

        for _ in range(2):
            token = await _mfa_token(client, "login2fa_rl_account@test.com")
            for _ in range(5):
                assert (await _login_2fa(client, token, wrong)).status_code == 400

        token = await _mfa_token(client, "login2fa_rl_account@test.com")
        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 429
        assert response.json()["type"].endswith("/too-many-attempts")
        retry_after = int(response.headers["Retry-After"])
        assert 0 < retry_after <= 15 * 60

    async def test_redis_down_fails_closed_with_503(self, client, clock, monkeypatch):
        ana = await _register(client, "Ana", "login2fa_redis@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_redis@test.com")

        async def boom(*_args, **_kwargs):
            raise RedisConnectionError("down")

        monkeypatch.setattr(rate_limit.redis_client, "exists", boom)
        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 503
        assert response.json()["type"].endswith("/temporarily-unavailable")
        assert "access_token" not in response.json()

    async def test_setup_and_confirm_have_a_per_account_limit(self, client):
        ana = await _register(client, "Ana", "login2fa_rl_manage@test.com")

        for _ in range(10):
            bad = await client.post(
                "/auth/2fa/setup", headers=_auth(ana), json={"password": "OtraCosa9"}
            )
            assert bad.status_code == 403

        blocked = await client.post(
            "/auth/2fa/setup", headers=_auth(ana), json={"password": VALID_PASSWORD}
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) > 0
        confirm = await client.post(
            "/auth/2fa/confirm", headers=_auth(ana), json={"code": "123456"}
        )
        assert confirm.status_code == 429


class TestLogging:
    async def test_logs_have_neither_the_code_nor_the_mfa_token(self, client, clock, caplog):
        ana = await _register(client, "Ana", "login2fa_logs@test.com")
        secret, codes = await _enable_two_factor(client, ana, clock)
        caplog.set_level(logging.INFO)

        token = await _mfa_token(client, "login2fa_logs@test.com")
        wrong = await TestRateLimit()._wrong(secret, clock)
        await _login_2fa(client, token, wrong)
        good = _code(secret, clock.now)
        await _login_2fa(client, token, good)
        recovery_token = await _mfa_token(client, "login2fa_logs@test.com")
        await _login_2fa(client, recovery_token, codes[0])

        logs = "\n".join(record.getMessage() for record in caplog.records)
        assert "Login con 2FA exitoso" in logs
        assert "codigo_de_recuperacion=True" in logs
        assert "Codigo de 2FA invalido en el login" in logs
        for secret_value in (token, recovery_token, wrong, good, codes[0], secret):
            assert secret_value not in logs


class TestMfaTokenEdgeCases:
    async def test_a_signed_token_without_jti_is_401(self, client, clock):
        ana = await _register(client, "Ana", "login2fa_nojti@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        now = int(time.time())
        token = jwt.encode(
            {"sub": ana["user"]["id"], "type": "mfa", "iat": now, "exp": now + 300},
            settings.jwt_secret_key,
            algorithm=settings.jwt_algorithm,
        )

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")

    async def test_a_user_deleted_between_steps_is_401(self, client, clock, db_session):
        ana = await _register(client, "Ana", "login2fa_deleted@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_deleted@test.com")
        await db_session.execute(delete(User).where(User.id == uuid.UUID(ana["user"]["id"])))
        await db_session.commit()

        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401

    async def test_losing_the_single_use_race_gives_no_session(self, client, clock, monkeypatch):
        # Dos requests con el mismo mfa_token y un codigo valido: el que no gana el
        # SET NX no recibe sesion (y su paso TOTP no queda consumido: hace rollback).
        ana = await _register(client, "Ana", "login2fa_race@test.com")
        secret, _ = await _enable_two_factor(client, ana, clock)
        token = await _mfa_token(client, "login2fa_race@test.com")

        async def already_marked(*_args, **_kwargs):
            return False

        monkeypatch.setattr(rate_limit, "mark_once", already_marked)
        response = await _login_2fa(client, token, _code(secret, clock.now))

        assert response.status_code == 401
        assert response.json()["type"].endswith("/mfa-token-invalid")
        assert "access_token" not in response.json()
