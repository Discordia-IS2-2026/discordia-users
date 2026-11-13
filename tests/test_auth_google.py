import logging
import time
import uuid
from datetime import datetime, timezone

import jwt
import pyotp
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClientConnectionError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import auth as auth_api
from app.api.two_factor import _manage_key
from app.core import google, rate_limit
from app.core.config import settings
from app.core.security import hash_password
from app.core.two_factor import TOTP_PERIOD_SECONDS, encrypt_secret, generate_totp_secret, get_clock
from app.main import app
from app.models.models import FederatedIdentity, RefreshToken, TwoFactorStatus, User, UserTwoFactor

CLIENT_ID = "test-client.apps.googleusercontent.com"
VALID_PASSWORD = "Abcdefg1"

_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _SigningKey:
    key = _private_key.public_key()


@pytest.fixture(autouse=True)
def fake_google(monkeypatch):
    """Reemplaza la descarga de las claves de Google por la clave de prueba."""
    monkeypatch.setattr(settings, "google_client_ids", CLIENT_ID)
    monkeypatch.setattr(google._jwk_client, "get_signing_key_from_jwt", lambda _token: _SigningKey())


def _id_token(sub="google-sub-1", email="ana@gmail.com", **overrides):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "sub": sub,
        "email": email,
        "email_verified": True,
        "name": "Ana Pérez",
        "given_name": "Ana",
        "picture": "https://lh3.googleusercontent.com/a/foto",
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    return jwt.encode(claims, _private_key, algorithm="RS256")


async def _google_login(client, token):
    return await client.post("/auth/google", json={"id_token": token})


async def _complete(client, signup_token, name):
    return await client.post("/auth/google/complete", json={"signup_token": signup_token, "name": name})


class TestCuentaNueva:
    async def test_primer_login_pide_nombre_de_usuario(self, client, db_session):
        response = await _google_login(client, _id_token())

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "username_required"
        assert body["email"] == "ana@gmail.com"
        assert body["suggested_name"] == "Ana"
        assert body["avatar_url"] == "https://lh3.googleusercontent.com/a/foto"
        assert body["signup_token"]
        # Todavia no se creo la cuenta.
        assert (await db_session.execute(select(User))).scalars().first() is None

    async def test_completar_crea_la_cuenta_y_devuelve_sesion(self, client, db_session):
        """CA1: crea una cuenta asociada al email del proveedor con sesion activa."""
        signup = (await _google_login(client, _id_token())).json()

        response = await _complete(client, signup["signup_token"], "  ana_dev  ")

        assert response.status_code == 201
        body = response.json()
        assert body["user"]["name"] == "ana_dev"
        assert body["user"]["email"] == "ana@gmail.com"
        assert body["access_token"] and body["refresh_token"]

        user = (await db_session.execute(select(User))).scalars().one()
        assert user.password_hash is None
        assert user.avatar_url == "https://lh3.googleusercontent.com/a/foto"
        identity = (await db_session.execute(select(FederatedIdentity))).scalars().one()
        assert (identity.provider, identity.provider_subject, identity.user_id) == ("google", "google-sub-1", user.id)

    async def test_segundo_login_entra_directo(self, client):
        signup = (await _google_login(client, _id_token())).json()
        created = (await _complete(client, signup["signup_token"], "ana_dev")).json()

        response = await _google_login(client, _id_token())

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "authenticated"
        assert body["session"]["user"]["id"] == created["user"]["id"]

    async def test_nombre_en_uso_devuelve_409(self, client):
        await client.post(
            "/auth/register", json={"name": "ocupado", "email": "otro@test.com", "password": VALID_PASSWORD}
        )
        signup = (await _google_login(client, _id_token())).json()

        response = await _complete(client, signup["signup_token"], "ocupado")

        assert response.status_code == 409

    async def test_sugerencia_evita_nombres_en_uso(self, client):
        await client.post(
            "/auth/register", json={"name": "Ana", "email": "otra.ana@test.com", "password": VALID_PASSWORD}
        )

        body = (await _google_login(client, _id_token())).json()

        assert body["suggested_name"].startswith("Ana")
        assert body["suggested_name"] != "Ana"

    async def test_username_check(self, client):
        await client.post(
            "/auth/register", json={"name": "ocupado", "email": "otro@test.com", "password": VALID_PASSWORD}
        )
        signup_token = (await _google_login(client, _id_token())).json()["signup_token"]

        taken = await client.post(
            "/auth/google/username-check", json={"signup_token": signup_token, "name": "ocupado"}
        )
        free = await client.post(
            "/auth/google/username-check", json={"signup_token": signup_token, "name": "libre"}
        )

        assert taken.json() == {"name": "ocupado", "available": False}
        assert free.json() == {"name": "libre", "available": True}

    async def test_username_check_exige_signup_token(self, client):
        response = await client.post(
            "/auth/google/username-check", json={"signup_token": "basura", "name": "x"}
        )

        assert response.status_code == 401

    async def test_complete_rechaza_un_access_token(self, client):
        session = (
            await client.post(
                "/auth/register", json={"name": "x", "email": "x@test.com", "password": VALID_PASSWORD}
            )
        ).json()

        response = await _complete(client, session["access_token"], "nuevo")

        assert response.status_code == 401

    async def test_doble_envio_de_complete_no_duplica_la_cuenta(self, client, db_session):
        signup_token = (await _google_login(client, _id_token())).json()["signup_token"]

        first = await _complete(client, signup_token, "ana_dev")
        second = await _complete(client, signup_token, "ana_dev")

        assert first.status_code == 201
        assert second.status_code == 201
        assert second.json()["user"]["id"] == first.json()["user"]["id"]
        assert len((await db_session.execute(select(User))).scalars().all()) == 1


class TestCuentaExistente:
    async def test_vincula_por_email_sin_pedir_contrasena(self, client, db_session):
        """CA2: vincula la identidad federada a la cuenta existente y lo autentica."""
        registered = (
            await client.post(
                "/auth/register",
                json={"name": "ana", "email": "Ana@Gmail.com", "password": VALID_PASSWORD},
            )
        ).json()

        response = await _google_login(client, _id_token(email="ana@gmail.com"))

        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "authenticated"
        assert body["session"]["user"]["id"] == registered["user"]["id"]
        identity = (await db_session.execute(select(FederatedIdentity))).scalars().one()
        assert str(identity.user_id) == registered["user"]["id"]

    async def test_la_contrasena_sigue_funcionando_despues_de_vincular(self, client):
        await client.post(
            "/auth/register", json={"name": "ana", "email": "ana@gmail.com", "password": VALID_PASSWORD}
        )
        await _google_login(client, _id_token())

        response = await client.post("/auth/login", json={"email": "ana@gmail.com", "password": VALID_PASSWORD})

        assert response.status_code == 200

    async def test_cuenta_suspendida_no_se_vincula(self, client, db_session):
        registered = (
            await client.post(
                "/auth/register", json={"name": "ana", "email": "ana@gmail.com", "password": VALID_PASSWORD}
            )
        ).json()
        user = await db_session.get(User, uuid.UUID(registered["user"]["id"]))
        user.status = "suspended"
        await db_session.commit()

        response = await _google_login(client, _id_token())

        assert response.status_code == 403
        assert response.json()["type"] == "https://api.discordia.com/problems/account-suspended"
        assert (await db_session.execute(select(FederatedIdentity))).scalars().first() is None


class TestCuentaSinContrasena:
    async def test_login_con_contrasena_devuelve_credenciales_invalidas(self, client):
        signup_token = (await _google_login(client, _id_token())).json()["signup_token"]
        await _complete(client, signup_token, "ana_dev")

        response = await client.post("/auth/login", json={"email": "ana@gmail.com", "password": VALID_PASSWORD})

        assert response.status_code == 401
        assert response.json()["type"] == "https://api.discordia.com/problems/invalid-credentials"


class TestTokenInvalido:
    @pytest.mark.parametrize(
        "overrides",
        [
            {"aud": "otra-app.apps.googleusercontent.com"},
            {"iss": "https://evil.example.com"},
            {"exp": int(time.time()) - 10},
            {"email_verified": False},
        ],
    )
    async def test_rechaza_tokens_que_no_son_validos(self, client, overrides):
        response = await _google_login(client, _id_token(**overrides))

        assert response.status_code == 401
        assert response.json()["type"] == "https://api.discordia.com/problems/invalid-google-token"

    async def test_rechaza_firma_de_otra_clave(self, client):
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = int(time.time())
        token = jwt.encode(
            {"iss": "accounts.google.com", "aud": CLIENT_ID, "sub": "x", "email": "x@gmail.com",
             "email_verified": True, "iat": now, "exp": now + 60},
            other_key,
            algorithm="RS256",
        )

        response = await _google_login(client, token)

        assert response.status_code == 401


class TestProveedorNoDisponible:
    async def test_google_caido_devuelve_503(self, client, monkeypatch):
        """CA3: el proveedor no responde."""

        def _unreachable(_token):
            raise PyJWKClientConnectionError("timeout")

        monkeypatch.setattr(google._jwk_client, "get_signing_key_from_jwt", _unreachable)

        response = await _google_login(client, _id_token())

        assert response.status_code == 503
        assert response.json()["type"] == "https://api.discordia.com/problems/identity-provider-unavailable"

    async def test_sin_client_ids_configurados_devuelve_503(self, client, monkeypatch):
        monkeypatch.setattr(settings, "google_client_ids", "")

        response = await _google_login(client, _id_token())

        assert response.status_code == 503


MFA_KEYS = {"mfa_required", "mfa_token", "expires_in"}
SESSION_KEYS = {"user", "access_token", "refresh_token", "expires_in"}


@pytest.fixture
def clock():
    """Reloj del 2FA controlable (confirm y login/2fa lo usan)."""

    class Clock:
        now = time.time()

    async def override():
        return lambda: Clock.now

    app.dependency_overrides[get_clock] = override
    yield Clock
    app.dependency_overrides.pop(get_clock, None)


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


async def _register(client, email="ana@gmail.com", name="ana"):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201
    return response.json()


async def _enable_two_factor(client, session, clock):
    """Activa el 2FA en clock.now (consume ese paso) y avanza un paso."""
    secret = (
        await client.post("/auth/2fa/setup", headers=_auth(session), json={"password": VALID_PASSWORD})
    ).json()["secret"]
    confirmed = await client.post(
        "/auth/2fa/confirm", headers=_auth(session), json={"code": pyotp.TOTP(secret).at(clock.now)}
    )
    assert confirmed.status_code == 200
    clock.now += TOTP_PERIOD_SECONDS
    return secret, confirmed.json()["recovery_codes"]


async def _activate_two_factor_in_db(db_session, user_id):
    """2FA activo directo en la base, para cuentas sin contraseña (el setup la pide)."""
    db_session.add(
        UserTwoFactor(
            user_id=uuid.UUID(user_id),
            status=TwoFactorStatus.active,
            secret_encrypted=encrypt_secret(generate_totp_secret()),
            enabled_at=datetime.now(timezone.utc),
        )
    )
    await db_session.commit()


async def _create_google_account(client):
    signup_token = (await _google_login(client, _id_token())).json()["signup_token"]
    created = await _complete(client, signup_token, "ana_dev")
    assert created.status_code == 201
    return signup_token, created.json()


async def _suspend(db_session, user_id):
    user = await db_session.get(User, uuid.UUID(user_id))
    user.status = "suspended"
    await db_session.commit()


def _lose_the_race_once(monkeypatch):
    """La primera busqueda no encuentra la cuenta: el alta choca con la que ya existe,
    como si otro request la hubiera creado entre la busqueda y el insert."""
    real_find = auth_api._find_or_link_google_user
    calls = []

    async def find(db, subject, email):
        calls.append(subject)
        return None if len(calls) == 1 else await real_find(db, subject, email)

    monkeypatch.setattr(auth_api, "_find_or_link_google_user", find)


async def _refresh_tokens(db_session):
    return (await db_session.execute(select(RefreshToken))).scalars().all()


class TestGoogleConDosPasos:
    async def test_cuenta_vinculada_recibe_el_desafio_y_no_la_sesion(self, client, db_session, clock):
        registered = await _register(client)
        await _google_login(client, _id_token())
        await _enable_two_factor(client, registered, clock)
        tokens_before = len(await _refresh_tokens(db_session))

        response = await _google_login(client, _id_token())

        assert response.status_code == 200
        body = response.json()
        assert set(body) == MFA_KEYS | {"status"}
        assert body["status"] == "mfa_required"
        assert body["mfa_required"] is True
        assert body["expires_in"] == 300
        assert len(await _refresh_tokens(db_session)) == tokens_before

    async def test_vincular_por_email_devuelve_el_desafio_y_guarda_el_vinculo(
        self, client, db_session, clock
    ):
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)

        response = await _google_login(client, _id_token())

        assert response.json()["status"] == "mfa_required"
        identity = (await db_session.execute(select(FederatedIdentity))).scalars().one()
        assert str(identity.user_id) == registered["user"]["id"]

    async def test_el_vinculo_guardado_no_se_duplica_en_el_siguiente_login(
        self, client, db_session, clock
    ):
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)

        await _google_login(client, _id_token())
        response = await _google_login(client, _id_token(email="ana.nuevo@gmail.com"))

        # Con otro email solo puede entrar por el vinculo guardado.
        assert response.json()["status"] == "mfa_required"
        assert len((await db_session.execute(select(FederatedIdentity))).scalars().all()) == 1

    async def test_dos_vinculos_simultaneos_no_rompen_el_login(
        self, client, db_session, clock, monkeypatch
    ):
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)
        real_commit = AsyncSession.commit
        raced = []

        async def losing_commit(session):
            if session is db_session or raced:
                return await real_commit(session)
            raced.append(True)
            await session.rollback()
            db_session.add(
                FederatedIdentity(
                    user_id=uuid.UUID(registered["user"]["id"]),
                    provider=google.GOOGLE_PROVIDER,
                    provider_subject="google-sub-1",
                    email="ana@gmail.com",
                )
            )
            await real_commit(db_session)
            raise IntegrityError("insert", {}, Exception("duplicate key"))

        monkeypatch.setattr(AsyncSession, "commit", losing_commit)

        response = await _google_login(client, _id_token())

        assert raced
        assert response.status_code == 200
        assert response.json()["status"] == "mfa_required"

    async def test_complete_que_vincula_por_email_devuelve_el_desafio(
        self, client, db_session, clock
    ):
        signup_token = (await _google_login(client, _id_token())).json()["signup_token"]
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)

        response = await _complete(client, signup_token, "ana_dev")

        assert response.status_code == 201
        assert set(response.json()) == MFA_KEYS
        identity = (await db_session.execute(select(FederatedIdentity))).scalars().one()
        assert str(identity.user_id) == registered["user"]["id"]

    async def test_doble_envio_de_complete_con_2fa_devuelve_el_desafio(self, client, db_session):
        signup_token, created = await _create_google_account(client)
        await _activate_two_factor_in_db(db_session, created["user"]["id"])

        response = await _complete(client, signup_token, "ana_dev")

        assert response.status_code == 201
        assert set(response.json()) == MFA_KEYS

    async def test_carrera_en_complete_con_2fa_devuelve_el_desafio(
        self, client, clock, monkeypatch
    ):
        signup_token = (await _google_login(client, _id_token())).json()["signup_token"]
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)
        _lose_the_race_once(monkeypatch)

        response = await _complete(client, signup_token, "ana_dev")

        assert response.status_code == 201
        assert set(response.json()) == MFA_KEYS

    async def test_el_log_tiene_el_usuario_y_ningun_token(self, client, clock, caplog):
        registered = await _register(client)
        await _enable_two_factor(client, registered, clock)

        with caplog.at_level(logging.INFO, logger="app.api.auth"):
            response = await _google_login(client, _id_token())

        assert f"se pide el segundo factor: user_id={registered['user']['id']}" in caplog.text
        assert response.json()["mfa_token"] not in caplog.text

    async def test_el_openapi_documenta_las_variantes(self, client):
        paths = (await client.get("/openapi.json")).json()["paths"]

        def variants(path, status):
            schema = paths[path]["post"]["responses"][status]["content"]["application/json"]["schema"]
            return {option["$ref"].rsplit("/", 1)[-1] for option in schema["anyOf"]}

        assert variants("/auth/google", "200") == {
            "GoogleAuthenticated",
            "GoogleUsernameRequired",
            "GoogleMfaRequired",
        }
        assert variants("/auth/google/complete", "201") == {"AuthSession", "MfaChallengeResponse"}


class TestMfaTokenDeGoogle:
    async def _challenge(self, client, clock):
        registered = await _register(client)
        secret, recovery_codes = await _enable_two_factor(client, registered, clock)
        token = (await _google_login(client, _id_token())).json()["mfa_token"]
        return registered, secret, recovery_codes, token

    async def test_completa_el_login_con_totp(self, client, clock):
        registered, secret, _, token = await self._challenge(client, clock)

        response = await client.post(
            "/auth/login/2fa", json={"mfa_token": token, "code": pyotp.TOTP(secret).at(clock.now)}
        )

        assert response.status_code == 200
        body = response.json()
        assert SESSION_KEYS <= set(body)
        assert body["user"]["id"] == registered["user"]["id"]
        assert body["recovery_code_used"] is False

    async def test_completa_el_login_con_un_codigo_de_recuperacion(self, client, clock):
        _, _, recovery_codes, token = await self._challenge(client, clock)

        response = await client.post(
            "/auth/login/2fa", json={"mfa_token": token, "code": recovery_codes[0]}
        )

        assert response.status_code == 200
        assert response.json()["recovery_code_used"] is True
        assert response.json()["recovery_codes_remaining"] == 9

    async def test_es_de_un_solo_uso(self, client, clock):
        _, _, recovery_codes, token = await self._challenge(client, clock)
        await client.post("/auth/login/2fa", json={"mfa_token": token, "code": recovery_codes[0]})

        response = await client.post(
            "/auth/login/2fa", json={"mfa_token": token, "code": recovery_codes[1]}
        )

        assert response.status_code == 401
        assert response.json()["type"] == "https://api.discordia.com/problems/mfa-token-invalid"

    async def test_se_bloquea_a_los_cinco_fallos(self, client, clock):
        _, secret, _, token = await self._challenge(client, clock)
        for _ in range(5):
            failed = await client.post("/auth/login/2fa", json={"mfa_token": token, "code": "000000"})
            assert failed.status_code == 400

        response = await client.post(
            "/auth/login/2fa", json={"mfa_token": token, "code": pyotp.TOTP(secret).at(clock.now)}
        )

        assert response.status_code == 401
        assert response.json()["type"] == "https://api.discordia.com/problems/mfa-token-invalid"


class TestGoogleSinDosPasos:
    async def test_cuenta_nueva_entra_directo(self, client):
        _, created = await _create_google_account(client)

        assert set(created) == SESSION_KEYS

    async def test_un_setup_sin_confirmar_no_pide_codigo(self, client):
        registered = await _register(client)
        await _google_login(client, _id_token())
        await client.post("/auth/2fa/setup", headers=_auth(registered), json={"password": VALID_PASSWORD})

        response = await _google_login(client, _id_token())

        assert response.json()["status"] == "authenticated"


class TestSuspendidaConGoogle:
    async def test_cuenta_vinculada_rechazada_en_google(self, client, db_session):
        _, created = await _create_google_account(client)
        await _suspend(db_session, created["user"]["id"])

        response = await _google_login(client, _id_token())

        assert response.status_code == 403
        assert response.json()["type"] == "https://api.discordia.com/problems/account-suspended"

    async def test_cuenta_vinculada_rechazada_en_complete(self, client, db_session):
        signup_token, created = await _create_google_account(client)
        await _suspend(db_session, created["user"]["id"])

        response = await _complete(client, signup_token, "ana_dev")

        assert response.status_code == 403
        assert response.json()["type"] == "https://api.discordia.com/problems/account-suspended"

    async def test_rechazada_tambien_en_la_carrera_de_complete(self, client, db_session, monkeypatch):
        signup_token, created = await _create_google_account(client)
        await _suspend(db_session, created["user"]["id"])
        _lose_the_race_once(monkeypatch)

        response = await _complete(client, signup_token, "otro_nombre")

        assert response.status_code == 403
        assert response.json()["type"] == "https://api.discordia.com/problems/account-suspended"


class TestDosPasosEnCuentaSoloDeGoogle:
    SETUP_DETAIL = (
        "Tu cuenta usa Google para iniciar sesión. Para protegerla con verificación en "
        "dos pasos, activala en tu cuenta de Google."
    )
    MANAGE_DETAIL = (
        "Tu cuenta usa Google para iniciar sesión y no tiene verificación en dos pasos de "
        "Discordia. Para protegerla, activala en tu cuenta de Google."
    )

    @pytest.mark.parametrize(
        ("path", "detail"),
        [
            ("/auth/2fa/setup", SETUP_DETAIL),
            ("/auth/2fa/recovery-codes", MANAGE_DETAIL),
            ("/auth/2fa/disable", MANAGE_DETAIL),
        ],
    )
    async def test_responde_409_federated_account_sin_tocar_nada(
        self, client, db_session, path, detail
    ):
        _, created = await _create_google_account(client)

        response = await client.post(path, headers=_auth(created), json={"password": VALID_PASSWORD})

        assert response.status_code == 409
        body = response.json()
        assert body["type"] == "https://api.discordia.com/problems/federated-account"
        assert body["title"] == "Federated account"
        assert body["detail"] == detail
        assert "Olvidé mi contraseña" not in body["detail"]
        assert (await db_session.execute(select(UserTwoFactor))).scalars().first() is None
        user = await db_session.get(User, uuid.UUID(created["user"]["id"]))
        assert user.password_hash is None
        assert await rate_limit.failures(_manage_key(user.id)) == 0

    async def test_el_409_no_consume_el_limite_aunque_se_repita(self, client):
        _, created = await _create_google_account(client)

        for _ in range(12):
            response = await client.post(
                "/auth/2fa/setup", headers=_auth(created), json={"password": VALID_PASSWORD}
            )
            assert response.status_code == 409

    async def test_el_openapi_documenta_el_409(self, client):
        paths = (await client.get("/openapi.json")).json()["paths"]

        for path in ("/auth/2fa/setup", "/auth/2fa/recovery-codes", "/auth/2fa/disable"):
            assert "federated-account" in paths[path]["post"]["responses"]["409"]["description"]

    async def test_al_definir_una_contrasena_puede_activar_el_2fa(self, client, db_session, clock):
        _, created = await _create_google_account(client)
        user = await db_session.get(User, uuid.UUID(created["user"]["id"]))
        user.password_hash = hash_password(VALID_PASSWORD)
        await db_session.commit()

        await _enable_two_factor(client, created, clock)

        assert (await _google_login(client, _id_token())).json()["status"] == "mfa_required"


class TestHasPassword:
    async def _me(self, client, session):
        response = await client.get("/users/me", headers=_auth(session))
        assert response.status_code == 200
        return response.json()

    async def test_cuenta_con_contrasena(self, client):
        registered = await _register(client)

        assert (await self._me(client, registered))["has_password"] is True

    async def test_cuenta_con_contrasena_vinculada_a_google(self, client):
        await _register(client)
        session = (await _google_login(client, _id_token())).json()["session"]

        assert (await self._me(client, session))["has_password"] is True

    async def test_cuenta_solo_de_google(self, client):
        _, created = await _create_google_account(client)

        assert (await self._me(client, created))["has_password"] is False

    async def test_pasa_a_true_al_definir_una_contrasena(self, client, db_session):
        _, created = await _create_google_account(client)
        user = await db_session.get(User, uuid.UUID(created["user"]["id"]))
        user.password_hash = hash_password(VALID_PASSWORD)
        await db_session.commit()

        assert (await self._me(client, created))["has_password"] is True

    async def test_put_me_tambien_lo_trae(self, client):
        _, created = await _create_google_account(client)

        response = await client.put(
            "/users/me",
            headers=_auth(created),
            json={"name": "ana_dev", "bio": None, "avatar_url": None},
        )

        assert response.status_code == 200
        assert response.json()["has_password"] is False

    async def test_no_aparece_en_perfiles_de_otros(self, client):
        _, google_account = await _create_google_account(client)
        other = await _register(client, email="otro@test.com", name="otro")
        google_id = google_account["user"]["id"]

        public = await client.get(f"/users/{google_id}", headers=_auth(other))
        lookup = await client.get("/users", params={"ids": google_id}, headers=_auth(other))

        assert public.status_code == 200
        assert "has_password" not in public.json()
        assert "two_factor_enabled" not in public.json()
        assert lookup.status_code == 200
        assert [profile["id"] for profile in lookup.json()] == [google_id]
        assert all("has_password" not in profile for profile in lookup.json())

    async def test_el_openapi_lo_documenta_solo_en_el_perfil_propio(self, client):
        schemas = (await client.get("/openapi.json")).json()["components"]["schemas"]

        assert schemas["UserProfileResponse"]["properties"]["has_password"]["type"] == "boolean"
        assert "description" in schemas["UserProfileResponse"]["properties"]["has_password"]
        assert "has_password" not in schemas["PublicUserResponse"]["properties"]
        assert "has_password" not in schemas["PublicUserProfileResponse"]["properties"]
