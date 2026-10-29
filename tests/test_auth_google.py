import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt import PyJWKClientConnectionError
from sqlalchemy import select

from app.core import google
from app.core.config import settings
from app.models.models import FederatedIdentity, User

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
