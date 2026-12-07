"""Cuentas de servicio (bot de musica): claim "bot" en el access token.

La cuenta se marca por configuracion (BOT_ACCOUNT_EMAILS), nunca desde el registro.
Los tokens de las cuentas comunes no cambian: el claim no aparece.
"""

import uuid

import jwt
import pytest
from sqlalchemy import select

from app.core.config import settings
from app.models.models import User

VALID_PASSWORD = "Abcdefg1"
BOT_EMAIL = "musicbot@test.com"


def _claims(token: str) -> dict:
    return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])


async def _register(client, name, email):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201
    return response.json()


async def _login(client, email):
    response = await client.post("/auth/login", json={"email": email, "password": VALID_PASSWORD})
    assert response.status_code == 200
    return response.json()


async def _is_bot(db_session, user_id: str) -> bool:
    user = (
        (await db_session.execute(select(User).where(User.id == uuid.UUID(user_id))))
        .scalars()
        .one()
    )
    await db_session.refresh(user)
    return user.is_bot


@pytest.fixture
def bot_emails(monkeypatch):
    # Mayusculas y espacios a proposito: la comparacion ignora ambos.
    monkeypatch.setattr(settings, "bot_account_emails", f" MusicBot@Test.com , otro@test.com")


class TestBotClaim:
    async def test_cuenta_comun_no_lleva_claim_bot(self, client, bot_emails):
        session = await _register(client, "comun", "comun@test.com")

        assert "bot" not in _claims(session["access_token"])

    async def test_registro_con_email_configurado_marca_la_cuenta(self, client, db_session, bot_emails):
        session = await _register(client, "musicbot", BOT_EMAIL)

        assert _claims(session["access_token"])["bot"] is True
        assert await _is_bot(db_session, session["user"]["id"])

    async def test_cuenta_existente_queda_marcada_al_loguearse(self, client, db_session, monkeypatch):
        # Se registro antes de que su email estuviera en la lista.
        monkeypatch.setattr(settings, "bot_account_emails", "")
        session = await _register(client, "musicbot", BOT_EMAIL)
        assert "bot" not in _claims(session["access_token"])

        monkeypatch.setattr(settings, "bot_account_emails", BOT_EMAIL)
        logged = await _login(client, BOT_EMAIL)

        assert _claims(logged["access_token"])["bot"] is True
        assert await _is_bot(db_session, session["user"]["id"])

    async def test_refresh_toma_el_claim_de_la_base(self, client, db_session, monkeypatch):
        monkeypatch.setattr(settings, "bot_account_emails", "")
        session = await _register(client, "musicbot", BOT_EMAIL)

        # Marcada despues de emitir el refresh token: la renovacion igual trae el claim.
        monkeypatch.setattr(settings, "bot_account_emails", BOT_EMAIL)
        response = await client.post("/auth/refresh", json={"refresh_token": session["refresh_token"]})

        assert response.status_code == 200
        assert _claims(response.json()["access_token"])["bot"] is True
        assert await _is_bot(db_session, session["user"]["id"])

    async def test_sacarla_de_la_lista_no_la_desmarca(self, client, monkeypatch, bot_emails):
        session = await _register(client, "musicbot", BOT_EMAIL)

        monkeypatch.setattr(settings, "bot_account_emails", "")
        response = await client.post("/auth/refresh", json={"refresh_token": session["refresh_token"]})

        assert _claims(response.json()["access_token"])["bot"] is True

    async def test_refresh_de_cuenta_comun_sigue_sin_claim(self, client, bot_emails):
        session = await _register(client, "comun", "comun@test.com")

        response = await client.post("/auth/refresh", json={"refresh_token": session["refresh_token"]})

        assert "bot" not in _claims(response.json()["access_token"])
