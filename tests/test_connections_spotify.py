from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import select

from app.core import spotify
from app.core.config import settings
from app.models.models import ConnectionStatus, UserConnection

VALID_PASSWORD = "Abcdefg1"


async def _register(client, name="Ana", email="spotify@test.com"):
    response = await client.post(
        "/auth/register", json={"name": name, "email": email, "password": VALID_PASSWORD}
    )
    assert response.status_code == 201
    body = response.json()
    # La sesion incluye los datos del usuario en `user`; los tests usan su id.
    return {**body, "id": body["user"]["id"]}


def _auth(session):
    return {"Authorization": f"Bearer {session['access_token']}"}


@pytest.fixture
def spotify_config(monkeypatch):
    monkeypatch.setattr(settings, "spotify_enabled", True)
    monkeypatch.setattr(settings, "spotify_client_id", "client-id")
    monkeypatch.setattr(settings, "spotify_client_secret", "client-secret")
    monkeypatch.setattr(
        settings,
        "spotify_redirect_uri",
        "http://127.0.0.1:3000/users/connections/spotify/callback",
    )
    monkeypatch.setattr(
        settings, "spotify_token_encryption_key", Fernet.generate_key().decode()
    )
    return settings


async def _start(client, session):
    response = await client.post(
        "/users/connections/spotify/start", headers=_auth(session)
    )
    assert response.status_code == 200
    url = response.json()["authorize_url"]
    return url, parse_qs(urlsplit(url).query)["state"][0]


def _fake_tokens(refresh="refresh-token", access="access-token"):
    return spotify.SpotifyTokens(
        access_token=access,
        refresh_token=refresh,
        expires_in=3600,
        scope=spotify.SPOTIFY_SCOPES,
    )


@pytest.fixture
def fake_spotify(monkeypatch):
    calls: dict[str, object] = {}

    async def exchange(code, verifier):
        calls["exchange"] = (code, verifier)
        return _fake_tokens()

    async def profile(access_token):
        calls["profile"] = access_token
        return spotify.SpotifyProfile(id="spotify-user", display_name="Ana Spotify")

    monkeypatch.setattr(spotify, "exchange_code", exchange)
    monkeypatch.setattr(spotify, "fetch_profile", profile)
    return calls


class TestConnections:
    async def test_list_requires_session(self, client):
        response = await client.get("/users/connections")
        assert response.status_code == 401

    async def test_list_empty_and_disabled(self, client):
        user = await _register(client)
        response = await client.get("/users/connections", headers=_auth(user))
        assert response.status_code == 200
        assert response.json() == {"spotify_enabled": False, "connections": []}

    async def test_start_returns_authorize_url_with_pkce(self, client, spotify_config):
        user = await _register(client)
        url, state = await _start(client, user)
        params = parse_qs(urlsplit(url).query)

        assert url.startswith("https://accounts.spotify.com/authorize?")
        assert params["client_id"] == ["client-id"]
        assert params["response_type"] == ["code"]
        assert params["state"] == [state]
        assert params["code_challenge_method"] == ["S256"]
        assert params["code_challenge"][0]
        assert params["scope"] == [spotify.SPOTIFY_SCOPES]

    async def test_start_when_disabled_returns_503(self, client):
        user = await _register(client)
        response = await client.post(
            "/users/connections/spotify/start", headers=_auth(user)
        )
        assert response.status_code == 503

    async def test_callback_with_unknown_state_is_invalid(self, client, spotify_config):
        response = await client.get(
            "/users/connections/spotify/callback",
            params={"code": "code", "state": "no-existe"},
        )
        assert response.status_code == 400

    async def test_callback_saves_encrypted_refresh_token_and_redirects(
        self, client, db_session, spotify_config, fake_spotify
    ):
        user = await _register(client)
        _, state = await _start(client, user)

        response = await client.get(
            "/users/connections/spotify/callback",
            params={"code": "auth-code", "state": state},
        )

        assert response.status_code == 302
        assert response.headers["location"] == (
            f"{settings.frontend_base_url}/settings/security?spotify=connected"
        )
        assert fake_spotify["exchange"][0] == "auth-code"
        assert fake_spotify["profile"] == "access-token"

        connection = (
            await db_session.execute(
                select(UserConnection).where(UserConnection.user_id == user["id"])
            )
        ).scalars().one()
        assert connection.provider == "spotify"
        assert connection.provider_user_id == "spotify-user"
        assert connection.display_name == "Ana Spotify"
        assert connection.show_activity is True
        assert connection.status == ConnectionStatus.active
        # El token se guarda cifrado y se puede recuperar.
        assert connection.refresh_token_encrypted != "refresh-token"
        assert spotify.decrypt_refresh_token(connection.refresh_token_encrypted) == "refresh-token"

        listed = await client.get("/users/connections", headers=_auth(user))
        assert listed.status_code == 200
        body = listed.json()
        assert body["spotify_enabled"] is True
        assert body["connections"][0]["display_name"] == "Ana Spotify"
        assert "refresh_token" not in body["connections"][0]

    async def test_callback_state_can_only_be_used_once(
        self, client, spotify_config, fake_spotify
    ):
        user = await _register(client)
        _, state = await _start(client, user)

        first = await client.get(
            "/users/connections/spotify/callback",
            params={"code": "auth-code", "state": state},
        )
        second = await client.get(
            "/users/connections/spotify/callback",
            params={"code": "auth-code", "state": state},
        )

        assert first.status_code == 302
        assert second.status_code == 400

    async def test_callback_access_denied_redirects(self, client, spotify_config):
        response = await client.get(
            "/users/connections/spotify/callback",
            params={"error": "access_denied", "state": "x"},
        )
        assert response.status_code == 302
        assert response.headers["location"].endswith("?spotify=denied")

    async def test_toggle_show_activity_and_disconnect(
        self, client, db_session, spotify_config, fake_spotify
    ):
        user = await _register(client)
        _, state = await _start(client, user)
        await client.get(
            "/users/connections/spotify/callback",
            params={"code": "auth-code", "state": state},
        )

        patched = await client.patch(
            "/users/connections/spotify",
            headers=_auth(user),
            json={"show_activity": False},
        )
        assert patched.status_code == 200
        assert patched.json()["show_activity"] is False

        deleted = await client.delete(
            "/users/connections/spotify", headers=_auth(user)
        )
        assert deleted.status_code == 204

        remaining = (
            await db_session.execute(
                select(UserConnection).where(UserConnection.user_id == user["id"])
            )
        ).scalars().all()
        assert remaining == []

    async def test_patch_without_connection_is_404(self, client, spotify_config):
        user = await _register(client)
        response = await client.patch(
            "/users/connections/spotify",
            headers=_auth(user),
            json={"show_activity": False},
        )
        assert response.status_code == 404


class TestInternalTokens:
    async def _connected_user(self, client, spotify_config, fake_spotify):
        user = await _register(client)
        _, state = await _start(client, user)
        await client.get(
            "/users/connections/spotify/callback",
            params={"code": "auth-code", "state": state},
        )
        return user

    async def test_internal_requires_token_when_configured(
        self, client, spotify_config, fake_spotify, monkeypatch
    ):
        user = await self._connected_user(client, spotify_config, fake_spotify)
        monkeypatch.setattr(settings, "internal_service_token", "s3cret")

        denied = await client.post(
            "/internal/spotify/tokens", json={"user_ids": [user["id"]]}
        )
        allowed = await client.post(
            "/internal/spotify/tokens",
            headers={"x-internal-token": "s3cret"},
            json={"user_ids": [user["id"]]},
        )

        assert denied.status_code == 401
        assert allowed.status_code == 200

    async def test_tokens_returns_cached_access_token(
        self, client, spotify_config, fake_spotify
    ):
        user = await self._connected_user(client, spotify_config, fake_spotify)

        response = await client.post(
            "/internal/spotify/tokens", json={"user_ids": [user["id"]]}
        )

        assert response.status_code == 200
        item = response.json()["tokens"][0]
        assert item["status"] == "active"
        assert item["access_token"] == "access-token"
        assert item["show_activity"] is True

    async def test_tokens_refreshes_when_cache_is_empty(
        self, client, spotify_config, fake_spotify, monkeypatch
    ):
        user = await self._connected_user(client, spotify_config, fake_spotify)
        # Vacia el cache para forzar el refresh.
        from app.core.redis_client import redis_client

        await redis_client.delete(f"spotify_access:{user['id']}")

        async def refreshed(refresh_token):
            assert refresh_token == "refresh-token"
            return _fake_tokens(refresh="refresh-rotado", access="access-nuevo")

        monkeypatch.setattr(spotify, "refresh_access_token", refreshed)

        response = await client.post(
            "/internal/spotify/tokens", json={"user_ids": [user["id"]]}
        )

        item = response.json()["tokens"][0]
        assert item["access_token"] == "access-nuevo"
        assert item["status"] == "active"

    async def test_invalid_grant_marks_needs_reauth(
        self, client, db_session, spotify_config, fake_spotify, monkeypatch
    ):
        user = await self._connected_user(client, spotify_config, fake_spotify)
        from app.core.redis_client import redis_client

        await redis_client.delete(f"spotify_access:{user['id']}")

        async def revoked(refresh_token):
            raise spotify.SpotifyTokenError(
                "revocado", status_code=400, error="invalid_grant"
            )

        monkeypatch.setattr(spotify, "refresh_access_token", revoked)

        response = await client.post(
            "/internal/spotify/tokens", json={"user_ids": [user["id"]]}
        )
        item = response.json()["tokens"][0]
        assert item["status"] == "needs_reauth"
        assert item["access_token"] is None

        connection = (
            await db_session.execute(
                select(UserConnection).where(UserConnection.user_id == user["id"])
            )
        ).scalars().one()
        assert connection.status == ConnectionStatus.needs_reauth

    async def test_tokens_reports_missing_user(self, client, spotify_config):
        response = await client.post(
            "/internal/spotify/tokens",
            json={"user_ids": ["11111111-1111-4111-8111-111111111111"]},
        )
        assert response.status_code == 200
        item = response.json()["tokens"][0]
        assert item["status"] == "missing"
        assert item["access_token"] is None

    async def test_status_endpoint_updates_connection(
        self, client, db_session, spotify_config, fake_spotify
    ):
        user = await self._connected_user(client, spotify_config, fake_spotify)

        response = await client.post(
            "/internal/spotify/status",
            json={
                "user_id": user["id"],
                "status": "error",
                "error": "Spotify devolvió 403",
            },
        )
        assert response.status_code == 200

        connection = (
            await db_session.execute(
                select(UserConnection).where(UserConnection.user_id == user["id"])
            )
        ).scalars().one()
        assert connection.status == ConnectionStatus.error
        assert connection.last_error == "Spotify devolvió 403"
