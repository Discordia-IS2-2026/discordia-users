"""Cliente minimo de la Web API de Spotify para la actividad "escuchando ahora".

Solo cubre lo que necesita Discordia: armar la URL de autorizacion (OAuth con
PKCE), canjear el codigo, refrescar el access token y leer el perfil. No reproduce
audio ni pide permisos de escritura.

Los tokens nunca se loguean. El refresh token se guarda cifrado con Fernet en
discordia-users (SPOTIFY_TOKEN_ENCRYPTION_KEY); el access token solo se cachea en
Redis con TTL corto.
"""

import base64
import hashlib
import secrets
from dataclasses import dataclass
from urllib.parse import urlencode

import httpx
from cryptography.fernet import Fernet

from app.core.config import settings


# Permisos minimos: la cancion/episodio actual, el estado de reproduccion y el
# perfil publico (para guardar el id y el nombre para mostrar).
SPOTIFY_SCOPES = (
    "user-read-currently-playing user-read-playback-state user-read-private"
)

# Spotify exige un code_verifier de entre 43 y 128 caracteres.
_PKCE_VERIFIER_BYTES = 64


@dataclass(frozen=True)
class SpotifyTokens:
    access_token: str
    refresh_token: str | None
    expires_in: int
    scope: str


@dataclass(frozen=True)
class SpotifyProfile:
    id: str
    display_name: str | None


class SpotifyTokenError(Exception):
    """Spotify rechazo el pedido de token (o el perfil) o no respondio."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error: str | None = None,
        retry_after: int | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error = error
        self.retry_after = retry_after


def generate_pkce() -> tuple[str, str]:
    """Devuelve (code_verifier, code_challenge) para el flujo OAuth con PKCE."""
    verifier = secrets.token_urlsafe(_PKCE_VERIFIER_BYTES)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(state: str, code_challenge: str) -> str:
    query = urlencode(
        {
            "response_type": "code",
            "client_id": settings.spotify_client_id,
            "redirect_uri": settings.spotify_redirect_uri,
            "scope": SPOTIFY_SCOPES,
            "state": state,
            "code_challenge_method": "S256",
            "code_challenge": code_challenge,
        }
    )
    return f"{settings.spotify_accounts_base_url.rstrip('/')}/authorize?{query}"


def encrypt_refresh_token(raw_token: str) -> str:
    """Cifra el refresh token con la clave dedicada de Spotify (Fernet)."""
    return Fernet(settings.spotify_token_encryption_key.encode("utf-8")).encrypt(
        raw_token.encode("utf-8")
    ).decode("ascii")


def decrypt_refresh_token(encrypted_token: str) -> str:
    return (
        Fernet(settings.spotify_token_encryption_key.encode("utf-8"))
        .decrypt(encrypted_token.encode("ascii"))
        .decode("utf-8")
    )


def _retry_after(response: httpx.Response) -> int | None:
    value = response.headers.get("Retry-After")
    if not value:
        return None
    try:
        return max(int(value), 1)
    except ValueError:
        return None


def _error_message(response: httpx.Response) -> tuple[str | None, str]:
    """Extrae (error, description) del cuerpo JSON de Spotify si es posible."""
    try:
        body = response.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        return None, "Spotify no respondió correctamente."
    error = body.get("error")
    description = body.get("error_description") or body.get("message")
    error_code = error if isinstance(error, str) else None
    if isinstance(description, str) and description:
        return error_code, description
    if error_code:
        return error_code, f"Spotify devolvió el error '{error_code}'."
    return None, "Spotify no respondió correctamente."


async def _post_token(data: dict[str, str]) -> SpotifyTokens:
    try:
        async with httpx.AsyncClient(
            timeout=settings.spotify_request_timeout_seconds
        ) as client:
            response = await client.post(
                f"{settings.spotify_accounts_base_url.rstrip('/')}/api/token",
                data=data,
                auth=(settings.spotify_client_id, settings.spotify_client_secret),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
    except httpx.HTTPError as exc:
        raise SpotifyTokenError(
            "No pudimos contactar a Spotify. Intentá de nuevo en unos minutos."
        ) from exc

    if response.status_code >= 400:
        error, description = _error_message(response)
        raise SpotifyTokenError(
            description,
            status_code=response.status_code,
            error=error,
            retry_after=_retry_after(response),
        )

    try:
        body = response.json()
    except ValueError as exc:
        raise SpotifyTokenError("Spotify devolvió una respuesta inválida.") from exc

    access_token = body.get("access_token")
    if not isinstance(access_token, str) or not access_token:
        raise SpotifyTokenError("Spotify no devolvió un access token.")

    return SpotifyTokens(
        access_token=access_token,
        refresh_token=body.get("refresh_token"),
        expires_in=int(body.get("expires_in") or 3600),
        scope=body.get("scope") or SPOTIFY_SCOPES,
    )


async def exchange_code(code: str, code_verifier: str) -> SpotifyTokens:
    """Canjea el `code` del callback por el primer par de tokens."""
    return await _post_token(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": settings.spotify_redirect_uri,
            "code_verifier": code_verifier,
            "client_id": settings.spotify_client_id,
        }
    )


async def refresh_access_token(refresh_token: str) -> SpotifyTokens:
    """Pide un access token nuevo. Spotify puede rotar el refresh token."""
    return await _post_token(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": settings.spotify_client_id,
        }
    )


async def fetch_profile(access_token: str) -> SpotifyProfile:
    """GET /v1/me: id estable de Spotify y nombre para mostrar."""
    try:
        async with httpx.AsyncClient(
            timeout=settings.spotify_request_timeout_seconds
        ) as client:
            response = await client.get(
                f"{settings.spotify_api_base_url.rstrip('/')}/v1/me",
                headers={"Authorization": f"Bearer {access_token}"},
            )
    except httpx.HTTPError as exc:
        raise SpotifyTokenError(
            "No pudimos contactar a Spotify. Intentá de nuevo en unos minutos."
        ) from exc

    if response.status_code >= 400:
        error, description = _error_message(response)
        raise SpotifyTokenError(
            description,
            status_code=response.status_code,
            error=error,
            retry_after=_retry_after(response),
        )

    try:
        body = response.json()
    except ValueError as exc:
        raise SpotifyTokenError("Spotify devolvió un perfil inválido.") from exc

    provider_user_id = body.get("id")
    if not isinstance(provider_user_id, str) or not provider_user_id:
        raise SpotifyTokenError("Spotify no devolvió el id de la cuenta.")

    display_name = body.get("display_name")
    return SpotifyProfile(
        id=provider_user_id,
        display_name=display_name if isinstance(display_name, str) else None,
    )
