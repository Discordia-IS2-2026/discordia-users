"""Conexiones externas del usuario: Spotify (actividad "escuchando ahora").

Flujo web:
  1. POST /users/connections/spotify/start  -> URL de autorizacion (state + PKCE)
  2. Spotify muestra el consentimiento y redirige al callback
  3. GET  /users/connections/spotify/callback (publico, se autentica con `state`)
     canjea el codigo, guarda el refresh token cifrado y vuelve al frontend.

Los endpoints /internal/spotify/* son servicio-a-servicio: los usa
discordia-presence para obtener access tokens y reportar errores. Nunca
devuelven el refresh token.
"""

import hmac
import json
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, Query, Response
from fastapi.responses import RedirectResponse
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import spotify
from app.core.config import settings
from app.core.dependencies import get_current_user_id
from app.core.exceptions import (
    ConnectionNotFound,
    InternalServiceUnauthorized,
    SpotifyDisabled,
    SpotifyOAuthStateInvalid,
    SpotifyOAuthError,
)
from app.core.redis_client import redis_client
from app.db.session import get_db
from app.models.models import ConnectionStatus, UserConnection
from app.schemas.connections import (
    AuthorizeUrlResponse,
    ConnectionResponse,
    ConnectionsResponse,
    InternalRefreshRequest,
    InternalStatusRequest,
    InternalTokenBatchRequest,
    InternalTokenBatchResponse,
    InternalTokenItem,
    UpdateConnectionRequest,
)

logger = logging.getLogger(__name__)

router_connections = APIRouter(prefix="/users/connections", tags=["Connections"])
router_internal_spotify = APIRouter(prefix="/internal/spotify", tags=["Internal"])

SPOTIFY_PROVIDER = "spotify"
# Margen para no entregar un access token que vence en el camino.
_TOKEN_EXPIRY_MARGIN_SECONDS = 30


def _state_key(state: str) -> str:
    return f"spotify_oauth_state:{state}"


def _access_key(user_id: uuid.UUID | str) -> str:
    return f"spotify_access:{user_id}"


def _ensure_spotify_enabled() -> None:
    if not settings.spotify_configured:
        raise SpotifyDisabled()


async def require_internal_token(
    x_internal_token: str | None = Header(default=None),
) -> None:
    """Autentica los endpoints /internal.

    Si INTERNAL_SERVICE_TOKEN no esta configurado se permite el acceso: es la red
    interna de Docker, igual que en los demas servicios. Si esta configurado, el
    header tiene que coincidir.
    """
    expected = settings.internal_service_token
    if not expected:
        return
    if not x_internal_token or not hmac.compare_digest(x_internal_token, expected):
        raise InternalServiceUnauthorized()


async def _take_oauth_state(state: str) -> dict:
    """Lee y borra el state (un solo uso)."""
    key = _state_key(state)
    try:
        raw = await redis_client.getdel(key)
    except AttributeError:  # redis-py muy viejo sin GETDEL
        raw = await redis_client.get(key)
        if raw:
            await redis_client.delete(key)
    if not raw:
        raise SpotifyOAuthStateInvalid()
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError):
        raise SpotifyOAuthStateInvalid() from None
    if not isinstance(payload, dict):
        raise SpotifyOAuthStateInvalid()
    return payload


async def _get_connection(
    db: AsyncSession, user_id: uuid.UUID | str
) -> UserConnection | None:
    result = await db.execute(
        select(UserConnection).where(
            UserConnection.user_id == user_id,
            UserConnection.provider == SPOTIFY_PROVIDER,
        )
    )
    return result.scalars().first()


def _frontend_callback(status: str) -> RedirectResponse:
    base = settings.frontend_base_url.rstrip("/")
    return RedirectResponse(url=f"{base}/settings/security?spotify={status}", status_code=302)


async def _cache_access_token(
    user_id: uuid.UUID | str, access_token: str, expires_in: int
) -> None:
    ttl = max(expires_in - _TOKEN_EXPIRY_MARGIN_SECONDS, 30)
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl)
    payload = json.dumps(
        {"access_token": access_token, "expires_at": expires_at.isoformat()}
    )
    await redis_client.set(_access_key(user_id), payload, ex=ttl)


async def _read_cached_access_token(
    user_id: uuid.UUID | str,
) -> tuple[str, datetime] | None:
    try:
        raw = await redis_client.get(_access_key(user_id))
    except RedisError:
        return None
    if not raw:
        return None
    try:
        payload = json.loads(raw)
        token = payload["access_token"]
        expires_at = datetime.fromisoformat(payload["expires_at"])
    except (KeyError, TypeError, ValueError):
        return None
    if not isinstance(token, str) or not token:
        return None
    return token, expires_at


def _token_item(
    connection: UserConnection,
    *,
    access_token: str | None = None,
    expires_at: datetime | None = None,
    status: str | None = None,
) -> InternalTokenItem:
    return InternalTokenItem(
        user_id=connection.user_id,
        access_token=access_token,
        expires_at=expires_at,
        status=status or connection.status.value,
        show_activity=connection.show_activity,
    )


async def _refresh_connection(
    db: AsyncSession, connection: UserConnection
) -> InternalTokenItem:
    """Pide un access token nuevo a Spotify y actualiza el estado de la conexion."""
    # La sesion de la app expira los objetos al commitear: guardamos el id antes.
    user_id = connection.user_id
    try:
        raw_refresh = spotify.decrypt_refresh_token(connection.refresh_token_encrypted)
        tokens = await spotify.refresh_access_token(raw_refresh)
    except spotify.SpotifyTokenError as exc:
        # invalid_grant: el usuario revoco el acceso desde Spotify.
        if exc.error == "invalid_grant":
            connection.status = ConnectionStatus.needs_reauth
            connection.last_error = "El acceso a Spotify fue revocado. Reconectá tu cuenta."
        else:
            connection.status = ConnectionStatus.error
            connection.last_error = str(exc)[:500]
        await db.commit()
        await db.refresh(connection)
        logger.warning(
            "spotify_refresh_failed",
            extra={"user_id": str(user_id), "spotify_error": exc.error},
        )
        return _token_item(connection, status=connection.status.value)
    except Exception:  # clave de cifrado invalida o dato corrupto
        connection.status = ConnectionStatus.error
        connection.last_error = "No pudimos leer el token guardado. Reconectá tu cuenta."
        await db.commit()
        await db.refresh(connection)
        logger.exception("spotify_refresh_unreadable", extra={"user_id": str(user_id)})
        return _token_item(connection, status=connection.status.value)

    if tokens.refresh_token:
        connection.refresh_token_encrypted = spotify.encrypt_refresh_token(
            tokens.refresh_token
        )
    connection.status = ConnectionStatus.active
    connection.last_error = None
    await db.commit()
    await db.refresh(connection)

    try:
        await _cache_access_token(user_id, tokens.access_token, tokens.expires_in)
    except RedisError:
        logger.warning("spotify_token_cache_unavailable", extra={"user_id": str(user_id)})

    expires_at = datetime.now(timezone.utc) + timedelta(seconds=tokens.expires_in)
    return _token_item(connection, access_token=tokens.access_token, expires_at=expires_at)


@router_connections.get("", response_model=ConnectionsResponse)
async def list_connections(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    connection = await _get_connection(db, current_user_id)
    return ConnectionsResponse(
        spotify_enabled=settings.spotify_configured,
        connections=[ConnectionResponse.model_validate(connection)] if connection else [],
    )


@router_connections.post("/spotify/start", response_model=AuthorizeUrlResponse)
async def start_spotify_connection(
    current_user_id: str = Depends(get_current_user_id),
):
    _ensure_spotify_enabled()
    code_verifier, code_challenge = spotify.generate_pkce()
    state = secrets.token_urlsafe(32)
    payload = json.dumps({"user_id": current_user_id, "code_verifier": code_verifier})

    try:
        await redis_client.set(
            _state_key(state), payload, ex=settings.spotify_oauth_state_ttl_seconds
        )
    except RedisError:
        raise SpotifyOAuthError(
            "No pudimos iniciar la conexión con Spotify. Intentá de nuevo."
        ) from None

    return AuthorizeUrlResponse(
        authorize_url=spotify.build_authorize_url(state, code_challenge)
    )


@router_connections.get("/spotify/callback")
async def spotify_callback(
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
):
    """Callback publico de Spotify: se autentica con el `state` de un solo uso."""
    if error:
        return _frontend_callback("denied")
    if not state:
        raise SpotifyOAuthStateInvalid()

    payload = await _take_oauth_state(state)
    user_id = payload.get("user_id")
    code_verifier = payload.get("code_verifier")
    if not isinstance(user_id, str) or not isinstance(code_verifier, str) or not code:
        raise SpotifyOAuthStateInvalid()

    try:
        tokens = await spotify.exchange_code(code, code_verifier)
        profile = await spotify.fetch_profile(tokens.access_token)
        if not tokens.refresh_token:
            raise spotify.SpotifyTokenError("Spotify no devolvió un refresh token.")
    except spotify.SpotifyTokenError as exc:
        logger.warning("spotify_callback_failed", extra={"spotify_error": exc.error})
        return _frontend_callback("error")

    connection = await _get_connection(db, user_id)
    now = datetime.now(timezone.utc)
    encrypted_refresh = spotify.encrypt_refresh_token(tokens.refresh_token)
    if connection is None:
        connection = UserConnection(
            user_id=uuid.UUID(user_id),
            provider=SPOTIFY_PROVIDER,
            provider_user_id=profile.id,
            display_name=profile.display_name,
            refresh_token_encrypted=encrypted_refresh,
            scopes=tokens.scope,
            show_activity=True,
            status=ConnectionStatus.active,
            connected_at=now,
        )
        db.add(connection)
    else:
        connection.provider_user_id = profile.id
        connection.display_name = profile.display_name
        connection.refresh_token_encrypted = encrypted_refresh
        connection.scopes = tokens.scope
        connection.status = ConnectionStatus.active
        connection.last_error = None
        connection.connected_at = now

    await db.commit()
    try:
        await _cache_access_token(user_id, tokens.access_token, tokens.expires_in)
    except RedisError:
        pass
    return _frontend_callback("connected")


@router_connections.patch("/spotify", response_model=ConnectionResponse)
async def update_spotify_connection(
    request: UpdateConnectionRequest,
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    connection = await _get_connection(db, current_user_id)
    if connection is None:
        raise ConnectionNotFound()
    connection.show_activity = request.show_activity
    await db.commit()
    await db.refresh(connection)
    return ConnectionResponse.model_validate(connection)


@router_connections.delete("/spotify", status_code=204)
async def delete_spotify_connection(
    current_user_id: str = Depends(get_current_user_id),
    db: AsyncSession = Depends(get_db),
):
    connection = await _get_connection(db, current_user_id)
    if connection is None:
        raise ConnectionNotFound()
    await db.delete(connection)
    await db.commit()
    try:
        await redis_client.delete(_access_key(current_user_id))
    except RedisError:
        pass
    return Response(status_code=204)


@router_internal_spotify.post(
    "/tokens",
    response_model=InternalTokenBatchResponse,
    dependencies=[Depends(require_internal_token)],
)
async def internal_tokens(
    request: InternalTokenBatchRequest,
    db: AsyncSession = Depends(get_db),
):
    """Access tokens vigentes para un lote de usuarios (refresca si hace falta)."""
    result = await db.execute(
        select(UserConnection).where(
            UserConnection.user_id.in_(request.user_ids),
            UserConnection.provider == SPOTIFY_PROVIDER,
        )
    )
    by_user = {connection.user_id: connection for connection in result.scalars().all()}

    tokens: list[InternalTokenItem] = []
    for user_id in request.user_ids:
        connection = by_user.get(user_id)
        if connection is None:
            tokens.append(
                InternalTokenItem(
                    user_id=user_id,
                    access_token=None,
                    expires_at=None,
                    status="missing",
                    show_activity=False,
                )
            )
            continue
        if connection.status == ConnectionStatus.needs_reauth:
            tokens.append(_token_item(connection))
            continue

        cached = await _read_cached_access_token(user_id)
        if cached is not None:
            access_token, expires_at = cached
            tokens.append(
                _token_item(connection, access_token=access_token, expires_at=expires_at)
            )
            continue

        tokens.append(await _refresh_connection(db, connection))

    return InternalTokenBatchResponse(tokens=tokens)


@router_internal_spotify.post(
    "/refresh",
    response_model=InternalTokenItem,
    dependencies=[Depends(require_internal_token)],
)
async def internal_refresh(
    request: InternalRefreshRequest,
    db: AsyncSession = Depends(get_db),
):
    """Fuerza el refresco de un usuario (p. ej. tras un 401 de Spotify)."""
    connection = await _get_connection(db, request.user_id)
    if connection is None:
        return InternalTokenItem(
            user_id=request.user_id,
            access_token=None,
            expires_at=None,
            status="missing",
            show_activity=False,
        )
    return await _refresh_connection(db, connection)


@router_internal_spotify.post(
    "/status",
    dependencies=[Depends(require_internal_token)],
)
async def internal_status(
    request: InternalStatusRequest,
    db: AsyncSession = Depends(get_db),
):
    """Marca la conexion como needs_reauth/error cuando Spotify la rechaza."""
    connection = await _get_connection(db, request.user_id)
    if connection is None:
        raise ConnectionNotFound()
    connection.status = ConnectionStatus(request.status)
    connection.last_error = request.error
    await db.commit()
    return {"ok": True}
