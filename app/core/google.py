"""Validacion del ID token que devuelve "Iniciar sesion con Google".

Web (Google Identity Services) y Android (Google Sign-In) obtienen un ID token
firmado por Google y lo mandan a POST /auth/google. Aca se verifica la firma con
las claves publicas de Google (cacheadas una hora) y los claims aud, iss y exp.
"""

from dataclasses import dataclass

import jwt
from jwt import PyJWKClient, PyJWKClientConnectionError

from app.core.config import settings
from app.core.exceptions import IdentityProviderUnavailable, InvalidGoogleToken

GOOGLE_PROVIDER = "google"
GOOGLE_ISSUERS = ("accounts.google.com", "https://accounts.google.com")


@dataclass(frozen=True)
class GoogleIdentity:
    subject: str
    email: str
    name: str | None
    given_name: str | None
    picture: str | None


_jwk_client = PyJWKClient(
    settings.google_certs_url,
    cache_jwk_set=True,
    lifespan=3600,
    timeout=settings.google_certs_timeout_seconds,
)


def verify_google_id_token(raw_token: str) -> GoogleIdentity:
    """Sincronica (bloquea en la descarga de las claves): llamar con run_in_threadpool."""
    client_ids = settings.google_client_id_list
    if not client_ids:
        # Sin client IDs configurados el login con Google no esta disponible.
        raise IdentityProviderUnavailable()

    try:
        signing_key = _jwk_client.get_signing_key_from_jwt(raw_token)
    except PyJWKClientConnectionError as exc:
        # CA3: Google no responde.
        raise IdentityProviderUnavailable() from exc
    except jwt.PyJWTError as exc:
        raise InvalidGoogleToken() from exc

    try:
        payload = jwt.decode(
            raw_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=client_ids,
            issuer=GOOGLE_ISSUERS,
            options={"require": ["sub", "email", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise InvalidGoogleToken() from exc

    # Sin email verificado no se puede vincular por email a una cuenta existente (CA2)
    # sin abrir la puerta a que alguien se quede con una cuenta ajena.
    if payload.get("email_verified") is not True:
        raise InvalidGoogleToken()

    return GoogleIdentity(
        subject=str(payload["sub"]),
        email=str(payload["email"]),
        name=payload.get("name"),
        given_name=payload.get("given_name"),
        picture=payload.get("picture"),
    )
