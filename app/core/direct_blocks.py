"""Consulta de bloqueos a discordia-messaging (US Amigos).

Los bloqueos de mensajes directos viven en messaging (tabla direct_blocks de
Cassandra). Users no los copia: antes de crear o aceptar una solicitud de
amistad le pregunta a la API publica de messaging, con el JWT del propio
usuario, igual que hace discordia-voice antes de una llamada privada:

    GET {MESSAGING_SERVICE_URL}/direct-messages/blocks/{otro}
    -> { "blocked": <yo lo bloquee>, "canSend": <ninguno bloqueo al otro> }

`canSend == false` significa que hay un bloqueo en cualquiera de los dos
sentidos. No se le dice al usuario quien bloqueo a quien.

Falla CERRADA: si messaging no responde, la solicitud no se crea (503).
"""

from __future__ import annotations

import logging
import uuid

import httpx

from app.core.config import settings
from app.core.exceptions import FriendshipError

logger = logging.getLogger(__name__)


async def is_blocked_either_way(authorization: str, other_user_id: uuid.UUID) -> bool:
    if not settings.messaging_service_url:
        # Solo desarrollo y tests: sin messaging configurado no hay bloqueos que consultar.
        return False

    url = f"{settings.messaging_service_url.rstrip('/')}/direct-messages/blocks/{other_user_id}"
    try:
        async with httpx.AsyncClient(timeout=settings.messaging_request_timeout_seconds) as client:
            response = await client.get(url, headers={"Authorization": authorization})
        response.raise_for_status()
        body = response.json()
        can_send = body.get("canSend") if isinstance(body, dict) else None
        if not isinstance(can_send, bool):
            raise ValueError("respuesta de bloqueo sin canSend")
        return not can_send
    except (httpx.HTTPError, ValueError) as error:
        logger.warning("direct_block_check_failed other=%s error=%s", other_user_id, type(error).__name__)
        raise FriendshipError(
            503,
            "block_check_unavailable",
            "No se pudo verificar la relacion con ese usuario. Intenta de nuevo en unos segundos.",
        ) from None
