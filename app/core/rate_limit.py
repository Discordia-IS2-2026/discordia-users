"""Limites de intentos fallidos (2FA) en Redis, por clave: contador con ventana.

FAIL-CLOSED: si Redis no responde se lanza RateLimitUnavailable (503) en lugar de
dejar pasar. Estos limites son la proteccion contra la fuerza bruta de codigos de 6
digitos (10^6 combinaciones): sin el contador, un atacante con la contrasena podria
probar sin limite. Ademas, el mfa_token de un solo uso tambien vive en Redis, asi que
sin Redis no se puede garantizar. (Los endpoints con sesion ya dependen de Redis para
la revocacion de tokens, asi que tampoco cambia su disponibilidad.)
"""

import logging

from redis.exceptions import RedisError

from app.core.exceptions import RateLimitUnavailable
from app.core.redis_client import redis_client

logger = logging.getLogger(__name__)


async def _guard(operation):
    try:
        return await operation
    except RedisError:
        logger.error("Redis no disponible para los limites de 2FA: se rechaza (fail-closed)")
        raise RateLimitUnavailable() from None


async def failures(key: str) -> int:
    value = await _guard(redis_client.get(key))
    return int(value) if value is not None else 0


async def register_failure(key: str, window_seconds: int) -> int:
    """Suma un fallo; la ventana corre desde el primero (EXPIRE NX no la renueva)."""
    count = await _guard(redis_client.incr(key))
    await _guard(redis_client.expire(key, window_seconds, nx=True))
    return int(count)


async def retry_after(key: str) -> int:
    """Segundos hasta que vence la ventana (minimo 1)."""
    ttl = await _guard(redis_client.ttl(key))
    return max(int(ttl), 1)


async def clear(key: str) -> None:
    await _guard(redis_client.delete(key))


async def mark_once(key: str, ttl_seconds: int) -> bool:
    """SET NX con TTL: True la primera vez, False si la clave ya existia."""
    return bool(await _guard(redis_client.set(key, "1", ex=max(ttl_seconds, 1), nx=True)))


async def exists(key: str) -> bool:
    return bool(await _guard(redis_client.exists(key)))
