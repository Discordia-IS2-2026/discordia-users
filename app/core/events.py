"""Eventos de dominio de discordia-users publicados en RabbitMQ (patron outbox).

Flujo completo (ver docs/EVENTOS_RABBITMQ.md):

1. El endpoint cambia la base y, en la MISMA sesion, llama a `enqueue_event`.
   Al hacer commit quedan el cambio y el evento, o ninguno de los dos.
2. `OutboxRelay` corre en segundo plano (arranca en el lifespan de app/main.py).
   Toma la fila mas vieja con `FOR UPDATE SKIP LOCKED` (varias replicas no
   publican la misma), la manda con `RabbitPublisher` y la borra.
3. Si RabbitMQ no confirma, la fila se reprograma con backoff exponencial
   (1s, 2s, 4s... hasta 5 min) y el relay deja de insistir hasta la proxima vuelta.

Garantia: al menos una vez. Un corte entre la confirmacion del broker y el
commit del DELETE puede publicar dos veces el mismo evento, con el mismo
eventId: los consumidores (discordia-notifications) descartan duplicados.

El orden entre eventos NO esta garantizado (un evento reprogramado puede salir
despues de otro mas nuevo). Por eso los eventos de amistad son avisos: el
cliente vuelve a pedir el estado a la API en vez de aplicar el evento a ciegas.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Protocol

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models.models import OutboxEvent

logger = logging.getLogger(__name__)

MAX_BACKOFF_SECONDS = 300


def enqueue_event(db: AsyncSession, event_type: str, payload: dict) -> OutboxEvent:
    """Agrega el evento a la transaccion en curso. NO hace commit: lo hace quien llama,
    junto con el cambio que lo origina."""
    event = OutboxEvent(
        id=uuid.uuid4(),
        type=event_type,
        payload=payload,
        occurred_at=datetime.now(timezone.utc),
        attempts=0,
    )
    db.add(event)
    return event


@dataclass(frozen=True)
class PublishableEvent:
    event_id: str
    type: str
    occurred_at: datetime
    payload: dict

    def body(self) -> bytes:
        """Sobre del mensaje, el mismo formato que usan servers y voice:
        { eventId, type, occurredAt, payload }. Los datos de negocio van en payload."""
        return json.dumps(
            {
                "eventId": self.event_id,
                "type": self.type,
                "occurredAt": self.occurred_at.isoformat().replace("+00:00", "Z"),
                "payload": self.payload,
            },
            separators=(",", ":"),
        ).encode("utf-8")


class EventPublisher(Protocol):
    async def publish(self, event: PublishableEvent) -> None: ...

    async def close(self) -> None: ...


class RabbitPublisher:
    """Publica en un exchange topic durable con confirmacion del broker.

    - routing key = tipo del evento (friend.request.created, ...): cada consumidor
      enlaza su cola solo a los tipos que le interesan.
    - mensajes persistentes (delivery_mode=2): sobreviven a un reinicio del broker
      si la cola es durable.
    - mandatory + on_return_raises: si ninguna cola esta enlazada a esa routing key,
      RabbitMQ devuelve el mensaje y el publish falla. La fila sigue en el outbox
      hasta que el consumidor declare su cola (mismo criterio que servers).
    - publisher_confirms: `publish` recien vuelve cuando el broker lo guardo.

    Ante cualquier error se descarta la conexion; la proxima publicacion abre una nueva.
    """

    def __init__(self, url: str, exchange: str, timeout_seconds: float) -> None:
        self._url = url
        self._exchange_name = exchange
        self._timeout = timeout_seconds
        self._connection = None
        self._exchange = None
        self._lock = asyncio.Lock()

    async def _get_exchange(self):
        # Import diferido: aio_pika solo hace falta con RABBITMQ_URL configurado.
        import aio_pika

        if self._exchange is not None and self._connection is not None and not self._connection.is_closed:
            return self._exchange
        self._connection = await aio_pika.connect(self._url, timeout=self._timeout)
        channel = await self._connection.channel(publisher_confirms=True, on_return_raises=True)
        self._exchange = await channel.declare_exchange(
            self._exchange_name, aio_pika.ExchangeType.TOPIC, durable=True
        )
        return self._exchange

    async def publish(self, event: PublishableEvent) -> None:
        import aio_pika

        async with self._lock:
            try:
                exchange = await self._get_exchange()
                await exchange.publish(
                    aio_pika.Message(
                        body=event.body(),
                        content_type="application/json",
                        delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                        message_id=event.event_id,
                        type=event.type,
                        timestamp=event.occurred_at,
                    ),
                    routing_key=event.type,
                    mandatory=True,
                    timeout=self._timeout,
                )
            except BaseException:
                await self._reset()
                raise

    async def _reset(self) -> None:
        connection, self._connection, self._exchange = self._connection, None, None
        if connection is not None:
            try:
                await connection.close()
            except Exception:
                pass

    async def close(self) -> None:
        async with self._lock:
            await self._reset()


def _backoff(attempts: int) -> timedelta:
    return timedelta(seconds=min(MAX_BACKOFF_SECONDS, 2 ** min(attempts, 9)))


class OutboxRelay:
    """Vacia outbox_events hacia el publisher, de a una fila por transaccion."""

    def __init__(
        self,
        sessionmaker: async_sessionmaker,
        publisher: EventPublisher,
        poll_interval_seconds: float = 1.0,
        batch_size: int = 50,
    ) -> None:
        self._sessionmaker = sessionmaker
        self._publisher = publisher
        self._poll_interval = poll_interval_seconds
        self._batch_size = batch_size
        self._task: asyncio.Task | None = None
        self._stopping = asyncio.Event()

    async def publish_next(self) -> str:
        """Publica la proxima fila lista. Devuelve 'published', 'failed' o 'empty'."""
        async with self._sessionmaker() as session:
            async with session.begin():
                now = datetime.now(timezone.utc)
                # SKIP LOCKED: si otra replica tiene tomada una fila, se pasa a la siguiente.
                row = (
                    await session.execute(
                        select(OutboxEvent)
                        .where(or_(OutboxEvent.next_retry_at.is_(None), OutboxEvent.next_retry_at <= now))
                        .order_by(OutboxEvent.created_at, OutboxEvent.id)
                        .limit(1)
                        .with_for_update(skip_locked=True)
                    )
                ).scalar_one_or_none()
                if row is None:
                    return "empty"

                event = PublishableEvent(
                    event_id=str(row.id), type=row.type, occurred_at=row.occurred_at, payload=row.payload
                )
                try:
                    await self._publisher.publish(event)
                except Exception as error:
                    row.attempts += 1
                    row.next_retry_at = now + _backoff(row.attempts - 1)
                    logger.warning(
                        "outbox_publish_deferred event_id=%s type=%s attempts=%s error=%s",
                        event.event_id, event.type, row.attempts, type(error).__name__,
                    )
                    return "failed"

                await session.delete(row)
                logger.info("outbox_event_published event_id=%s type=%s", event.event_id, event.type)
                return "published"

    async def drain(self) -> int:
        """Publica hasta batch_size filas. Corta ante el primer fallo: si el broker
        esta caido no tiene sentido esperar el timeout de cada fila."""
        published = 0
        for _ in range(self._batch_size):
            if self._stopping.is_set():
                break
            outcome = await self.publish_next()
            if outcome != "published":
                break
            published += 1
        return published

    async def _run(self) -> None:
        while not self._stopping.is_set():
            try:
                await self.drain()
            except Exception:
                # Por ejemplo, Postgres caido: se reintenta en la proxima vuelta.
                logger.exception("outbox_relay_iteration_failed")
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=self._poll_interval)
            except asyncio.TimeoutError:
                pass

    def start(self) -> None:
        if self._task is None:
            self._stopping.clear()
            self._task = asyncio.create_task(self._run(), name="outbox-relay")

    async def stop(self) -> None:
        self._stopping.set()
        if self._task is not None:
            await self._task
            self._task = None
        await self._publisher.close()
