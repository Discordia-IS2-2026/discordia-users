"""Relay del outbox (app/core/events.py) con un publisher falso y, si hay broker, con RabbitMQ real."""

import asyncio
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from app.core.events import OutboxRelay, PublishableEvent, RabbitPublisher, enqueue_event
from app.models.models import OutboxEvent


class FakePublisher:
    def __init__(self, fail=False):
        self.fail = fail
        self.published: list[PublishableEvent] = []

    async def publish(self, event):
        if self.fail:
            raise ConnectionError("broker down")
        self.published.append(event)

    async def close(self):
        pass


async def _enqueue(test_sessionmaker, n=1):
    async with test_sessionmaker() as session:
        for i in range(n):
            enqueue_event(session, "friend.request.created", {"n": i})
            await session.flush()
        await session.commit()


async def _rows(test_sessionmaker):
    async with test_sessionmaker() as session:
        return (await session.execute(select(OutboxEvent))).scalars().all()


async def test_publishes_in_order_and_deletes_rows(test_sessionmaker):
    await _enqueue(test_sessionmaker, 3)
    publisher = FakePublisher()

    published = await OutboxRelay(test_sessionmaker, publisher).drain()

    assert published == 3
    assert [event.payload["n"] for event in publisher.published] == [0, 1, 2]
    assert await _rows(test_sessionmaker) == []


async def test_failure_keeps_row_with_backoff_and_stops_the_batch(test_sessionmaker):
    await _enqueue(test_sessionmaker, 2)
    relay = OutboxRelay(test_sessionmaker, FakePublisher(fail=True))

    assert await relay.drain() == 0
    rows = await _rows(test_sessionmaker)
    retried = [row for row in rows if row.attempts == 1]
    # Corta en el primer fallo: la segunda fila ni se intento.
    assert len(retried) == 1 and len(rows) == 2
    assert retried[0].next_retry_at > datetime.now(timezone.utc)

    # Mientras no venza el backoff, esa fila no se vuelve a tomar.
    ok = FakePublisher()
    assert await OutboxRelay(test_sessionmaker, ok).drain() == 1
    assert len(await _rows(test_sessionmaker)) == 1


async def test_envelope_format():
    occurred = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)
    event = PublishableEvent(event_id="e1", type="friend.removed", occurred_at=occurred, payload={"a": 1})

    assert json.loads(event.body()) == {
        "eventId": "e1",
        "type": "friend.removed",
        "occurredAt": "2026-11-22T12:00:00Z",
        "payload": {"a": 1},
    }


async def test_start_and_stop(test_sessionmaker):
    await _enqueue(test_sessionmaker, 1)
    publisher = FakePublisher()
    relay = OutboxRelay(test_sessionmaker, publisher, poll_interval_seconds=0.05)
    relay.start()
    for _ in range(40):
        if publisher.published:
            break
        await asyncio.sleep(0.05)
    await relay.stop()
    assert len(publisher.published) == 1


RABBIT_URL = os.getenv("RABBITMQ_TEST_URL")


@pytest.mark.skipif(not RABBIT_URL, reason="RABBITMQ_TEST_URL no configurado")
class TestRabbitPublisher:
    """Contra un RabbitMQ real (por ejemplo, docker run -p 5672:5672 rabbitmq:3)."""

    async def test_publishes_persistent_message_with_routing_key(self):
        import aio_pika

        exchange = f"test.users.{uuid.uuid4().hex[:8]}"
        connection = await aio_pika.connect(RABBIT_URL)
        channel = await connection.channel()
        ex = await channel.declare_exchange(exchange, aio_pika.ExchangeType.TOPIC, durable=True)
        queue = await channel.declare_queue(exclusive=True)
        await queue.bind(ex, routing_key="friend.request.created")

        publisher = RabbitPublisher(RABBIT_URL, exchange, timeout_seconds=5)
        event = PublishableEvent(
            event_id=str(uuid.uuid4()),
            type="friend.request.created",
            occurred_at=datetime.now(timezone.utc),
            payload={"requesterId": "a", "addresseeId": "b"},
        )
        await publisher.publish(event)

        message = await queue.get(timeout=5)
        await message.ack()
        assert message.message_id == event.event_id
        assert message.type == "friend.request.created"
        assert message.delivery_mode == aio_pika.DeliveryMode.PERSISTENT
        assert json.loads(message.body)["payload"] == {"requesterId": "a", "addresseeId": "b"}

        await publisher.close()
        await ex.delete()
        await connection.close()

    async def test_unroutable_message_fails_so_the_row_waits(self):
        publisher = RabbitPublisher(RABBIT_URL, f"test.users.{uuid.uuid4().hex[:8]}", timeout_seconds=5)
        event = PublishableEvent(
            event_id=str(uuid.uuid4()), type="friend.removed",
            occurred_at=datetime.now(timezone.utc) - timedelta(seconds=1), payload={},
        )
        with pytest.raises(Exception):
            await publisher.publish(event)
        await publisher.close()
