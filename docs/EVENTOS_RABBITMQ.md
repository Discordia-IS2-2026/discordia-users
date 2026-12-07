# Eventos de discordia-users en RabbitMQ

Hasta la US Amigos, discordia-users no publicaba eventos: los demás servicios le
preguntaban por HTTP. Con amigos hace falta avisarle al otro usuario en el momento,
y eso lo hace discordia-notifications, que ya tiene los sockets de los clientes.
Users le pasa los cambios por RabbitMQ, como hacen servers, messaging y voice.

Este documento explica qué se agregó, por qué de esa forma y cómo probarlo.

## Resumen

```
 POST /users/me/friends/requests
        │
        ▼
 ┌──────────────── transacción de Postgres ────────────────┐
 │ INSERT friendships (...)                                 │
 │ INSERT outbox_events (type='friend.request.created', …)  │
 └──────────────────────────────────────────────────────────┘
        │ commit                       (la respuesta HTTP sale acá)
        ▼
 OutboxRelay (tarea en segundo plano, mismo proceso que uvicorn)
   SELECT … FROM outbox_events … FOR UPDATE SKIP LOCKED LIMIT 1
   publish → exchange "discordia.users" (topic), routing key = tipo
   espera el confirm del broker → DELETE de la fila
        │
        ▼
 discordia-notifications: cola "discordia-notifications.users"
   → emite "friend.updated" por Socket.IO a user:{requester} y user:{addressee}
```

## Por qué un outbox y no publicar directo desde el endpoint

Publicar en RabbitMQ dentro del endpoint tiene dos fallas posibles:

1. **Se guarda la amistad pero el broker está caído**: el evento se pierde y el otro
   usuario nunca se entera hasta que recargue.
2. **Se publica el evento pero el commit falla**: se avisa de una solicitud que no
   existe.

Con el outbox, el evento es una fila más **dentro de la misma transacción** que el
cambio. O quedan las dos cosas o ninguna. Publicar queda para después, con
reintentos, y el endpoint nunca falla ni se demora porque el broker esté caído. Es el
mismo patrón que usa discordia-servers (`OutboxRelay` en
`src/modules/outbox/outbox-relay.ts`).

## Piezas

### 1. Dependencia: `aio-pika`

Cliente AMQP asíncrono para Python (sobre `aiormq`), compatible con el event loop
de FastAPI. Se agregó a `requirements.txt` con sus dependencias (`aiormq`, `pamqp`,
`yarl`, `multidict`, `propcache`). Se importa recién al publicar: sin
`RABBITMQ_URL`, el servicio no lo carga.

### 2. Tabla `outbox_events` (migración `b8d2f4a6c1e3`)

| Columna | Para qué |
|---|---|
| `id` (uuid) | Es el `eventId` del mensaje. Los consumidores lo usan para descartar duplicados |
| `type` | Tipo del evento. También es la routing key |
| `payload` (jsonb) | Datos de negocio |
| `occurred_at` | Cuándo pasó |
| `created_at` | Orden de publicación. Usa `clock_timestamp()` y no `now()`, porque `now()` es la hora de inicio de la transacción y dos eventos de la misma transacción empatarían |
| `attempts`, `next_retry_at` | Reintentos con backoff |

Índice `ix_outbox_events_pending (next_retry_at, created_at)` para que el relay
encuentre rápido la próxima fila.

### 3. `enqueue_event(db, type, payload)` (`app/core/events.py`)

Agrega la fila a la sesión **sin hacer commit**. El endpoint la llama antes de su
propio `db.commit()`:

```python
enqueue_event(db, "friend.request.created", {"requesterId": ..., "addresseeId": ..., "createdAt": ...})
await db.commit()   # amistad + evento, juntos
```

### 4. `RabbitPublisher` (`app/core/events.py`)

- Conecta con `aio_pika.connect(RABBITMQ_URL)` y abre un canal con
  `publisher_confirms=True`: `publish` recién vuelve cuando el broker guardó el mensaje.
- Declara el exchange `discordia.users` como **topic** y **durable**, igual que los
  otros servicios. Notifications lo declara con los mismos parámetros. Si alguno lo
  declarara distinto, RabbitMQ rechaza la segunda declaración (`PRECONDITION_FAILED`).
- Cada mensaje sale con:
  - routing key = tipo del evento;
  - `delivery_mode=PERSISTENT`;
  - `message_id = eventId`;
  - `content_type=application/json`;
  - `mandatory=True`.
- **`mandatory` + `on_return_raises`**: si ninguna cola está enlazada a esa routing
  key (por ejemplo, notifications nunca arrancó), RabbitMQ devuelve el mensaje y el
  publish falla. La fila queda en el outbox y se reintenta. Mismo criterio que
  servers: nunca se descarta un evento porque nadie lo escucha todavía.
- Ante cualquier error descarta la conexión. La próxima publicación abre una nueva.

Formato del mensaje (el mismo sobre que servers y voice):

```json
{
  "eventId": "6f1c…",
  "type": "friend.request.created",
  "occurredAt": "2026-11-22T15:04:05.123456Z",
  "payload": { "requesterId": "…", "addresseeId": "…", "createdAt": "…" }
}
```

### 5. `OutboxRelay` (`app/core/events.py`)

Un bucle en segundo plano:

1. En una transacción toma la fila lista más vieja con `FOR UPDATE SKIP LOCKED`. Con
   varias réplicas de users, cada una toma una fila distinta.
2. La publica.
   - **Si sale bien**, borra la fila. No se guarda historial: la tabla queda chica.
   - **Si falla**, suma un intento y programa `next_retry_at` con backoff exponencial
     (1 s, 2 s, 4 s… hasta 5 min). Además **corta la tanda**: si el broker está caído,
     no tiene sentido esperar el timeout de cada fila pendiente.
3. Repite hasta 50 filas por vuelta, y entre vueltas duerme
   `OUTBOX_POLL_INTERVAL_SECONDS`.

Arranca y para en el `lifespan` de `app/main.py`. Sin `RABBITMQ_URL` no arranca y
deja un warning en el log.

### Garantías

- **Al menos una vez**: si el proceso muere entre la confirmación del broker y el
  commit del `DELETE`, el evento sale de nuevo con el mismo `eventId`. Notifications
  guarda los `eventId` procesados (`processed_events`) y descarta el repetido.
- **Sin orden garantizado**: un evento reprogramado puede salir después de otro más
  nuevo. Por eso los eventos de amistad son **avisos**: el cliente no aplica el evento,
  vuelve a pedir `GET /users/me/friends`.

## Eventos publicados

| Routing key | Cuándo | `payload` |
|---|---|---|
| `friend.request.created` | Solicitud nueva (no al repetirla) | `requesterId`, `addresseeId`, `createdAt` |
| `friend.request.accepted` | Se aceptó: a mano, por solicitud cruzada o con un link de invitación | `requesterId` (quien la mandó, o quien creó el link), `addresseeId` (quien aceptó), `acceptedAt` |
| `friend.removed` | Rechazo, cancelación o eliminación | `userId` (quien la borró), `otherUserId`, `reason` (`declined` / `cancelled` / `removed`), `removedAt` |

Solo ids: ni nombres ni avatares. El cliente los resuelve con la API.

## Configuración

| Variable | Default | |
|---|---|---|
| `RABBITMQ_URL` | vacío | `amqp://usuario:clave@host:5672/`. Vacío = relay apagado |
| `RABBITMQ_USERS_EXCHANGE` | `discordia.users` | Tiene que coincidir con `RABBITMQ_USERS_EXCHANGE` de notifications |
| `RABBITMQ_PUBLISH_TIMEOUT_SECONDS` | `5` | |
| `OUTBOX_POLL_INTERVAL_SECONDS` | `1` | Latencia máxima típica entre el commit y el aviso |

En el stack completo (`discordia-infra`), users usa el mismo RabbitMQ que el resto
de los servicios.

## Cómo probarlo a mano

```bash
# 1. Broker con la consola web (http://localhost:15672, guest/guest)
docker run -d --rm --name rabbit -p 5672:5672 -p 15672:15672 rabbitmq:3-management-alpine

# 2. Users apuntando al broker
RABBITMQ_URL=amqp://guest:guest@localhost:5672/ uvicorn app.main:app

# 3. Una cola de prueba enlazada a los eventos de amigos (desde la consola web:
#    Queues → Add queue "debug", después Bindings → exchange discordia.users,
#    routing key "friend.#"), y mandar una solicitud con la API.
```

Ver lo que quedó sin publicar:

```sql
SELECT type, attempts, next_retry_at, created_at FROM outbox_events ORDER BY created_at;
```

## Cómo agregar otro evento

1. Elegir el nombre (`dominio.accion`, en minúscula y con puntos).
2. En el endpoint, llamar a `enqueue_event(db, "<tipo>", {...})` antes del commit.
3. En el consumidor, enlazar su cola a esa routing key. En notifications:
   `USERS_ROUTING_KEYS` en `src/consumers/users.consumer.ts` y su esquema en
   `src/events/schemas.ts`.
4. Documentarlo en la tabla de arriba.
