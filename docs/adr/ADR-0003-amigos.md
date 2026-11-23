# ADR-0003: Amigos

**Estado:** aceptado (2026-11-22). US Amigos.

## Contexto

Se podían mandar DMs, llamar y bloquear en privado, pero no había amigos ni
solicitudes. Los bloqueos viven en discordia-messaging (Cassandra, `direct_blocks`).
Users no publicaba eventos.

## Decisiones

- **Las amistades viven en users (Postgres).** Es una relación entre cuentas, y
  Postgres garantiza una sola fila por par con una clave primaria y transacciones.
  En Cassandra no se puede garantizar eso para dos solicitudes cruzadas.
- **Una fila por par, ordenado.** Clave `(user_low_id, user_high_id)` con
  `user_low_id < user_high_id` (comparación de uuid de Postgres, byte a byte; en Python,
  `uuid.bytes`). `requester_id` indica la dirección. Una solicitud cruzada acepta la
  pendiente.
- **Sin historial.** Rechazar, cancelar y eliminar borran la fila, y se puede volver a
  mandar solicitud enseguida. No se guarda "rechazada" para no frenar a quien recibió
  un rechazo por error. El spam lo frena el límite de 100 salientes pendientes.
- **Los bloqueos siguen en messaging.** Users los consulta por la API pública con el
  JWT del usuario, como hace voice (`GET /direct-messages/blocks/{id}`, `canSend`).
  Falla cerrado. Se descartó mudar los bloqueos a users: obligaba a reescribir el
  chequeo de messaging y de voice.
- **El bloqueo no borra la amistad en el servidor.** Lo hace el cliente con
  `DELETE /users/me/friends/{id}` después de bloquear. Mientras haya bloqueo, no se
  puede volver a mandar ni aceptar una solicitud. Si en el futuro messaging publica
  un evento de bloqueo, users puede consumirlo y borrar la amistad solo (ver
  "Pendiente").
- **Los DMs y las llamadas no cambian.** Siguen abiertos a cualquiera que no esté
  bloqueado: ser amigos no es requisito.
- **Agregar por nombre exacto, sin distinguir mayúsculas.** El nombre ya era único
  por código, pero distinguía mayúsculas y `PUT /users/me` no lo verificaba. Se agregó
  el índice único `lower(name)` y se resolvieron los duplicados existentes en la
  migración. No hay búsqueda parcial: evita enumerar usuarios.
- **Cuentas suspendidas.** No aparecen en las listas ni se las puede agregar (404,
  igual que una inexistente). La fila se conserva: si la cuenta se reactiva, la
  amistad vuelve.
- **Bots.** No se pueden agregar como amigos.
- **Tiempo real por RabbitMQ con outbox** (ver `docs/EVENTOS_RABBITMQ.md`). Los
  eventos solo llevan ids y son avisos: el cliente vuelve a pedir la lista.

## Pendiente

- Borrar la amistad del lado del servidor al bloquear: messaging publica
  `dm.block.updated` y users lo consume.
- Push (con la app cerrada) por solicitud nueva.
