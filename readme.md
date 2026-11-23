## Para probar estos cambios:

Levantar entorno virtual e instalar dependencias 

```bash
python3 -m venv .venv

source .venv/bin/activate

pip install -r requirements.txt
```


Copiar el archivo de entorno: 

```bash
cp .env.example .env
```

Levantar Postgresql:

```bash
docker run --name pg-dev \
  --env-file .env \
  -p 5433:5432 \
  -d postgres:16
```

Aplicar las migranciones:

```bash
alembic upgrade head
```

Probar endpoints de /livez y /readyz: 

1. levantar el server de fastapi:
  doc: https://fastapi.tiangolo.com/es/#installation
  ```bash
uv run fastapi dev
  ```
Despues simplemente es entrar en la direccion que nos tira por la temrinal y entrar a /livez o /readyz.
## Variables de entorno

Todas están listadas en `.env.example` (y con valores de CI en `.env.ci`). La que
agrega la verificación en dos pasos:

### `TOTP_ENCRYPTION_KEY` (obligatoria)

Clave Fernet con la que se cifra el secreto TOTP de cada usuario que activa el 2FA.

- **Es obligatoria:** si falta o no es una clave Fernet válida, el servicio no
  arranca (el error lo dice, sin mostrar el valor).
- **Generarla:**
  ```bash
  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
- El valor de `.env.example` y `.env.ci` es **solo para desarrollo y CI**: nunca lo
  uses en producción.
- **Si se pierde o se cambia, nadie con 2FA activo puede entrar con su app
  autenticadora** (los secretos guardados ya no se pueden descifrar): solo con sus
  códigos de recuperación. Guardá una copia segura fuera del servidor.

## Verificación en dos pasos (2FA)

TOTP (Google Authenticator, Authy, etc.) con 10 códigos de recuperación de un solo
uso. Todos los endpoints están en el OpenAPI (`/docs`).

**Activar** (con sesión):
1. `POST /auth/2fa/setup { password }` → `{ otpauth_uri, secret }`. El cliente
   muestra la URI como QR (y el `secret` para cargarlo a mano). Queda pendiente
   10 minutos.
2. `POST /auth/2fa/confirm { code }` → `{ recovery_codes }`: activa el 2FA y devuelve
   los códigos de recuperación **una sola vez**.

**Login** (con 2FA activo):
1. `POST /auth/login { email, password }` → `{ mfa_required: true, mfa_token, expires_in }`
   en lugar de la sesión (sin 2FA, la sesión como siempre).
2. `POST /auth/login/2fa { mfa_token, code }` → la sesión. `code` es el TOTP de 6
   dígitos o un código de recuperación (`XXXX-XXXX-XXXX-XXXX`); con uno de
   recuperación la respuesta trae `recovery_code_used: true` y
   `recovery_codes_remaining`. El `mfa_token` vence a los 5 minutos y es de un solo uso.

El login con Google pide el mismo segundo paso: `POST /auth/google` responde
`{ status: "mfa_required", mfa_required: true, mfa_token, expires_in }`, y
`POST /auth/google/complete`, si entra a una cuenta existente con 2FA, `{ mfa_required,
mfa_token, expires_in }`. Se completa también con `POST /auth/login/2fa`.

**Administrar** (con sesión, vuelven a pedir la contraseña):
- `POST /auth/2fa/recovery-codes { password }` → 10 códigos nuevos (los anteriores
  dejan de servir).
- `POST /auth/2fa/disable { password }` → 204: desactiva el 2FA (o cancela un setup
  pendiente).

El perfil propio (`GET /users/me`) trae `two_factor_enabled` y `has_password` (`false` en
las cuentas solo de Google: los clientes no les ofrecen el 2FA de Discordia).

**Errores y límites:**
- Cuenta solo de Google (sin contraseña) en setup, recovery-codes o disable → 409
  `federated-account`: esas cuentas no usan el 2FA de Discordia, delegan el segundo
  factor en Google (ver `docs/adr/ADR-0002-2fa-login-federado.md`). No cuenta como
  intento fallido.
- Contraseña incorrecta → 403 `invalid-password` y código incorrecto → 400
  `invalid-mfa-code` (nunca 401: en los clientes un 401 con sesión dispara el
  refresh). El único 401 propio del 2FA es `mfa-token-invalid`, en
  `/auth/login/2fa`, que no lleva `Authorization`.
- Intentos fallidos, en Redis:
  - por `mfa_token`, 5 (después hay que volver a loguearse);
  - por cuenta en el login, 10 cada 15 minutos (429 `too-many-attempts` con `Retry-After`);
  - por cuenta al administrar (setup, confirm, recovery-codes y disable), 10 cada 15 minutos.
- Si Redis no responde, estos endpoints fallan cerrados (503 `temporarily-unavailable`).

## Amigos

Solicitudes de amistad, aceptar, rechazar, cancelar y eliminar amigos. Todos los
endpoints piden sesión y están en el OpenAPI (`/docs`, tag *Friends*).

| Método y ruta | Qué hace | Respuestas |
|---|---|---|
| `GET /users/me/friends` | Amigos y solicitudes en una sola respuesta: `{ friends, incoming, outgoing }`, cada uno `[{ user, since }]` ordenado por nombre | 200 |
| `GET /users/me/friends/{user_id}` | Relación con un usuario: `none`, `outgoing`, `incoming` o `friends` (qué botón mostrar en su perfil) | 200 |
| `POST /users/me/friends/requests` | Manda una solicitud. Body: `{ "username": "ana" }` (nombre exacto, sin distinguir mayúsculas) **o** `{ "user_id": "<uuid>" }` | 201 nueva · 200 ya estaba enviada · 200 `friends` si el otro ya te había mandado una |
| `POST /users/me/friends/requests/{user_id}/accept` | Acepta la solicitud que te mandó `user_id` | 200 (también si ya eran amigos) |
| `DELETE /users/me/friends/{user_id}` | Rechaza, cancela o elimina, según la relación | 204 (también sin relación) |

Errores (formato problem+json con un campo `code` estable, que es lo que usa el cliente):

| Status | `code` | Cuándo |
|---|---|---|
| 400 | `cannot_friend_self` / `cannot_friend_bot` | A uno mismo o a una cuenta bot |
| 404 | `user_not_found` | No existe o está suspendido (no se distingue) |
| 404 | `friend_request_not_found` | Aceptar sin solicitud entrante |
| 403 | `friend_request_blocked` | Hay un bloqueo de DMs en cualquier sentido (no dice quién bloqueó) |
| 409 | `already_friends` | Mandar solicitud a un amigo |
| 429 | `too_many_pending_requests` | Más de 100 solicitudes salientes sin responder |
| 503 | `block_check_unavailable` | messaging no respondió al verificar bloqueos |

### Cómo funciona

- **Modelo** (`app/models/models.py`, `Friendship`): una sola fila por par de
  usuarios, con el par ordenado (`user_low_id < user_high_id`) como clave primaria, y
  `requester_id` para saber quién mandó la solicitud. Rechazar, cancelar o eliminar
  borra la fila.
- **Concurrencia** (`app/api/friends.py`): la fila se crea con
  `INSERT ... ON CONFLICT DO NOTHING` y se modifica con `SELECT ... FOR UPDATE`. Si
  dos personas se mandan solicitud a la vez, la segunda encuentra la de la primera y
  la acepta (hay un test que lo prueba en paralelo).
- **Bloqueos** (`app/core/direct_blocks.py`): viven en discordia-messaging. Antes de
  crear o aceptar, users consulta `GET /direct-messages/blocks/{id}` con el JWT del
  propio usuario, igual que voice antes de una llamada. Si messaging no responde, falla
  cerrado (503). **El bloqueo no borra la amistad solo:** el cliente llama a
  `DELETE /users/me/friends/{id}` después de bloquear.
- **Nombre de usuario único sin distinguir mayúsculas**: índice `ux_users_name_lower`.
  El registro, el alta con Google y `PUT /users/me` devuelven 409 si el nombre ya
  existe con otras mayúsculas. La migración `b8d2f4a6c1e3` resuelve los duplicados
  que ya hubiera: la cuenta más vieja conserva el nombre y a las demás se les agrega
  `-` y 6 caracteres de su id.
- **Tiempo real**: cada cambio publica un evento en RabbitMQ (`friend.request.created`,
  `friend.request.accepted`, `friend.removed`) y discordia-notifications se lo avisa a
  los dos usuarios por socket. Detalle en [docs/EVENTOS_RABBITMQ.md](docs/EVENTOS_RABBITMQ.md).
  Las decisiones de diseño están en
  [docs/adr/ADR-0003-amigos.md](docs/adr/ADR-0003-amigos.md).

### Link de invitación

Además de agregar por nombre, cada usuario puede compartir un link
(`{web}/friend-invite/{code}`). Quien lo abre y lo acepta queda como amigo **al
instante**, sin solicitud pendiente: quien creó el link ya dio su consentimiento.
Como en Discord, el link vence a los 7 días, sirve para cualquier cantidad de
personas y se puede revocar. Código en `app/api/friend_invites.py`; modelo
`FriendInvite` (tabla `friend_invites`, migración `c4a7e1f9d2b5`).

| Método y ruta | Qué hace | Respuestas |
|---|---|---|
| `POST /users/me/friends/invites` | Mi link activo `{ code, expires_at }`. Si no tengo, o si vence en menos de un día, crea uno nuevo | 200 · 400 `cannot_friend_bot` |
| `DELETE /users/me/friends/invites` | Revoca todos mis links. El próximo POST crea otro | 204 |
| `GET /users/friend-invites/{code}` | Vista previa: `{ inviter, expires_at, status }`, con `status` = mi relación con quien invita (`none`, `outgoing`, `incoming`, `friends` o `self` si es mi propio link) | 200 · 404 `friend_invite_not_found` |
| `POST /users/friend-invites/{code}/accept` | Acepta: crea la amistad, o pasa a aceptada una solicitud pendiente en cualquier sentido | 200 `friends` (también si ya eran amigos) · 400 `cannot_friend_self` / `cannot_friend_bot` · 403 `friend_request_blocked` · 404 · 503 |

- Un link vencido, revocado o de una cuenta suspendida da el mismo 404, sin decir
  cuál de las tres cosas pasó.
- El código son 16 bytes aleatorios (`secrets.token_urlsafe`): no se puede adivinar
  ni recorrer.
- Aceptar usa el mismo `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE`
  que las solicitudes: aceptar el mismo link varias veces en paralelo deja una sola
  amistad y un solo evento.
- **No hay evento nuevo:** aceptar encola `friend.request.accepted`, con
  `requesterId` = quien invitó. notifications ya se lo avisa a los dos por socket.
- `router_my_friend_invites` se registra antes que `router_friends` en `app/main.py`:
  si no, `DELETE /users/me/friends/invites` matchea `DELETE /users/me/friends/{user_id}`
  y responde 422.

### Variables nuevas

| Variable | Default | Para qué |
|---|---|---|
| `RABBITMQ_URL` | vacío | Broker de eventos. Vacío: el relay no arranca y los eventos esperan en `outbox_events` |
| `RABBITMQ_USERS_EXCHANGE` | `discordia.users` | Exchange topic donde se publica |
| `RABBITMQ_PUBLISH_TIMEOUT_SECONDS` | `5` | Espera máxima por la confirmación del broker |
| `OUTBOX_POLL_INTERVAL_SECONDS` | `1` | Cada cuánto revisa el relay si hay eventos pendientes |
| `MESSAGING_SERVICE_URL` | vacío | discordia-messaging, para consultar bloqueos. **Vacío no consulta** (solo desarrollo y tests): en el deploy tiene que estar |
| `MESSAGING_REQUEST_TIMEOUT_SECONDS` | `3` | Timeout de esa consulta |

### Tests

```bash
pytest tests/test_friends.py tests/test_friend_invites.py tests/test_usernames_unique.py tests/test_outbox_relay.py
```

Los de `TestRabbitPublisher` usan un RabbitMQ real y se saltean si no está
`RABBITMQ_TEST_URL`:

```bash
docker run -d --rm --name rabbit-test -p 5672:5672 rabbitmq:3-alpine
RABBITMQ_TEST_URL=amqp://guest:guest@localhost:5672/ pytest tests/test_outbox_relay.py
```
