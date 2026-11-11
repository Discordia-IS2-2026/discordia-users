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
