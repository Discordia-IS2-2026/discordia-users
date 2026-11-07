# ADR-0002: 2FA en el login con Google

**Estado:** aceptado (2026-11-07). SCRUM-47 y SCRUM-49.

## Contexto

El login con Google emitía la sesión sin mirar el 2FA: una cuenta con 2FA activo
entraba sin el código. Además, las cuentas creadas con Google no tienen contraseña
(`password_hash` NULL), y `/auth/2fa/setup`, `/recovery-codes` y `/disable` la piden.

## Decisiones

- **Un solo camino.** `POST /auth/google` y `POST /auth/google/complete` terminan en
  `complete_authentication`, igual que `/auth/login`. La sesión se emite solo en
  `app/core/auth_session.py`.
- **Mismo desafío.** Con 2FA activo devuelven `mfa_token`, y se completa con
  `POST /auth/login/2fa`, que no cambia. El token no guarda su origen: los límites por
  token y por cuenta se comparten con el login con contraseña.
- **Cuentas sin contraseña.** Reciben `409` `password-required` en esos tres endpoints
  y definen una contraseña con "Olvidé mi contraseña". No cuenta como intento fallido.
  Se descartó reautenticar con TOTP o con Google (más trabajo y contratos nuevos) y
  aceptar solo la sesión (una sesión robada alcanzaría para activar el 2FA).
- **El vínculo se guarda antes del desafío.** El vínculo por email se commitea antes
  de devolver el desafío; si no, se perdería, porque ese camino no emite sesión. No da
  acceso por sí solo: todo login con Google pasa por el 2FA.
- **Sesiones ya emitidas.** No se revocan: siguen vivas hasta vencer.
