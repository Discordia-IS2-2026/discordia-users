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
- **Quién usa el 2FA de Discordia** (actualizado el 2026-11-10).
  - Las cuentas con credenciales de Discordia (con contraseña) usan el 2FA de
    Discordia siempre, también cuando entran con Google: el login con Google les pide
    el mismo código.
  - Las cuentas solo de Google (`password_hash` NULL) **no** usan el 2FA de Discordia:
    delegan el segundo factor en Google, que es quien verifica su identidad. Los
    clientes no les ofrecen el 2FA (`GET /users/me` trae `has_password`), y si alguien
    llama a la API directo, `setup`, `recovery-codes` y `disable` responden `409`
    `federated-account`, que no cuenta como intento fallido.
  - Si una de esas cuentas define una contraseña ("Olvidé mi contraseña"), pasa a ser
    una cuenta con credenciales de Discordia y puede activar el 2FA.
  - Alternativas descartadas:
    - **Obligar a definir una contraseña** para activar el 2FA (lo que hacía el `409`
      `password-required` anterior): agrega una credencial que esa persona no quería
      tener y que también hay que proteger, solo para poder usar el 2FA.
    - **Reautenticar con Google** para activar, regenerar o desactivar el 2FA de
      Discordia: no hay cómo exigir que se vuelva a escribir la contraseña de Google
      (ni Google Identity Services ni la librería de Android permiten `max_age`), así
      que con la sesión de Google abierta alcanza con elegir la cuenta. Además, la
      librería de Android no acepta `nonce` para atar el token a la acción. Es más
      código en los tres repos para una confirmación más débil que la contraseña.
    - Aceptar solo la sesión, sin reautenticar: una sesión robada alcanzaría para
      activar el 2FA y dejar afuera al dueño.
  - Antecedentes: Figma, Trello y Slack delegan el segundo factor en el proveedor
    cuando se entra con Google; Dropbox pide su propio 2FA también al entrar con Google
    (como hacemos con las cuentas que tienen contraseña).
- **El vínculo se guarda antes del desafío.** El vínculo por email se commitea antes
  de devolver el desafío; si no, se perdería, porque ese camino no emite sesión. No da
  acceso por sí solo: todo login con Google pasa por el 2FA.
- **Sesiones ya emitidas.** No se revocan: siguen vivas hasta vencer.
