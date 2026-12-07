# Verificación interna de identidad y autoridad para Billing

Implementado en Users. Mantiene la forma HTTP esperada por el cliente de Billing,
sin cambios a Billing, Gateway ni a los endpoints `/admin` del Backoffice.
Por decisión funcional, la autorización se alinea con suspender usuarios:
**JWT staff + sesión no revocada**, sin consulta del rol/estado actual del actor.
Esto reemplaza el requisito anterior de consultar al administrador en PostgreSQL
documentado en `discordia-billing/docs/contracts/staff-point-adjustments.md`;
esa documentación de Billing queda pendiente de alinear en su repositorio.

## Endpoint de solo lectura

`GET /internal/billing/users/{userId}`

UUID obligatorio. No recibe body ni acepta una identidad suministrada mediante
`x-user-id`, `x-user-role` o parámetros como sustituto del JWT.

Requiere siempre Bearer staff; el header de servicio solo es obligatorio si Users
tiene `INTERNAL_SERVICE_TOKEN` configurado:

```http
Authorization: Bearer <access token del administrador>
x-internal-token: <INTERNAL_SERVICE_TOKEN compartido con Billing>
```

El secreto interno ausente/vacío no se exige, siguiendo el modelo interno existente.
Si se configura, debe tener al menos 32 caracteres sin espacios y se compara en
tiempo constante; un header ausente/incorrecto devuelve 401, configuración inválida
devuelve 503. No se permite fallback ante errores. Sin secreto, el JWT staff y
la revocación siguen siendo obligatorios y se confía en la red privada para la
identidad del servicio. Nunca publicar esta ruta directamente en Internet.
Esto no modifica los endpoints internos de Spotify.
El JWT usa la firma y algoritmo configurados en Users; debe ser de acceso, incluir
UUID `sub`, `rol=staff`, `iat` y `exp` válidos. `nbf` se valida si está presente.
Debe ser compatible con Billing, que actualmente exige HS256.

Orden de validación:

1. Credencial de servicio, cuando está configurada.
2. Firma, expiración, tipo de token y claims del administrador.
3. Revocación de sesión en Redis mediante `password_revoked:{sub}`. Timeout de
   dos segundos; errores o datos inválidos fallan cerrados con 503.
4. Consulta PostgreSQL de la existencia y estado del destinatario. El rol global
   `staff` del actor procede del JWT, no de roles o permisos de un servidor.

Respuesta `200`, con `Cache-Control: no-store`:

```json
{
  "data": {
    "actor": {"id": "UUID del JWT", "role": "staff", "status": "active"},
    "user": {"id": "UUID destinatario", "role": "user", "status": "suspended"}
  }
}
```

Se permiten destinatarios `user` o `staff`, activos o suspendidos. No se devuelven
nombres, emails, perfiles, tokens ni información financiera. El endpoint permite
consultar al propio actor: la prohibición de **autoajustar** corresponde a Billing.

`actor.id` y `actor.role` proceden del JWT validado. `actor.status="active"` se
mantiene por compatibilidad con el cliente existente y representa una **sesión
autorizada y no revocada**, no una comprobación del estado actual de la cuenta.
En cambio, los tres campos de `user` sí proceden de PostgreSQL.

## Errores

Los errores propios usan `application/problem+json`, `Cache-Control: no-store` y
`type`, `title`, `status`, `detail`, `code`, `instance`.

| HTTP | Código | Significado |
| --- | --- | --- |
| 400 | Convención de validación de Users | UUID inválido |
| 401 | INTERNAL_SERVICE_UNAUTHORIZED | Credencial de servicio ausente o incorrecta |
| 401 | IDENTITY_REQUIRED | JWT inválido/ausente o sesión revocada |
| 403 | STAFF_AUTHORITY_REVOKED | JWT sin rol global staff |
| 404 | BILLING_RECIPIENT_NOT_FOUND | Destinatario inexistente, después de autenticar y autorizar al actor |
| 503 | BILLING_VERIFICATION_UNAVAILABLE | Configuración incompleta o Redis/PostgreSQL no disponibles |

Un 404 de una ruta ausente **no** equivale al 404 con código de destinatario. Esta
distinción permite que Billing no cierre una operación idempotente por un error
de integración. Los errores no incluyen detalles de SQL, secretos ni respuestas
crudas de dependencias.

## Integración y límites

- No se guarda nada ni se emiten eventos; no hay migraciones nuevas. Se reutilizan
  los modelos `User`, `UserRole`, `UserStatus`, JWT y revocación existentes.
- Un cambio de rol, suspensión o eliminación del actor no se detecta consultando
  su fila en esta ruta. Un JWT staff anterior sigue autorizando hasta que expire
  o se revoque su sesión en Redis. Los flujos que deban cortar el acceso de forma
  inmediata deben ejecutar esa revocación; no basta con cambiar PostgreSQL.
- La consulta no cachea resultados de Redis. No reemplaza una transacción de Billing ni
  proporciona atomicidad entre bases de microservicios. Una revocación posterior
  a este snapshot puede competir con una operación ya autorizada.
- Billing debe usar el origen privado de Users y el mismo secreto interno si se habilita. Nunca
  publicar este endpoint como ruta pública ni reenviar `/internal` desde Gateway.
- Gateway todavía debe proteger las rutas administrativas de Billing, comprobar
  revocación fail-closed y aplicar rate limiting distribuido. Infra debe pasar las
  variables necesarias a ambos servicios. Ninguno se modifica en esta etapa.
- No activar ajustes solo por un `/readyz` exitoso: verificar también este contrato
  con una consulta autenticada, sin ejecutar una compensación real.

## Pruebas

`pytest tests/test_internal_billing.py --cov-fail-under=0` ejecuta la suite dirigida;
`pytest` ejecuta la suite completa con el umbral habitual de cobertura. Usar siempre
PostgreSQL y Redis aislados: los fixtures existentes migran y limpian
`TEST_POSTGRES_DB`, que **debe ser distinta** de la base habitual. Para evitar
acceder incluso al servidor de desarrollo, correr los tests en contenedores
temporales, con `.env.ci`, PostgreSQL y Redis en una red exclusiva sin puertos.
Nunca apuntar estos fixtures a bases o Redis productivos.
