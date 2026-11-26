# Expediente de usuario para staff

`GET /admin/users/names?ids=UUID&ids=UUID` resuelve los nombres de responsables,
reportantes y revisores. Exige staff y devuelve únicamente id/name; incluye cuentas
suspendidas y omite las inexistentes. Acepta entre 1 y 100 UUIDs, deduplica los IDs
y responde `Cache-Control: private, no-store`. El cliente divide los conjuntos
más grandes en consultas y no confunde una falla de la consulta con una cuenta eliminada.

`GET /admin/users/{user_id}/dossier` exige access token de staff no revocado,
también cuando se consulta directo al servicio. Responde `Cache-Control: private, no-store`.
UUID inválido: 400; sesión inválida: 401; rol común: 403; cuenta inexistente: 404.
Contrato OpenAPI generado por FastAPI a partir de `AdminUserDossier`.

La respuesta contiene `user` (id, name, email, role, status, created_at),
`recent_sessions` (hasta 20 pares id/occurred_at, por fecha e id descendentes)
y `moderation_actions` (historial completo, por occurred_at e id descendentes).
Las sesiones incluyen renovaciones; no se devuelven tokens ni hashes.
Cada medida expone id, action, actor_id, reason y occurred_at.

`ACCOUNT_SUSPENDED` y `ACCOUNT_REACTIVATED` se registran en la misma transacción
que el cambio de estado. Bloquear la cuenta durante el cambio evita duplicar
medidas concurrentes. Reactivar mantiene el historial y limpia el estado vigente.
La nueva migración recupera únicamente suspensiones que todavía estén guardadas.
No existe información suficiente para reconstruir suspensiones ya levantadas.

Aplicar con `alembic upgrade head` antes de desplegar el servicio.
El backoffice reúne esta respuesta con el contexto de discordia-servers;
users no consulta ni comparte la base de datos de servers.

Pruebas sin PostgreSQL ni Redis: `python -m unittest discover -s tests/unit -v`.
Usan la configuración de `.env.ci`, JWT reales y sesiones de base simuladas.
La suite habitual de `pytest` sigue requiriendo PostgreSQL y Redis de prueba.
