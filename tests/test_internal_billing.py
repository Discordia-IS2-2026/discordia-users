"""HTTP, authentication and PostgreSQL coverage for Billing's identity contract."""

import time
import uuid
from unittest.mock import AsyncMock, call

import jwt
import pytest
from fastapi import Response
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import internal_billing as billing
from app.core import redis_client as redis_module
from app.core.config import settings
from app.core.security import create_access_token
from app.main import app
from app.models.models import User, UserRole, UserStatus

SERVICE_TOKEN = "billing-test-service-credential-32-characters"


@pytest.fixture(autouse=True)
def billing_config(monkeypatch):
    monkeypatch.setattr(settings, "internal_service_token", SERVICE_TOKEN)
    monkeypatch.setattr(billing, "is_session_revoked", AsyncMock(return_value=False))


async def make_user(db_session, *, role=UserRole.user, status=UserStatus.active):
    user = User(
        id=uuid.uuid4(), name=f"test-{uuid.uuid4()}",
        email=f"{uuid.uuid4()}@example.invalid", role=role, status=status,
    )
    db_session.add(user)
    await db_session.commit()
    return user


def headers(actor_id, *, role="staff", token=None):
    return {
        "x-internal-token": SERVICE_TOKEN,
        "Authorization": f"Bearer {token or create_access_token(str(actor_id), role)}",
    }


def path(user_id):
    return f"/internal/billing/users/{user_id}"


@pytest.mark.parametrize("role", [UserRole.user, UserRole.staff])
@pytest.mark.parametrize("status", [UserStatus.active, UserStatus.suspended])
async def test_context_allows_all_recipient_roles_and_states_without_writes(client, db_session, role, status):
    actor = await make_user(db_session, role=UserRole.staff)
    target = await make_user(db_session, role=role, status=status)
    before = (target.updated_at, actor.updated_at)
    response = await client.get(path(target.id), headers=headers(actor.id))
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json() == {"data": {
        "actor": {"id": str(actor.id), "role": "staff", "status": "active"},
        "user": {"id": str(target.id), "role": role.value, "status": status.value},
    }}
    await db_session.refresh(target)
    await db_session.refresh(actor)
    assert (target.updated_at, actor.updated_at) == before


async def test_recipient_missing_has_distinct_contract_code(client, db_session):
    actor = await make_user(db_session, role=UserRole.staff)
    response = await client.get(path(uuid.uuid4()), headers=headers(actor.id))
    assert response.status_code == 404
    assert response.json()["code"] == "BILLING_RECIPIENT_NOT_FOUND"
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("actor_state", ["missing", "demoted", "suspended"])
async def test_staff_jwt_is_authority_until_revocation_or_expiry(client, db_session, monkeypatch, actor_state):
    actor = await make_user(db_session, role=UserRole.staff)
    original_id = actor.id
    token = create_access_token(str(original_id), "staff")
    if actor_state == "missing":
        await db_session.delete(actor)
    elif actor_state == "demoted":
        actor.role = UserRole.user
    else:
        actor.status = UserStatus.suspended
    await db_session.commit()
    recipient = await make_user(db_session)
    original_get = AsyncSession.get
    looked_up = []

    async def tracked_get(self, model, ident, **kwargs):
        looked_up.append(ident)
        return await original_get(self, model, ident, **kwargs)

    monkeypatch.setattr(AsyncSession, "get", tracked_get)
    response = await client.get(path(recipient.id), headers=headers(original_id, token=token))
    assert response.status_code == 200
    assert response.json()["data"]["actor"] == {
        "id": str(original_id), "role": "staff", "status": "active",
    }
    # Match Backoffice suspension policy: only recipient data is consulted.
    assert looked_up == [recipient.id]


@pytest.mark.parametrize("service_token,expected", [(None, 401), ("incorrect", 401), ("", 401)])
async def test_service_credential_is_mandatory_even_with_staff_jwt(client, service_token, expected):
    request_headers = headers(uuid.uuid4())
    request_headers.pop("x-internal-token")
    if service_token is not None:
        request_headers["x-internal-token"] = service_token
    response = await client.get(path(uuid.uuid4()), headers=request_headers)
    assert response.status_code == expected
    billing.is_session_revoked.assert_not_awaited()


@pytest.mark.parametrize("configured", ["short", " " * 32])
async def test_missing_service_configuration_fails_closed(client, monkeypatch, configured):
    monkeypatch.setattr(settings, "internal_service_token", configured)
    response = await client.get(path(uuid.uuid4()), headers=headers(uuid.uuid4()))
    assert response.status_code == 503
    billing.is_session_revoked.assert_not_awaited()


async def test_empty_service_token_allows_staff_bearer_without_service_header(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "internal_service_token", "")
    actor = await make_user(db_session, role=UserRole.staff)
    target = await make_user(db_session, status=UserStatus.suspended)
    request_headers = headers(actor.id)
    del request_headers["x-internal-token"]
    response = await client.get(path(target.id), headers=request_headers)
    assert response.status_code == 200
    assert response.json()["data"]["actor"]["id"] == str(actor.id)
    billing.is_session_revoked.assert_awaited_once()


@pytest.mark.parametrize("kind", [
    "missing", "garbage", "signature", "expired", "refresh", "mfa",
    "sub", "iat", "exp", "future", "algorithm", "user",
])
@pytest.mark.parametrize("configured", ["", SERVICE_TOKEN])
async def test_invalid_or_non_staff_identity_is_denied(client, monkeypatch, kind, configured):
    monkeypatch.setattr(settings, "internal_service_token", configured)
    lookup = AsyncMock()
    monkeypatch.setattr(AsyncSession, "get", lookup)
    now = int(time.time())
    payload = {"sub": str(uuid.uuid4()), "rol": "staff", "type": "access", "iat": now, "exp": now + 60}
    secret, algorithm = settings.jwt_secret_key, settings.jwt_algorithm
    if kind == "signature":
        secret = "incorrect-signature-secret-at-least-32-characters"
    elif kind == "expired":
        payload.update(iat=now - 120, exp=now - 1)
    elif kind in ("refresh", "mfa"):
        payload["type"] = kind
    elif kind == "sub":
        payload["sub"] = "not-a-uuid"
    elif kind in ("iat", "exp"):
        del payload[kind]
    elif kind == "future":
        payload.update(iat=now + 60, exp=now + 120)
    elif kind == "algorithm":
        algorithm, secret = "none", None
    elif kind == "user":
        payload["rol"] = "user"
    token = jwt.encode(payload, secret, algorithm=algorithm)
    request_headers = headers(payload["sub"], token=token)
    if kind == "missing":
        del request_headers["Authorization"]
    elif kind == "garbage":
        request_headers["Authorization"] = "Bearer invalid"
    request_headers.update({"x-user-id": str(uuid.uuid4()), "x-user-role": "staff"})
    response = await client.get(path(uuid.uuid4()), headers=request_headers)
    assert response.status_code == (403 if kind == "user" else 401)
    billing.is_session_revoked.assert_not_awaited()
    lookup.assert_not_awaited()


async def test_identity_headers_do_not_override_jwt_actor(client, db_session):
    actor = await make_user(db_session, role=UserRole.staff)
    target = await make_user(db_session)
    request_headers = headers(actor.id)
    request_headers.update({"x-user-id": str(target.id), "x-user-role": "user"})
    response = await client.get(path(target.id), headers=request_headers)
    assert response.status_code == 200
    assert response.json()["data"]["actor"]["id"] == str(actor.id)


@pytest.mark.parametrize("failure", [ConnectionError("offline"), ValueError("invalid redis record"), TimeoutError()])
@pytest.mark.parametrize("configured", ["", SERVICE_TOKEN])
async def test_revocation_unavailable_never_grants_authority(client, monkeypatch, failure, configured):
    monkeypatch.setattr(settings, "internal_service_token", configured)
    monkeypatch.setattr(billing, "is_session_revoked", AsyncMock(side_effect=failure))
    response = await client.get(path(uuid.uuid4()), headers=headers(uuid.uuid4()))
    assert response.status_code == 503
    assert response.json()["code"] == "BILLING_VERIFICATION_UNAVAILABLE"
    assert "offline" not in response.text


async def test_revocation_check_has_bounded_timeout(client, monkeypatch):
    import asyncio

    async def slow(*_args):
        await asyncio.sleep(1)

    monkeypatch.setattr(billing, "is_session_revoked", slow)
    monkeypatch.setattr(billing, "REVOCATION_TIMEOUT_SECONDS", 0.01)
    response = await client.get(path(uuid.uuid4()), headers=headers(uuid.uuid4()))
    assert response.status_code == 503


@pytest.mark.parametrize("actor_state", ["active", "demoted", "suspended", "missing"])
async def test_real_redis_revoked_session_is_denied(client, db_session, monkeypatch, actor_state):
    actor = await make_user(db_session, role=UserRole.staff)
    actor_id = actor.id
    request_headers = headers(actor_id)
    if actor_state == "demoted":
        actor.role = UserRole.user
    elif actor_state == "suspended":
        actor.status = UserStatus.suspended
    elif actor_state == "missing":
        await db_session.delete(actor)
    await db_session.commit()
    monkeypatch.setattr(billing, "is_session_revoked", redis_module.is_session_revoked)
    key = redis_module._password_revoked_key(str(actor_id))
    await redis_module.redis_client.set(key, int(time.time()), ex=60)
    try:
        response = await client.get(path(uuid.uuid4()), headers=request_headers)
        assert response.status_code == 401
        assert response.json()["code"] == "IDENTITY_REQUIRED"
    finally:
        await redis_module.redis_client.delete(key)


async def test_database_failure_is_sanitized_and_fail_closed(client, monkeypatch):
    monkeypatch.setattr(AsyncSession, "get", AsyncMock(side_effect=OperationalError("SELECT secret", {}, Exception("private"))))
    response = await client.get(path(uuid.uuid4()), headers=headers(uuid.uuid4()))
    assert response.status_code == 503
    assert response.json()["code"] == "BILLING_VERIFICATION_UNAVAILABLE"
    assert "secret" not in response.text and "private" not in response.text


async def test_invalid_recipient_uuid_is_rejected(client, db_session):
    actor = await make_user(db_session, role=UserRole.staff)
    response = await client.get(path("invalid"), headers=headers(actor.id))
    assert response.status_code == 400


async def test_same_user_context_is_allowed_billing_owns_self_adjustment_rejection(client, db_session):
    actor = await make_user(db_session, role=UserRole.staff)
    response = await client.get(path(actor.id), headers=headers(actor.id))
    assert response.status_code == 200
    assert response.json()["data"]["actor"] == response.json()["data"]["user"]


@pytest.mark.parametrize("configured", ["", SERVICE_TOKEN])
def test_openapi_requires_configured_credentials_and_minimal_response(monkeypatch, configured):
    monkeypatch.setattr(settings, "internal_service_token", configured)
    schema = app.openapi()
    operation = schema["paths"]["/internal/billing/users/{user_id}"]["get"]
    assert operation["security"] == [
        {"BillingServiceToken": [], "BillingStaffBearer": []} if configured else {"BillingStaffBearer": []}
    ]
    assert schema["components"]["schemas"]["BillingRecipientIdentity"]["properties"].keys() == {"id", "role", "status"}
    assert operation["parameters"][0]["schema"]["format"] == "uuid"
    assert "400" in operation["responses"] and "422" not in operation["responses"]


async def test_handler_only_reads_no_writes_events_or_session_mutations():
    actor = User(id=uuid.uuid4(), role=UserRole.staff, status=UserStatus.active)
    recipient = User(id=uuid.uuid4(), role=UserRole.user, status=UserStatus.suspended)
    db = AsyncMock(spec=AsyncSession)
    db.get.return_value = recipient
    response = await billing.verify_billing_identity(recipient.id, Response(), actor.id, db)
    assert response.data.user.id == recipient.id
    assert db.mock_calls == [call.get(User, recipient.id)]
