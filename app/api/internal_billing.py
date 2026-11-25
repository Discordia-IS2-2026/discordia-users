"""Read-only, fail-closed authorization for Billing staff compensations."""

import asyncio
import hmac
import time
from uuid import UUID

from fastapi import APIRouter, Depends, Request, Response, Security
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import InvalidTokenError
from app.core.redis_client import is_session_revoked
from app.core.security import TokenType, decode_token
from app.db.session import get_db
from app.models.models import User
from app.schemas.internal_billing import (
    BillingIdentityContext,
    BillingIdentityResponse,
    BillingRecipientIdentity,
    BillingStaffIdentity,
    BillingVerificationProblem,
)

router_internal_billing = APIRouter(prefix="/internal/billing", tags=["Internal Billing"])
service_key = APIKeyHeader(
    name="x-internal-token", scheme_name="BillingServiceToken", auto_error=False
)
staff_bearer = HTTPBearer(scheme_name="BillingStaffBearer", auto_error=False)
REVOCATION_TIMEOUT_SECONDS = 2


class BillingVerificationError(Exception):
    def __init__(self, status: int, code: str, detail: str):
        self.status = status
        self.code = code
        self.detail = detail


async def billing_verification_error_handler(
    request: Request, exc: BillingVerificationError
) -> JSONResponse:
    titles = {
        401: "Unauthorized", 403: "Forbidden",
        404: "Not Found", 503: "Service Unavailable",
    }
    return JSONResponse(
        status_code=exc.status,
        media_type="application/problem+json",
        headers={"Cache-Control": "no-store"},
        content={
            "type": "about:blank",
            "title": titles[exc.status],
            "status": exc.status,
            "detail": exc.detail,
            "code": exc.code,
            "instance": request.url.path,
        },
    )


def unavailable() -> BillingVerificationError:
    return BillingVerificationError(
        503, "BILLING_VERIFICATION_UNAVAILABLE", "Identity verification is unavailable"
    )


async def require_billing_service(token: str | None = Security(service_key)) -> None:
    # Match existing internal routes: optional service credential, mandatory staff JWT.
    expected = settings.internal_service_token
    if not expected:
        return
    if len(expected) < 32 or any(character.isspace() for character in expected):
        raise unavailable()
    if token is None or not hmac.compare_digest(token.encode(), expected.encode()):
        raise BillingVerificationError(
            401, "INTERNAL_SERVICE_UNAUTHORIZED", "A valid service credential is required"
        )


async def billing_actor_id(
    _service: None = Depends(require_billing_service),
    credentials: HTTPAuthorizationCredentials | None = Security(staff_bearer),
) -> UUID:
    if credentials is None:
        raise BillingVerificationError(401, "IDENTITY_REQUIRED", "A valid access token is required")
    try:
        payload = decode_token(credentials.credentials, TokenType.access)
        actor_id = UUID(payload["sub"])
        issued_at, expires = payload.get("iat"), payload.get("exp")
        if (
            type(issued_at) is not int
            or type(expires) is not int
            or issued_at > time.time()
            or expires <= issued_at
        ):
            raise ValueError("Invalid identity claims")
    except (InvalidTokenError, ValueError, TypeError, KeyError, AttributeError):
        raise BillingVerificationError(
            401, "IDENTITY_REQUIRED", "A valid access token is required"
        ) from None
    if payload.get("rol") != "staff":
        raise BillingVerificationError(
            403, "STAFF_AUTHORITY_REVOKED", "A staff access token is required"
        )
    try:
        revoked = await asyncio.wait_for(
            is_session_revoked(str(actor_id), issued_at), timeout=REVOCATION_TIMEOUT_SECONDS
        )
    except Exception:
        # Redis outage, timeout or malformed revocation data cannot authorize.
        raise unavailable() from None
    if revoked:
        raise BillingVerificationError(401, "IDENTITY_REQUIRED", "The session is no longer valid")
    return actor_id


@router_internal_billing.get(
    "/users/{user_id}",
    response_model=BillingIdentityResponse,
    responses={
        400: {"description": "Invalid recipient UUID (existing Users validation format)"},
        **{
            status: {"model": BillingVerificationProblem, "description": description}
            for status, description in {
                401: "Invalid access token, revoked session or configured service credential",
                403: "Access token does not carry the global staff role",
                404: "Authenticated recipient lookup: BILLING_RECIPIENT_NOT_FOUND",
                503: "Invalid configured service credential, Redis or database unavailable",
            }.items()
        },
    },
)
async def verify_billing_identity(
    user_id: UUID,
    response: Response,
    actor_id: UUID = Depends(billing_actor_id),
    db: AsyncSession = Depends(get_db),
) -> BillingIdentityResponse:
    """Require a non-revoked staff JWT and the service credential when configured.

    Like /admin, staff authority comes from the JWT, not a live actor lookup.
    Recipients may be active/suspended and user/staff. Only their state is read
    from PostgreSQL; actor.status denotes an authorized session for compatibility.
    """
    response.headers["Cache-Control"] = "no-store"
    try:
        # Dependency validation precedes this lookup; identity headers are ignored.
        recipient = await db.get(User, user_id)
        if recipient is None:
            raise BillingVerificationError(
                404, "BILLING_RECIPIENT_NOT_FOUND", "Recipient does not exist"
            )
        return BillingIdentityResponse(
            data=BillingIdentityContext(
                actor=BillingStaffIdentity(id=actor_id, role="staff", status="active"),
                user=BillingRecipientIdentity(
                    id=recipient.id, role=recipient.role, status=recipient.status
                ),
            )
        )
    except SQLAlchemyError:
        raise unavailable() from None
