"""Minimal identity context; no profiles, contacts or financial information."""

from uuid import UUID
from typing import Literal

from pydantic import BaseModel, Field

from app.models.models import UserRole, UserStatus


class BillingStaffIdentity(BaseModel):
    id: UUID
    role: Literal["staff"]
    status: Literal["active"] = Field(
        description="Authorized non-revoked session; not a live actor account-state lookup."
    )


class BillingRecipientIdentity(BaseModel):
    id: UUID
    role: UserRole
    status: UserStatus


class BillingIdentityContext(BaseModel):
    actor: BillingStaffIdentity
    user: BillingRecipientIdentity


class BillingIdentityResponse(BaseModel):
    data: BillingIdentityContext


class BillingVerificationProblem(BaseModel):
    type: str
    title: str
    status: int
    detail: str
    code: str
    instance: str
