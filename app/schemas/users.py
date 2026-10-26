from pydantic import (
    BaseModel,
    Field,
    EmailStr,
    field_validator,
    model_validator,
    ConfigDict,
)
from datetime import datetime
import uuid
from app.models.models import UserRole, UserStatus
from app.core.validators import validate_password_strength


class CreateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def validator_password(cls, password: str):
        return validate_password_strength(password)


class CreateUserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    name: str
    id: uuid.UUID
    email: str
    role: UserRole
    created_at: datetime


class AuthSession(BaseModel):

    user: CreateUserResponse
    access_token: str
    refresh_token: str
    expires_in: int


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LogoutRequest(BaseModel):
    refresh_token: str


class RefreshRequest(BaseModel):
    refresh_token: str


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int


class MessageResponse(BaseModel):
    message: str


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str
    new_password_confirmation: str

    @field_validator("new_password")
    @classmethod
    def validator_new_password(cls, new_password: str):
        return validate_password_strength(new_password)

    @model_validator(mode="after")
    def validator_passwords_match(self):
        if self.new_password != self.new_password_confirmation:
            raise ValueError("Las contraseñas no coinciden")
        return self


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    email: str
    role: UserRole
    created_at: datetime
    bio: str | None
    avatar_url: str | None


class PublicUserResponse(BaseModel):
    """Perfil visible para otros usuarios: nunca incluye email ni rol."""

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    avatar_url: str | None


class PublicUserProfileResponse(BaseModel):
    """Perfil publico individual (CA1/CA2): solo nombre, foto y descripcion.

    No incluye email, rol, estado ni mensajes directos.
    """

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    avatar_url: str | None
    bio: str | None


class UpdateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    bio: str | None = Field(default=None, max_length=190)
    avatar_url: str | None = Field(default=None, max_length=2048)


class AdminUserResponse(BaseModel):
    """Fila del listado de staff: incluye email, rol y estado."""

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    email: str
    role: UserRole
    status: UserStatus
    created_at: datetime


class AdminUsersPage(BaseModel):
    data: list[AdminUserResponse]
    nextCursor: str | None
    total: int


class SuspendUserRequest(BaseModel):
    """Motivo de la suspensión: obligatorio y con trazabilidad."""

    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def validator_reason(cls, reason: str) -> str:
        stripped = reason.strip()
        if not stripped:
            raise ValueError("El motivo no puede estar vacío.")
        return stripped
