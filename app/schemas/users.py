from pydantic import BaseModel, Field, EmailStr, field_validator, ConfigDict
from datetime import datetime
import re
import uuid
from app.models.models import UserRole

class CreateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    email: EmailStr
    password: str

    @field_validator("password")
    @classmethod
    def validator_pass(cls, password: str):
            
            if len(password) < 8:
                raise ValueError("La contraseña debe tener al menos 8 caracteres")
            
            if not re.search(r"[A-Z]", password):
                raise ValueError("La contraseña debe contener una mayuscula")

            if not re.search(r"[a-z]", password):
                raise ValueError("La contraseña debe contener una minuscula")

            if not re.search(r"\d", password):
                raise ValueError("La contraseña debe contener un numero")

            return password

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

class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    email: str
    role: UserRole
    created_at: datetime
    bio: str | None
    avatar_url: str | None


class UpdateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    bio: str | None = Field(default=None, max_length=190)
    avatar_url: str | None = Field(default=None, max_length=2048)