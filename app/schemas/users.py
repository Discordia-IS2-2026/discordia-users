from pydantic import (
    BaseModel,
    Field,
    EmailStr,
    field_validator,
    model_validator,
    ConfigDict,
)
from datetime import datetime
from typing import Literal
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


class GoogleLoginRequest(BaseModel):
    id_token: str = Field(min_length=1)


class GoogleAuthenticated(BaseModel):
    """CA1/CA2: la identidad ya tenia cuenta (o se vinculo por email)."""

    status: Literal["authenticated"] = "authenticated"
    session: AuthSession


class GoogleUsernameRequired(BaseModel):
    """Primer login con Google sin cuenta previa: falta elegir el nombre de usuario."""

    status: Literal["username_required"] = "username_required"
    signup_token: str
    email: str
    suggested_name: str
    avatar_url: str | None


class GoogleUsernameRequest(BaseModel):
    signup_token: str = Field(min_length=1)
    name: str = Field(min_length=1, max_length=255)

    @field_validator("name")
    @classmethod
    def validator_name(cls, name: str) -> str:
        name = name.strip()
        if not name:
            raise ValueError("El nombre de usuario no puede estar vacío")
        return name


class UsernameAvailability(BaseModel):
    name: str
    available: bool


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


# Temas predefinidos del cliente, mas "custom" (acento y fondo elegidos por el
# usuario). El cliente arma la paleta completa a partir de este id.
ThemeId = Literal[
    "default",
    "crimson",
    "pastel-pink",
    "synthwave",
    "fire",
    "neon",
    "frutiger-aero",
    "spooky",
    "christmas",
    "custom",
]
HEX_COLOR_PATTERN = r"^#[0-9a-fA-F]{6}$"


class AppearanceResponse(BaseModel):
    """Tema del cliente guardado en la cuenta (solo en el perfil propio)."""

    theme: ThemeId = "default"
    custom_accent: str | None = None
    custom_background: str | None = None


class UpdateAppearanceRequest(BaseModel):
    """Elegir un tema. Con "custom" hay que mandar los dos colores (#rrggbb).

    Los colores personalizados se conservan al pasar a un tema predefinido, asi
    volver a "custom" recupera el ultimo que armo el usuario.
    """

    theme: ThemeId
    custom_accent: str | None = Field(default=None, pattern=HEX_COLOR_PATTERN)
    custom_background: str | None = Field(default=None, pattern=HEX_COLOR_PATTERN)

    @model_validator(mode="after")
    def validator_custom_colors(self):
        if self.theme == "custom" and (
            self.custom_accent is None or self.custom_background is None
        ):
            raise ValueError(
                "El tema personalizado necesita un color de acento y uno de fondo."
            )
        return self


# Ids del catalogo de sonidos de los clientes (minusculas, numeros y guiones).
# No se valida contra una lista fija: sumar un tono es tarea de los clientes, y
# uno desconocido vuelve al predeterminado al reproducirse.
SOUND_ID_PATTERN = r"^[a-z0-9]+(?:-[a-z0-9]+)*$"
# La cancion mas larga del catalogo dura ~7 min; el cliente ajusta el inicio a
# la duracion real.
MAX_RINGTONE_START_SECONDS = 3600


class SoundsResponse(BaseModel):
    """Sonidos del cliente guardados en la cuenta (solo en el perfil propio)."""

    call_ringtone: str = "thunderstruck"
    call_ringtone_start: int = 0
    message_sound: str = "pikmin"


class UpdateSoundsRequest(BaseModel):
    """Elegir el tono de llamada (y desde que segundo suena) y el sonido de mensaje."""

    call_ringtone: str = Field(min_length=1, max_length=64, pattern=SOUND_ID_PATTERN)
    call_ringtone_start: int = Field(default=0, ge=0, le=MAX_RINGTONE_START_SECONDS)
    message_sound: str = Field(min_length=1, max_length=64, pattern=SOUND_ID_PATTERN)


class UserProfileResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    email: str
    role: UserRole
    created_at: datetime
    bio: str | None
    avatar_url: str | None
    custom_status: str | None
    custom_status_emoji: str | None
    # Solo en el perfil propio (no en los publicos): si tiene la verificacion en dos
    # pasos activa. No sale de la fila de users: lo completa el endpoint.
    two_factor_enabled: bool = False
    # Solo en el perfil propio: si la cuenta tiene contraseña de Discordia. False en las
    # cuentas solo de Google, que no usan el 2FA de Discordia. Lo completa el endpoint.
    has_password: bool = Field(
        default=False,
        description=(
            "Solo en el perfil propio. false en las cuentas creadas con Google sin "
            "contraseña: no usan el 2FA de Discordia (delegan el segundo factor en Google)."
        ),
    )
    # Solo en el perfil propio: tema del cliente. Lo completa el endpoint.
    appearance: AppearanceResponse = Field(default_factory=AppearanceResponse)
    # Solo en el perfil propio: tono de llamada y sonido de mensaje.
    sounds: SoundsResponse = Field(default_factory=SoundsResponse)


class PublicUserResponse(BaseModel):
    """Perfil visible para otros usuarios: nunca incluye email ni rol.

    Incluye el estado personalizado para que las listas de miembros puedan
    mostrarlo junto al nombre (CA1).
    """

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    avatar_url: str | None
    custom_status: str | None
    custom_status_emoji: str | None
    # Cuenta de servicio (bot de musica): el front la usa para ofrecer los
    # comandos del bot al escribir el prefijo en un servidor donde esta.
    is_bot: bool = False


class PublicUserProfileResponse(BaseModel):
    """Perfil publico individual (CA1/CA2): nombre, foto, descripcion y estado.

    No incluye email, rol, estado de la cuenta ni mensajes directos. El estado
    personalizado (CA1) es opcional: NULL si el usuario no configuro uno (CA2).
    """

    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    avatar_url: str | None
    bio: str | None
    custom_status: str | None
    custom_status_emoji: str | None
    is_bot: bool = False


class UpdateUserRequest(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    bio: str | None = Field(default=None, max_length=190)
    avatar_url: str | None = Field(default=None, max_length=2048)
    custom_status: str | None = Field(default=None, max_length=64)
    custom_status_emoji: str | None = Field(default=None, max_length=32)

    @field_validator("custom_status")
    @classmethod
    def validator_custom_status(cls, custom_status: str | None) -> str | None:
        """Normaliza el estado personalizado.

        Un texto vacio o solo con espacios equivale a eliminarlo (CA3), asi que
        se guarda como NULL. El limite de 64 caracteres se valida sobre el texto
        ya recortado.
        """
        if custom_status is None:
            return None
        stripped = custom_status.strip()
        if not stripped:
            return None
        if len(stripped) > 64:
            raise ValueError(
                "El estado personalizado no puede superar los 64 caracteres."
            )
        return stripped

    @field_validator("custom_status_emoji")
    @classmethod
    def validator_custom_status_emoji(cls, emoji: str | None) -> str | None:
        """Normaliza el emoji que acompana al estado.

        Un valor vacio equivale a no tener emoji (CA2). El limite es amplio (32)
        para aceptar secuencias ZWJ, banderas y modificadores de tono de piel.
        """
        if emoji is None:
            return None
        stripped = emoji.strip()
        if not stripped:
            return None
        if len(stripped) > 32:
            raise ValueError(
                "El emoji del estado no puede superar los 32 caracteres."
            )
        return stripped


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


class AdminUserName(BaseModel):
    id: uuid.UUID
    name: str


class UserModerationActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    action: str
    actor_id: uuid.UUID | None
    reason: str | None
    occurred_at: datetime


class UserSessionActivity(BaseModel):
    id: uuid.UUID
    occurred_at: datetime


class AdminUserDossier(BaseModel):
    user: AdminUserResponse
    recent_sessions: list[UserSessionActivity]
    moderation_actions: list[UserModerationActionResponse]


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
