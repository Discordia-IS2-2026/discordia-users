from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.users import AuthSession


class ProblemDetail(BaseModel):
    """Error en formato problem+json, como el resto de la API (para el OpenAPI)."""

    type: str
    title: str
    status: int
    detail: str
    instance: str


class TwoFactorSetupRequest(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class TwoFactorSetupResponse(BaseModel):
    # URI para el QR (otpauth://totp/Discordia:<email>?secret=...&issuer=Discordia).
    otpauth_uri: str
    # El mismo secreto en texto, para cargarlo a mano (por ejemplo, en el mismo telefono).
    secret: str


class TwoFactorConfirmRequest(BaseModel):
    # El formato (6 digitos) lo valida la verificacion: un codigo mal formado es un
    # codigo invalido (400), no un error de validacion distinto.
    code: str = Field(max_length=32)


class TwoFactorConfirmResponse(BaseModel):
    # Codigos de recuperacion de un solo uso: se devuelven UNA sola vez.
    recovery_codes: list[str]


class MfaChallengeResponse(BaseModel):
    """Respuesta del login cuando la cuenta tiene 2FA activo: todavia no hay sesion.
    El cliente pide el codigo y llama a POST /auth/login/2fa con este mfa_token."""

    mfa_required: Literal[True] = True
    mfa_token: str
    # Segundos que tiene para ingresar el codigo.
    expires_in: int


class GoogleMfaRequired(MfaChallengeResponse):
    """POST /auth/google con 2FA activo: el mismo desafio que /auth/login, con el
    `status` que distingue las respuestas de ese endpoint."""

    status: Literal["mfa_required"] = "mfa_required"


class LoginTwoFactorRequest(BaseModel):
    mfa_token: str = Field(min_length=1, max_length=2048)
    # TOTP de 6 digitos o codigo de recuperacion (XXXX-XXXX-XXXX-XXXX; tambien sin
    # guiones y en minusculas).
    code: str = Field(max_length=32)


class LoginTwoFactorResponse(AuthSession):
    """La sesion, como el login, mas si se uso un codigo de recuperacion."""

    recovery_code_used: bool = False
    # Solo con un codigo de recuperacion: cuantos quedan (conviene regenerarlos).
    recovery_codes_remaining: int | None = None


class TwoFactorPasswordRequest(BaseModel):
    """Acciones sensibles sobre el 2FA que vuelven a pedir la contrasena
    (regenerar codigos de recuperacion, desactivar)."""

    password: str = Field(min_length=1, max_length=256)


class RecoveryCodesResponse(BaseModel):
    # Codigos nuevos de un solo uso: se devuelven UNA sola vez. Los anteriores ya no sirven.
    recovery_codes: list[str]
