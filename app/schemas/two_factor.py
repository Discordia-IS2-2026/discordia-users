from pydantic import BaseModel, Field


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
