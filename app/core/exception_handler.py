from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.core.exceptions import (
    EmailAlreadyExists,
    UsernameAlreadyExists,
    InvalidCredentials,
    PasswordResetTokenInvalid,
    TooManyPasswordResetRequests,
    SpotifyDisabled,
    SpotifyOAuthStateInvalid,
    SpotifyOAuthError,
    ConnectionNotFound,
    InternalServiceUnauthorized,
)
from app.core.exceptions import (
    EmailAlreadyExists,
    UsernameAlreadyExists,
    InvalidCredentials,
    UserNotFound,
    ProfileUnavailable,
    StaffOnlyError,
    AccountSuspended,
    SelfSuspensionError,
    TargetIsStaffError,
    AlreadySuspendedError,
    NotSuspendedError,
    InvalidPassword,
    FederatedAccount,
    TwoFactorAlreadyEnabled,
    TwoFactorSetupNotPending,
    InvalidTwoFactorCode,
    MfaTokenInvalid,
    TooManyAttempts,
    RateLimitUnavailable,
    TwoFactorNotEnabled,
    InvalidGoogleToken,
    IdentityProviderUnavailable,
)
from app.core.security import InvalidTokenError
from app.core.exceptions import FriendshipError


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    first_error = exc.errors()[0]
    detail = first_error.get("msg", "The request contains invalid data.")
    detail = detail.removeprefix("Value error, ")

    return JSONResponse(
        status_code=400,
        content={
            "type": "https://api.discordia.com/problems/validation-error",
            "title": "Validation error",
            "status": 400,
            "detail": detail,
            "instance": str(request.url),
        },
    )


async def email_already_exists_handler(
    request: Request,
    exc: EmailAlreadyExists,
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/email-already-exists",
            "title": "Email already exists",
            "status": 409,
            "detail": "The email is already registered.",
            "instance": str(request.url),
        },
    )


async def username_already_exists_handler(
    request: Request,
    exc: UsernameAlreadyExists,
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/email-already-exists",
            "title": "username already exists",
            "status": 409,
            "detail": "The username is already registered.",
            "instance": str(request.url),
        },
    )


async def invalid_credentials_handler(
    request: Request, exc: InvalidCredentials
) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={
            "type": "https://api.discordia.com/problems/invalid-credentials",
            "title": "Invalid credentials",
            "status": 401,
            "detail": "Email o contraseña incorrectos.",
            "instance": str(request.url),
        },
    )


async def invalid_token_handler(
    request: Request, exc: InvalidTokenError
) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={
            "type": "https://api.discordia.com/problems/invalid-token",
            "title": "Invalid token",
            "status": 401,
            "detail": str(exc) or "Token invalido o expirado.",
            "instance": str(request.url),
        },
    )


async def password_reset_token_invalid_handler(
    request: Request,
    exc: PasswordResetTokenInvalid,
) -> JSONResponse:
    return JSONResponse(
        status_code=410,
        content={
            "type": "https://api.discordia.com/problems/password-reset-token-invalid",
            "title": "Password reset token invalid",
            "status": 410,
            "detail": "El token de recuperacion es invalido, expiro o ya fue utilizado.",
            "instance": str(request.url),
        },
    )


async def too_many_password_reset_requests_handler(
    request: Request,
    exc: TooManyPasswordResetRequests,
) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        content={
            "type": "https://api.discordia.com/problems/too-many-password-reset-requests",
            "title": "Too many password reset requests",
            "status": 429,
            "detail": "Se supero el limite de solicitudes de recuperacion de contraseña. Intenta de nuevo mas tarde.",
        },
    )


async def user_not_found_handler(request: Request, exc: UserNotFound) -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={
            "type": "https://api.discordia.com/problems/user-not-found",
            "title": "User not found",
            "status": 404,
            "detail": "El usuario no existe.",
            "instance": str(request.url),
        },
    )


async def profile_unavailable_handler(
    request: Request, exc: ProfileUnavailable
) -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={
            "type": "https://api.discordia.com/problems/profile-unavailable",
            "title": "Profile unavailable",
            "status": 404,
            "detail": "El perfil no está disponible.",
            "instance": str(request.url),
        },
    )


async def staff_only_handler(request: Request, exc: StaffOnlyError) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={
            "type": "https://api.discordia.com/problems/staff-only",
            "title": "Forbidden",
            "status": 403,
            "detail": "Se requiere rol de staff.",
            "instance": str(request.url),
        },
    )


async def account_suspended_handler(
    request: Request, exc: AccountSuspended
) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={
            "type": "https://api.discordia.com/problems/account-suspended",
            "title": "Forbidden",
            "status": 403,
            "detail": "Tu cuenta está suspendida. Comunicate con el staff de la plataforma.",
            "instance": str(request.url),
        },
    )


async def self_suspension_handler(
    request: Request, exc: SelfSuspensionError
) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={
            "type": "https://api.discordia.com/problems/self-suspension",
            "title": "Forbidden",
            "status": 403,
            "detail": "No podés suspender tu propia cuenta.",
            "instance": str(request.url),
        },
    )


async def target_is_staff_handler(
    request: Request, exc: TargetIsStaffError
) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={
            "type": "https://api.discordia.com/problems/target-is-staff",
            "title": "Forbidden",
            "status": 403,
            "detail": "No se puede suspender a una cuenta con rol staff.",
            "instance": str(request.url),
        },
    )


async def already_suspended_handler(
    request: Request, exc: AlreadySuspendedError
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/already-suspended",
            "title": "Conflict",
            "status": 409,
            "detail": "La cuenta ya está suspendida.",
            "instance": str(request.url),
        },
    )


async def not_suspended_handler(
    request: Request, exc: NotSuspendedError
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/not-suspended",
            "title": "Conflict",
            "status": 409,
            "detail": "La cuenta no está suspendida.",
            "instance": str(request.url),
        },
    )


async def invalid_password_handler(request: Request, exc: InvalidPassword) -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={
            "type": "https://api.discordia.com/problems/invalid-password",
            "title": "Invalid password",
            "status": 403,
            "detail": "La contraseña es incorrecta.",
            "instance": str(request.url),
        },
    )


async def federated_account_handler(request: Request, exc: FederatedAccount) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/federated-account",
            "title": "Federated account",
            "status": 409,
            "detail": exc.detail,
            "instance": str(request.url),
        },
    )


async def two_factor_already_enabled_handler(
    request: Request, exc: TwoFactorAlreadyEnabled
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/mfa-already-enabled",
            "title": "Two-factor authentication already enabled",
            "status": 409,
            "detail": "La verificación en dos pasos ya está activada.",
            "instance": str(request.url),
        },
    )


async def two_factor_setup_not_pending_handler(
    request: Request, exc: TwoFactorSetupNotPending
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/mfa-setup-not-pending",
            "title": "No pending two-factor setup",
            "status": 409,
            "detail": exc.detail,
            "instance": str(request.url),
        },
    )


async def invalid_two_factor_code_handler(
    request: Request, exc: InvalidTwoFactorCode
) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "type": "https://api.discordia.com/problems/invalid-mfa-code",
            "title": "Invalid two-factor code",
            "status": 400,
            "detail": "El código no es válido o ya se usó.",
            "instance": str(request.url),
        },
    )


async def mfa_token_invalid_handler(request: Request, exc: MfaTokenInvalid) -> JSONResponse:
    # 401 sin riesgo para los clientes: /auth/login/2fa no lleva Authorization, asi que
    # no dispara el refresh ni cierra ninguna sesion.
    return JSONResponse(
        status_code=401,
        content={
            "type": "https://api.discordia.com/problems/mfa-token-invalid",
            "title": "Invalid MFA token",
            "status": 401,
            "detail": "La verificación venció o ya no es válida. Iniciá sesión de nuevo.",
            "instance": str(request.url),
        },
    )


async def too_many_attempts_handler(request: Request, exc: TooManyAttempts) -> JSONResponse:
    return JSONResponse(
        status_code=429,
        headers={"Retry-After": str(exc.retry_after)},
        content={
            "type": "https://api.discordia.com/problems/too-many-attempts",
            "title": "Too many attempts",
            "status": 429,
            "detail": "Demasiados intentos fallidos. Esperá unos minutos antes de volver a intentar.",
            "instance": str(request.url),
        },
    )


async def rate_limit_unavailable_handler(
    request: Request, exc: RateLimitUnavailable
) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "type": "https://api.discordia.com/problems/temporarily-unavailable",
            "title": "Temporarily unavailable",
            "status": 503,
            "detail": "No pudimos verificar el código en este momento. Intentá de nuevo en unos minutos.",
            "instance": str(request.url),
        },
    )


async def two_factor_not_enabled_handler(
    request: Request, exc: TwoFactorNotEnabled
) -> JSONResponse:
    return JSONResponse(
        status_code=409,
        content={
            "type": "https://api.discordia.com/problems/mfa-not-enabled",
            "title": "Two-factor authentication not enabled",
            "status": 409,
            "detail": "No tenés la verificación en dos pasos activada.",
            "instance": str(request.url),
        },
    )


async def invalid_google_token_handler(
    request: Request, exc: InvalidGoogleToken
) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={
            "type": "https://api.discordia.com/problems/invalid-google-token",
            "title": "Invalid Google token",
            "status": 401,
            "detail": "No pudimos validar tu cuenta de Google. Intentá de nuevo.",
            "instance": str(request.url),
        },
    )


async def identity_provider_unavailable_handler(
    request: Request, exc: IdentityProviderUnavailable
) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "type": "https://api.discordia.com/problems/identity-provider-unavailable",
            "title": "Identity provider unavailable",
            "status": 503,
            "detail": "Google no está respondiendo. Podés ingresar con tu email y contraseña.",
            "instance": str(request.url),
        },
    )


async def spotify_disabled_handler(
    request: Request, exc: SpotifyDisabled
) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={
            "type": "https://api.discordia.com/problems/spotify-disabled",
            "title": "Spotify no disponible",
            "status": 503,
            "detail": "La integración con Spotify no está habilitada.",
            "instance": str(request.url),
        },
    )


async def spotify_oauth_state_invalid_handler(
    request: Request, exc: SpotifyOAuthStateInvalid
) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={
            "type": "https://api.discordia.com/problems/spotify-oauth-state-invalid",
            "title": "Solicitud de Spotify inválida",
            "status": 400,
            "detail": "La conexión con Spotify venció o ya se usó. Empezá de nuevo.",
            "instance": str(request.url),
        },
    )


async def spotify_oauth_error_handler(
    request: Request, exc: SpotifyOAuthError
) -> JSONResponse:
    detail = str(exc) or "No pudimos vincular tu cuenta de Spotify."
    return JSONResponse(
        status_code=502,
        content={
            "type": "https://api.discordia.com/problems/spotify-oauth-error",
            "title": "Spotify no respondió",
            "status": 502,
            "detail": detail,
            "instance": str(request.url),
        },
    )


async def connection_not_found_handler(
    request: Request, exc: ConnectionNotFound
) -> JSONResponse:
    return JSONResponse(
        status_code=404,
        content={
            "type": "https://api.discordia.com/problems/connection-not-found",
            "title": "Conexión no encontrada",
            "status": 404,
            "detail": "No tenés esa cuenta vinculada.",
            "instance": str(request.url),
        },
    )


async def internal_service_unauthorized_handler(
    request: Request, exc: InternalServiceUnauthorized
) -> JSONResponse:
    return JSONResponse(
        status_code=401,
        content={
            "type": "https://api.discordia.com/problems/internal-service-unauthorized",
            "title": "No autorizado",
            "status": 401,
            "detail": "Token de servicio inválido.",
            "instance": str(request.url),
        },
    )


async def friendship_error_handler(request: Request, exc: "FriendshipError") -> JSONResponse:
    # Mismo formato problem+json que el resto del servicio, con `code` para el cliente.
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "type": f"https://api.discordia.com/problems/{exc.code.replace('_', '-')}",
            "title": exc.code,
            "status": exc.status_code,
            "detail": exc.detail,
            "code": exc.code,
            "instance": str(request.url),
        },
    )
