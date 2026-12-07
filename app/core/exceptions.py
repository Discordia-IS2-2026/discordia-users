class EmailAlreadyExists(Exception):
    pass


class UsernameAlreadyExists(Exception):
    pass

class InvalidCredentials(Exception):
    pass

class InvalidTokenError(Exception):
    pass

class PasswordResetTokenInvalid(Exception):
    pass

class TooManyPasswordResetRequests(Exception):
    pass
class UserNotFound(Exception):
    pass

class ProfileUnavailable(Exception):
    """El perfil publico no existe o la cuenta no esta disponible (CA3)."""
    pass

class StaffOnlyError(Exception):
    """El token es valido pero su rol no es staff."""
    pass

class AccountSuspended(Exception):
    """El usuario existe pero su cuenta esta suspendida."""
    pass

class SelfSuspensionError(Exception):
    """Un staff no puede suspender su propia cuenta."""
    pass

class TargetIsStaffError(Exception):
    """No se puede suspender a una cuenta con rol staff."""
    pass

class AlreadySuspendedError(Exception):
    """La cuenta ya estaba suspendida."""
    pass

class NotSuspendedError(Exception):
    """No se puede reactivar una cuenta que no esta suspendida."""
    pass

class TwoFactorSecretUnreadable(Exception):
    """El secreto TOTP guardado no se puede descifrar (otra clave o dato alterado)."""
    pass

class InvalidPassword(Exception):
    """La contrasena no coincide en una accion que la vuelve a pedir (no es un login).

    Responde 403, no 401: en los clientes un 401 con sesion dispara el refresh y,
    si falla, cierra la sesion; un error de tipeo no tiene que desloguear."""
    pass

class FederatedAccount(Exception):
    """La cuenta es solo de Google (sin contrasena): el segundo factor lo da Google,
    no el 2FA de Discordia (ver ADR-0002)."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail

class TwoFactorAlreadyEnabled(Exception):
    """El usuario ya tiene el 2FA activo."""
    pass

class TwoFactorSetupNotPending(Exception):
    """No hay una activacion de 2FA en curso, o vencio."""

    def __init__(self, detail: str):
        super().__init__(detail)
        self.detail = detail

class InvalidTwoFactorCode(Exception):
    """El codigo TOTP no es valido (incorrecto, fuera de la ventana o ya usado)."""
    pass

class MfaTokenInvalid(Exception):
    """El mfa_token del login con 2FA no sirve: invalido, vencido, de otro tipo, ya
    usado o bloqueado por intentos fallidos. Hay que volver a loguearse."""
    pass

class TooManyAttempts(Exception):
    """Demasiados intentos fallidos de 2FA para la cuenta en la ventana actual."""

    def __init__(self, retry_after: int):
        super().__init__()
        self.retry_after = retry_after

class RateLimitUnavailable(Exception):
    """No se pudo consultar el limite de intentos (Redis caido): fail-closed."""
    pass

class TwoFactorNotEnabled(Exception):
    """El usuario no tiene el 2FA activo (o pendiente, segun la accion)."""
    pass

class InvalidGoogleToken(Exception):
    """El ID token de Google es invalido, expiro, no es para esta app o su email no esta verificado."""
    pass

class IdentityProviderUnavailable(Exception):
    """No se pudo contactar a Google para validar el token (CA3)."""
    pass


class SpotifyDisabled(Exception):
    """La integracion con Spotify no esta habilitada o configurada."""
    pass


class SpotifyOAuthStateInvalid(Exception):
    """El `state` del callback no existe, ya se uso o expiro."""
    pass


class SpotifyOAuthError(Exception):
    """El proveedor rechazo el canje del codigo o la cuenta no se pudo vincular."""
    pass


class ConnectionNotFound(Exception):
    """El usuario no tiene una conexion con ese proveedor."""
    pass


class InternalServiceUnauthorized(Exception):
    """Falta o no coincide el header x-internal-token de un endpoint interno."""
    pass


class FriendshipError(Exception):
    """Error de la API de amigos con su status HTTP y un codigo estable.

    El cliente decide el mensaje a mostrar por `code` (no por el texto): por
    ejemplo friend_request_blocked o already_friends.
    """

    def __init__(self, status_code: int, code: str, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.code = code
        self.detail = detail
