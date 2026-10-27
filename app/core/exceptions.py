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
