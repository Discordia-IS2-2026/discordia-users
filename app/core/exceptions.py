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