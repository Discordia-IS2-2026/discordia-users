from fastapi import FastAPI
from app.api.health import router_health
from app.api.auth import router_auth
from app.api.users import router_users
from app.api.admin_users import router_admin

app = FastAPI()
import logging
from app.core.logging import setup_logging
from app.core.exceptions import (
    EmailAlreadyExists,
    UsernameAlreadyExists,
    InvalidCredentials,
    InvalidTokenError,
    PasswordResetTokenInvalid,
    TooManyPasswordResetRequests,
)
from app.core.exception_handler import (
    email_already_exists_handler,
    validation_exception_handler,
    username_already_exists_handler,
    invalid_credentials_handler,
    invalid_token_handler,
    password_reset_token_invalid_handler,
    too_many_password_reset_requests_handler,
)
from app.core.exceptions import (
    EmailAlreadyExists,
    UsernameAlreadyExists,
    InvalidCredentials,
    InvalidTokenError,
    UserNotFound,
    ProfileUnavailable,
    StaffOnlyError,
    AccountSuspended,
    SelfSuspensionError,
    TargetIsStaffError,
    AlreadySuspendedError,
    NotSuspendedError,
    InvalidGoogleToken,
    IdentityProviderUnavailable,
)
from app.core.exception_handler import (
    email_already_exists_handler,
    validation_exception_handler,
    username_already_exists_handler,
    invalid_credentials_handler,
    invalid_token_handler,
    user_not_found_handler,
    profile_unavailable_handler,
    staff_only_handler,
    account_suspended_handler,
    self_suspension_handler,
    target_is_staff_handler,
    already_suspended_handler,
    not_suspended_handler,
    invalid_google_token_handler,
    identity_provider_unavailable_handler,
)
from fastapi.exceptions import RequestValidationError

setup_logging()
logger = logging.getLogger(__name__)

app.include_router(router_health)
app.include_router(router_auth)
app.include_router(router_users)
app.include_router(router_admin)

app.add_exception_handler(
    RequestValidationError,
    validation_exception_handler,
)

app.add_exception_handler(
    EmailAlreadyExists,
    email_already_exists_handler,
)

app.add_exception_handler(
    UsernameAlreadyExists,
    username_already_exists_handler,
)

app.add_exception_handler(
    InvalidCredentials,
    invalid_credentials_handler,
)

app.add_exception_handler(InvalidTokenError, invalid_token_handler)

app.add_exception_handler(
    PasswordResetTokenInvalid, password_reset_token_invalid_handler
)

app.add_exception_handler(
    TooManyPasswordResetRequests, too_many_password_reset_requests_handler
)
app.add_exception_handler(UserNotFound, user_not_found_handler)
app.add_exception_handler(ProfileUnavailable, profile_unavailable_handler)
app.add_exception_handler(StaffOnlyError, staff_only_handler)
app.add_exception_handler(AccountSuspended, account_suspended_handler)
app.add_exception_handler(SelfSuspensionError, self_suspension_handler)
app.add_exception_handler(TargetIsStaffError, target_is_staff_handler)
app.add_exception_handler(AlreadySuspendedError, already_suspended_handler)
app.add_exception_handler(NotSuspendedError, not_suspended_handler)
app.add_exception_handler(InvalidGoogleToken, invalid_google_token_handler)
app.add_exception_handler(IdentityProviderUnavailable, identity_provider_unavailable_handler)


@app.get("/")
def read_root():
    logger.info("root_endpoint_called")

    return {"hola": "root"}
