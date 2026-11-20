from fastapi import FastAPI
from app.api.health import router_health
from app.api.auth import router_auth
from app.api.users import router_users
from app.api.admin_users import router_admin
from app.api.two_factor import router_two_factor
from app.api.connections import router_connections, router_internal_spotify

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
    SpotifyDisabled,
    SpotifyOAuthStateInvalid,
    SpotifyOAuthError,
    ConnectionNotFound,
    InternalServiceUnauthorized,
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
    invalid_password_handler,
    federated_account_handler,
    two_factor_already_enabled_handler,
    two_factor_setup_not_pending_handler,
    invalid_two_factor_code_handler,
    mfa_token_invalid_handler,
    too_many_attempts_handler,
    rate_limit_unavailable_handler,
    two_factor_not_enabled_handler,
    invalid_google_token_handler,
    identity_provider_unavailable_handler,
    spotify_disabled_handler,
    spotify_oauth_state_invalid_handler,
    spotify_oauth_error_handler,
    connection_not_found_handler,
    internal_service_unauthorized_handler,
)
from fastapi.exceptions import RequestValidationError

setup_logging()
logger = logging.getLogger(__name__)

app.include_router(router_health)
app.include_router(router_auth)
# Connections ANTES de users: /users/connections debe matchear antes que
# /users/{user_id} (que espera un UUID).
app.include_router(router_connections)
app.include_router(router_internal_spotify)
app.include_router(router_users)
app.include_router(router_admin)
app.include_router(router_two_factor)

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
app.add_exception_handler(InvalidPassword, invalid_password_handler)
app.add_exception_handler(FederatedAccount, federated_account_handler)
app.add_exception_handler(TwoFactorAlreadyEnabled, two_factor_already_enabled_handler)
app.add_exception_handler(TwoFactorSetupNotPending, two_factor_setup_not_pending_handler)
app.add_exception_handler(InvalidTwoFactorCode, invalid_two_factor_code_handler)
app.add_exception_handler(MfaTokenInvalid, mfa_token_invalid_handler)
app.add_exception_handler(TooManyAttempts, too_many_attempts_handler)
app.add_exception_handler(RateLimitUnavailable, rate_limit_unavailable_handler)
app.add_exception_handler(TwoFactorNotEnabled, two_factor_not_enabled_handler)
app.add_exception_handler(InvalidGoogleToken, invalid_google_token_handler)
app.add_exception_handler(IdentityProviderUnavailable, identity_provider_unavailable_handler)
app.add_exception_handler(SpotifyDisabled, spotify_disabled_handler)
app.add_exception_handler(SpotifyOAuthStateInvalid, spotify_oauth_state_invalid_handler)
app.add_exception_handler(SpotifyOAuthError, spotify_oauth_error_handler)
app.add_exception_handler(ConnectionNotFound, connection_not_found_handler)
app.add_exception_handler(InternalServiceUnauthorized, internal_service_unauthorized_handler)


@app.get("/")
def read_root():
    logger.info("root_endpoint_called")

    return {"hola": "root"}
