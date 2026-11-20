from cryptography.fernet import Fernet
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):

    # hide_input_in_errors: si una variable es invalida, el error de arranque no
    # repite su valor (la clave de 2FA, JWT_SECRET o contrasenas no van a los logs).
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore", hide_input_in_errors=True
    )

    log_level: str = Field(validation_alias="LOG_LEVEL")
    environment: str = Field(validation_alias="ENVIRONMENT")

    jwt_secret_key: str = Field(validation_alias="JWT_SECRET")
    jwt_algorithm: str = Field(validation_alias="JWT_ALGORITHM")
    access_token_expire_minutes: int = Field(validation_alias="ACCESS_TOKEN_EXPIRE_MINUTES")
    refresh_token_expire_days: int = Field(validation_alias="REFRESH_TOKEN_EXPIRE_DAYS")
    password_reset_token_expire_minutes: int = Field(validation_alias="PASSWORD_RESET_TOKEN_EXPIRE_MINUTES")
    password_reset_max_requests: int = Field(default=3, validation_alias="PASSWORD_RESET_MAX_REQUESTS")
    password_reset_window_minutes: int = Field(default=15, validation_alias="PASSWORD_RESET_WINDOW_MINUTES")

    smtp_host: str = Field(validation_alias="SMTP_HOST")
    smtp_port: int = Field(validation_alias="SMTP_PORT")
    smtp_user: str = Field(validation_alias="SMTP_USER")
    smtp_password: str = Field(validation_alias="SMTP_PASSWORD")
    smtp_from_email: str = Field(validation_alias="SMTP_FROM_EMAIL")
    frontend_base_url: str = Field(validation_alias="FRONTEND_BASE_URL")

    # Login con Google: client IDs de OAuth aceptados como `aud` del ID token
    # (separados por coma). Web y Android usan el client ID "Web", asi que
    # alcanza con uno. Vacio = login con Google deshabilitado.
    google_client_ids: str = Field(default="", validation_alias="GOOGLE_CLIENT_IDS")
    google_certs_url: str = Field(
        default="https://www.googleapis.com/oauth2/v3/certs", validation_alias="GOOGLE_CERTS_URL"
    )
    google_certs_timeout_seconds: float = Field(default=5, validation_alias="GOOGLE_CERTS_TIMEOUT_SECONDS")
    # Vida del token que permite elegir el nombre de usuario despues del primer login con Google.
    google_signup_token_expire_minutes: int = Field(default=15, validation_alias="GOOGLE_SIGNUP_TOKEN_EXPIRE_MINUTES")

    # Emails de las cuentas de servicio (bot de musica), separados por coma. Al
    # registrarse, loguearse o renovar la sesion, esas cuentas quedan marcadas como
    # bot (users.is_bot) y su access token lleva el claim "bot": true. Vacio = ninguna.
    bot_account_emails: str = Field(default="", validation_alias="BOT_ACCOUNT_EMAILS")

    redis_url: str = Field(validation_alias="REDIS_URL")

    # Clave Fernet con la que se cifra el secreto TOTP de cada usuario (2FA). Si se
    # pierde, nadie con 2FA activo puede volver a entrar con su autenticador.
    totp_encryption_key: str = Field(validation_alias="TOTP_ENCRYPTION_KEY")

    db_user: str = Field(validation_alias="POSTGRES_USER")
    db_password: str = Field(validation_alias="POSTGRES_PASSWORD")
    db_name: str = Field(validation_alias="POSTGRES_DB")
    db_host: str = Field(validation_alias="POSTGRES_HOST")
    db_port: int = Field(validation_alias="POSTGRES_PORT")
    host: str = Field(validation_alias="HOST")
    port: int = Field(validation_alias="PORT")

    @field_validator("totp_encryption_key")
    @classmethod
    def _validate_totp_encryption_key(cls, value: str) -> str:
        # Falla al arrancar (Settings() se instancia al importar este modulo) y no a
        # la primera activacion de 2FA. El mensaje nunca incluye el valor.
        try:
            Fernet(value.encode("utf-8"))
        except (ValueError, TypeError):
            raise ValueError(
                "TOTP_ENCRYPTION_KEY no es una clave Fernet valida (32 bytes en base64 "
                "url-safe). Generala con: python -c \"from cryptography.fernet import "
                "Fernet; print(Fernet.generate_key().decode())\""
            ) from None
        return value

    @property
    def google_client_id_list(self) -> list[str]:
        return [client_id.strip() for client_id in self.google_client_ids.split(",") if client_id.strip()]

    @property
    def bot_account_email_set(self) -> frozenset[str]:
        return frozenset(
            email.strip().lower() for email in self.bot_account_emails.split(",") if email.strip()
        )

    @property
    def db_url(self) -> str:
        return (
            f"postgresql+asyncpg://"
            f"{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

settings = Settings()