from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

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

    redis_url: str = Field(validation_alias="REDIS_URL")

    db_user: str = Field(validation_alias="POSTGRES_USER")
    db_password: str = Field(validation_alias="POSTGRES_PASSWORD")
    db_name: str = Field(validation_alias="POSTGRES_DB")
    db_host: str = Field(validation_alias="POSTGRES_HOST")
    db_port: int = Field(validation_alias="POSTGRES_PORT")
    host: str = Field(validation_alias="HOST")
    port: int = Field(validation_alias="PORT")

    @property
    def google_client_id_list(self) -> list[str]:
        return [client_id.strip() for client_id in self.google_client_ids.split(",") if client_id.strip()]

    @property
    def db_url(self) -> str:
        return (
            f"postgresql+asyncpg://"
            f"{self.db_user}:{self.db_password}"
            f"@{self.db_host}:{self.db_port}/{self.db_name}"
        )

settings = Settings()