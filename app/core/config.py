from cryptography.fernet import Fernet
from pydantic import Field, field_validator, model_validator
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

    # Spotify: actividad "escuchando ahora" (estado de actividad enriquecido). El
    # backend hace el OAuth y guarda el refresh token cifrado; el cliente nunca ve
    # tokens de Spotify. Todo deshabilitado por defecto.
    spotify_enabled: bool = Field(default=False, validation_alias="SPOTIFY_ENABLED")
    spotify_client_id: str = Field(default="", validation_alias="SPOTIFY_CLIENT_ID")
    spotify_client_secret: str = Field(default="", validation_alias="SPOTIFY_CLIENT_SECRET")
    spotify_redirect_uri: str = Field(default="", validation_alias="SPOTIFY_REDIRECT_URI")
    # Base URLs configurables para tests (nunca se hardcodean en los tests).
    spotify_accounts_base_url: str = Field(
        default="https://accounts.spotify.com", validation_alias="SPOTIFY_ACCOUNTS_BASE_URL"
    )
    spotify_api_base_url: str = Field(
        default="https://api.spotify.com", validation_alias="SPOTIFY_API_BASE_URL"
    )
    # Clave Fernet propia para el refresh token de Spotify (separada de la de TOTP).
    spotify_token_encryption_key: str = Field(
        default="", validation_alias="SPOTIFY_TOKEN_ENCRYPTION_KEY"
    )
    spotify_request_timeout_seconds: float = Field(
        default=5, validation_alias="SPOTIFY_REQUEST_TIMEOUT_SECONDS"
    )
    # Vida del `state` OAuth (un solo uso) en Redis.
    spotify_oauth_state_ttl_seconds: int = Field(
        default=600, validation_alias="SPOTIFY_OAUTH_STATE_TTL_SECONDS"
    )
    # Token service-to-service para los endpoints /internal (lo manda presence).
    # Vacio: no se exige (red interna de Docker, como en el resto de los servicios).
    internal_service_token: str = Field(default="", validation_alias="INTERNAL_SERVICE_TOKEN")

    # Eventos de dominio por RabbitMQ (US Amigos). Los cambios se guardan en la
    # tabla outbox_events y un relay en segundo plano los publica en un exchange
    # topic. RABBITMQ_URL vacio = relay apagado: los eventos quedan esperando en
    # la tabla y salen cuando se configure (nunca se pierden).
    rabbitmq_url: str = Field(default="", validation_alias="RABBITMQ_URL")
    rabbitmq_users_exchange: str = Field(
        default="discordia.users", validation_alias="RABBITMQ_USERS_EXCHANGE"
    )
    rabbitmq_publish_timeout_seconds: float = Field(
        default=5, validation_alias="RABBITMQ_PUBLISH_TIMEOUT_SECONDS"
    )
    outbox_poll_interval_seconds: float = Field(
        default=1, validation_alias="OUTBOX_POLL_INTERVAL_SECONDS"
    )

    # Los bloqueos de mensajes directos son de discordia-messaging. Antes de crear
    # o aceptar una solicitud de amistad se le pregunta (con el JWT del propio
    # usuario) si alguno bloqueo al otro. Vacio = no se consulta (solo para
    # desarrollo y tests); con URL, si messaging no responde la solicitud falla
    # cerrada con 503.
    messaging_service_url: str = Field(default="", validation_alias="MESSAGING_SERVICE_URL")
    messaging_request_timeout_seconds: float = Field(
        default=3, validation_alias="MESSAGING_REQUEST_TIMEOUT_SECONDS"
    )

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

    @field_validator("spotify_token_encryption_key")
    @classmethod
    def _validate_spotify_token_encryption_key(cls, value: str) -> str:
        # Igual que la clave TOTP: si viene, tiene que ser una clave Fernet valida.
        # Vacia es valido mientras Spotify este deshabilitado.
        if not value:
            return value
        try:
            Fernet(value.encode("utf-8"))
        except (ValueError, TypeError):
            raise ValueError(
                "SPOTIFY_TOKEN_ENCRYPTION_KEY no es una clave Fernet valida (32 bytes en "
                "base64 url-safe). Generala con: python -c \"from cryptography.fernet "
                "import Fernet; print(Fernet.generate_key().decode())\""
            ) from None
        return value

    @model_validator(mode="after")
    def _validate_spotify_configuration(self):
        # Con Spotify habilitado, arrancar sin credenciales daria un 500 recien al
        # conectar la cuenta: mejor fallar al iniciar y decir que falta.
        if self.spotify_enabled:
            missing = [
                name
                for name, value in (
                    ("SPOTIFY_CLIENT_ID", self.spotify_client_id),
                    ("SPOTIFY_CLIENT_SECRET", self.spotify_client_secret),
                    ("SPOTIFY_REDIRECT_URI", self.spotify_redirect_uri),
                    ("SPOTIFY_TOKEN_ENCRYPTION_KEY", self.spotify_token_encryption_key),
                )
                if not value
            ]
            if missing:
                raise ValueError(
                    "SPOTIFY_ENABLED=true requiere: " + ", ".join(missing)
                )
        return self

    @property
    def spotify_configured(self) -> bool:
        return bool(
            self.spotify_enabled
            and self.spotify_client_id
            and self.spotify_client_secret
            and self.spotify_redirect_uri
            and self.spotify_token_encryption_key
        )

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