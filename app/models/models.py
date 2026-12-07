from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy import BigInteger, Boolean, CheckConstraint, DateTime, Enum as SqlEnum, ForeignKey, Index, Integer, String, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
import enum
from datetime import datetime, timezone
import uuid


class Base(DeclarativeBase):
    pass


class UserRole(str, enum.Enum):
    user = "user"
    staff = "staff"


class UserStatus(str, enum.Enum):
    active = "active"
    suspended = "suspended"


class TwoFactorStatus(str, enum.Enum):
    # Sin fila en user_mfa = el usuario no tiene 2FA.
    pending = "pending"  # setup hecho, falta confirmar con un codigo
    active = "active"


class ConnectionStatus(str, enum.Enum):
    # La conexión funciona: hay refresh token y se puede pedir un access token.
    active = "active"
    # El usuario revocó el acceso en Spotify (invalid_grant): tiene que reconectar.
    needs_reauth = "needs_reauth"
    # Falla temporal (por ejemplo, Spotify respondió 403 o hubo un error de red).
    error = "error"


class FriendshipStatus(str, enum.Enum):
    # Solicitud enviada por requester_id, todavia sin respuesta.
    pending = "pending"
    # Los dos son amigos. Rechazar, cancelar o eliminar borra la fila.
    accepted = "accepted"


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class User(Base, TimestampMixin):
    __tablename__ = "users"
    __table_args__ = (
        Index("ix_users_email_lower", text("lower(email)"), unique=True),
        # El nombre de usuario es unico sin distinguir mayusculas: "Ana" y "ana"
        # serian la misma persona para quien manda una solicitud de amistad.
        Index("ux_users_name_lower", text("lower(name)"), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    # NULL en las cuentas creadas con un proveedor externo (Google): no tienen
    # contraseña hasta que la definan con "olvidé mi contraseña".
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    role: Mapped[UserRole] = mapped_column(
        SqlEnum(
            UserRole,
            name="user_role",
            native_enum=True,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        default=UserRole.user,
        server_default=UserRole.user.value,
    )
    bio: Mapped[str | None] = mapped_column(String(190), nullable=True)
    avatar_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    # Estado personalizado: texto corto que el usuario elige mostrar junto a su
    # nombre (CA1). NULL cuando no configuro uno (CA2) o lo elimino (CA3).
    custom_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Emoji opcional que acompana al estado, como en Discord. NULL si no eligio uno.
    custom_status_emoji: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    # Cuenta de servicio (bot de musica): viaja como claim "bot" en el access token
    # para que los servicios la traten distinto (p. ej. voz: varios canales a la vez).
    # No se elige al registrarse: se marca por configuracion (BOT_ACCOUNT_EMAILS).
    is_bot: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Apariencia del cliente: tema predefinido ("default", "synthwave"...) o
    # "custom", que usa los dos colores elegidos (hex #rrggbb). Va en la cuenta
    # para que el tema siga al usuario en todos sus dispositivos.
    theme: Mapped[str] = mapped_column(
        String(32), nullable=False, default="default", server_default="default"
    )
    custom_theme_accent: Mapped[str | None] = mapped_column(String(7), nullable=True)
    custom_theme_background: Mapped[str | None] = mapped_column(String(7), nullable=True)
    # Sonidos del cliente: tono de llamada (y desde que segundo de la cancion
    # arranca) y sonido de mensaje. Son ids del catalogo de los clientes
    # (discordia-core); un id que el cliente no conoce vuelve al predeterminado.
    call_ringtone: Mapped[str] = mapped_column(
        String(64), nullable=False, default="thunderstruck", server_default="thunderstruck"
    )
    call_ringtone_start: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    message_sound: Mapped[str] = mapped_column(
        String(64), nullable=False, default="pikmin", server_default="pikmin"
    )
    refresh_tokens: Mapped[list["RefreshToken"]] = relationship(back_populates="user")
    password_reset_tokens: Mapped[list["PasswordResetToken"]] = relationship(
        back_populates="user"
    )
    federated_identities: Mapped[list["FederatedIdentity"]] = relationship(
        back_populates="user"
    )
    connections: Mapped[list["UserConnection"]] = relationship(back_populates="user")
    # campos para la suspensión:
    status: Mapped[UserStatus] = mapped_column(
        SqlEnum(
            UserStatus,
            name="user_status",
            native_enum=True,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        default=UserStatus.active,
        server_default=UserStatus.active.value,
    )
    suspended_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    suspended_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,  # es SET NULL y no CASCADE para que si se borra el staff quede registro igual
    )
    suspended_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)


class UserModerationAction(Base):
    __tablename__ = "user_moderation_actions"
    __table_args__ = (Index("ix_user_moderation_actions_user_date", "user_id", "occurred_at", "id"),)

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class RefreshToken(Base, TimestampMixin):
    __tablename__ = "refresh_tokens"
    __table_args__ = (Index("ix_refresh_tokens_user_id", "user_id"),)

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    user: Mapped["User"] = relationship(back_populates="refresh_tokens")

    @property
    def is_valid(self) -> bool:
        if self.revoked_at is not None:
            return False
        return self.expires_at > datetime.now(timezone.utc)


class PasswordResetToken(Base, TimestampMixin):
    __tablename__ = "password_reset_tokens"
    __table_args__ = (
        # Nos sirve para buscar el token para usarlo y para el conteo de rate limiting (cuantos pidio este user_id ultimamente).
        Index("ix_password_reset_tokens_user_id_created_at", "user_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    user: Mapped["User"] = relationship(back_populates="password_reset_tokens")

    @property
    def is_valid(self) -> bool:
        if self.used_at is not None:
            return False
        return self.expires_at > datetime.now(timezone.utc)


class UserTwoFactor(Base, TimestampMixin):
    """Segundo factor (TOTP) de un usuario: una fila por usuario con 2FA pendiente o
    activo. Desactivar el 2FA borra la fila (y sus codigos de recuperacion)."""

    __tablename__ = "user_mfa"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    status: Mapped[TwoFactorStatus] = mapped_column(
        SqlEnum(
            TwoFactorStatus,
            name="two_factor_status",
            native_enum=True,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
    )
    # Secreto TOTP cifrado con Fernet (TOTP_ENCRYPTION_KEY), nunca en claro. Mientras
    # esta pendiente es el del setup; al confirmar pasa a ser el activo.
    secret_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    # Cuando se hizo el setup: el pendiente vence pasado un rato (lo valida confirm).
    setup_started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    enabled_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Ultimo paso TOTP (unix_time // 30) aceptado: un codigo de ese paso o de uno
    # anterior ya no vale (anti-repeticion).
    last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)


class MfaRecoveryCode(Base):
    """Codigo de recuperacion de un solo uso. Solo se guarda su hash."""

    __tablename__ = "mfa_recovery_codes"
    __table_args__ = (Index("ix_mfa_recovery_codes_user_id", "user_id"),)

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    used_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class FederatedIdentity(Base, TimestampMixin):
    """Identidad de un proveedor externo (Google) vinculada a un usuario.

    Se identifica por (provider, provider_subject): el `sub` del ID token es
    estable aunque el usuario cambie el email de su cuenta de Google.
    """

    __tablename__ = "federated_identities"
    __table_args__ = (
        UniqueConstraint("provider", "provider_subject", name="uq_federated_identities_provider_subject"),
        Index("ix_federated_identities_user_id", "user_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_subject: Mapped[str] = mapped_column(String(255), nullable=False)
    # Email que informo el proveedor al vincular; solo de referencia.
    email: Mapped[str] = mapped_column(String(320), nullable=False)

    user: Mapped["User"] = relationship(back_populates="federated_identities")


class UserConnection(Base, TimestampMixin):
    """Cuenta externa vinculada a un usuario (por ahora, Spotify).

    El refresh token se guarda cifrado con Fernet (SPOTIFY_TOKEN_ENCRYPTION_KEY),
    nunca en claro. El access token no se persiste en Postgres: se cachea en Redis
    con TTL corto y lo pide discordia-presence a los endpoints internos.
    """

    __tablename__ = "user_connections"
    __table_args__ = (
        UniqueConstraint("user_id", "provider", name="uq_user_connections_user_provider"),
        Index(
            "ix_user_connections_provider_provider_user_id",
            "provider",
            "provider_user_id",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_user_id: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    refresh_token_encrypted: Mapped[str] = mapped_column(Text, nullable=False)
    scopes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # CA3: el usuario decide si su actividad se muestra a los demas.
    show_activity: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    status: Mapped[ConnectionStatus] = mapped_column(
        SqlEnum(
            ConnectionStatus,
            name="connection_status",
            native_enum=True,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
        default=ConnectionStatus.active,
        server_default=ConnectionStatus.active.value,
    )
    last_error: Mapped[str | None] = mapped_column(String(500), nullable=True)
    connected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user: Mapped["User"] = relationship(back_populates="connections")



class Friendship(Base):
    """Relacion de amistad entre dos usuarios (US Amigos).

    Hay UNA sola fila por par, sin importar quien mando la solicitud: el par se
    guarda ordenado (user_low_id < user_high_id) y forma la clave primaria. Asi
    Postgres impide que A->B y B->A queden como dos solicitudes distintas: si se
    cruzan, la segunda encuentra la fila de la primera y la acepta.

    requester_id dice quien la mando, y con eso cada lado sabe si es una
    solicitud entrante o saliente. Rechazar, cancelar o eliminar al amigo borra
    la fila: no se guarda historial.
    """

    __tablename__ = "friendships"
    __table_args__ = (
        CheckConstraint("user_low_id < user_high_id", name="ck_friendships_ordered_pair"),
        CheckConstraint(
            "requester_id = user_low_id OR requester_id = user_high_id",
            name="ck_friendships_requester_in_pair",
        ),
        # La PK cubre las busquedas por user_low_id; este indice, las del otro lado.
        Index("ix_friendships_user_high_id", "user_high_id"),
    )

    user_low_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    user_high_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    requester_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    status: Mapped[FriendshipStatus] = mapped_column(
        SqlEnum(
            FriendshipStatus,
            name="friendship_status",
            native_enum=True,
            values_callable=lambda e: [m.value for m in e],
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    @staticmethod
    def pair(a: uuid.UUID, b: uuid.UUID) -> tuple[uuid.UUID, uuid.UUID]:
        """El par ordenado igual que lo compara Postgres (uuid byte a byte)."""
        return (a, b) if a.bytes < b.bytes else (b, a)

    def other(self, user_id: uuid.UUID) -> uuid.UUID:
        return self.user_high_id if self.user_low_id == user_id else self.user_low_id


class FriendInvite(Base):
    """Link de invitacion de amistad (US Amigos: link de invitacion).

    Quien crea el link ya acepta de antemano: cualquiera que lo abra y lo acepte
    queda como amigo directo, sin solicitud pendiente. Como en Discord, vence a
    los 7 dias, sirve para cualquier cantidad de personas y se puede revocar.

    code es la clave primaria y lo unico que viaja en la URL
    (/friend-invite/{code}): 16 bytes aleatorios en base64url, imposibles de
    adivinar. uses es solo informativo (cuantos lo aceptaron).
    """

    __tablename__ = "friend_invites"
    __table_args__ = (Index("ix_friend_invites_inviter_id", "inviter_id"),)

    code: Mapped[str] = mapped_column(String(64), primary_key=True)
    inviter_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uses: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0", default=0)

    def is_active(self, now: datetime) -> bool:
        return self.revoked_at is None and self.expires_at > now


class OutboxEvent(Base):
    """Evento de dominio pendiente de publicar en RabbitMQ (patron outbox).

    Se inserta en la MISMA transaccion que el cambio que lo origina (por ejemplo,
    una solicitud de amistad): o quedan los dos o ninguno. Despues, el relay de
    app/core/events.py lo publica con confirmacion del broker y borra la fila.
    Si RabbitMQ no esta, la fila espera y se reintenta con backoff: el request
    HTTP nunca falla por el broker.
    """

    __tablename__ = "outbox_events"
    __table_args__ = (Index("ix_outbox_events_pending", "next_retry_at", "created_at"),)

    # Es el eventId del mensaje: los consumidores lo usan para descartar duplicados.
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # clock_timestamp() y no now(): now() es la hora de inicio de la transaccion, y
    # dos eventos de la misma transaccion empatarian en el orden de publicacion.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.clock_timestamp(), nullable=False
    )
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
