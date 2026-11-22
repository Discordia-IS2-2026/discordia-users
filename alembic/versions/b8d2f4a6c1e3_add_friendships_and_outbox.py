"""add friendships, outbox and unique lower(name)

Revision ID: b8d2f4a6c1e3
Revises: f3a7c2e9b1d4
Create Date: 2026-11-22

US Amigos:
- friendships: una fila por par de usuarios (pendiente o aceptada).
- outbox_events: eventos a publicar en RabbitMQ en la misma transaccion.
- ux_users_name_lower: el nombre de usuario pasa a ser unico sin distinguir
  mayusculas (las solicitudes se mandan por nombre exacto).

Antes de crear el indice se resuelven los duplicados que ya existan ("Ana" y
"ana"): conserva el nombre la cuenta mas vieja y a las demas se les agrega
"-" y los primeros 6 caracteres de su id. Toda la migracion corre en una
transaccion: si algo falla, no queda nada a medias.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "b8d2f4a6c1e3"
down_revision: Union[str, Sequence[str], None] = "f3a7c2e9b1d4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    # 1. Duplicados de nombre sin distinguir mayusculas (los deja unicos).
    op.execute(
        """
        WITH ranked AS (
            SELECT id,
                   row_number() OVER (PARTITION BY lower(name) ORDER BY created_at, id) AS rn
            FROM users
        )
        UPDATE users AS u
        SET name = left(u.name, 248) || '-' || left(replace(u.id::text, '-', ''), 6)
        FROM ranked
        WHERE ranked.id = u.id AND ranked.rn > 1
        """
    )
    op.create_index("ux_users_name_lower", "users", [sa.text("lower(name)")], unique=True)

    # 2. Amistades.
    friendship_status = postgresql.ENUM("pending", "accepted", name="friendship_status")
    op.create_table(
        "friendships",
        sa.Column("user_low_id", sa.UUID(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_high_id", sa.UUID(), sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("requester_id", sa.UUID(), nullable=False),
        sa.Column("status", friendship_status, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("user_low_id < user_high_id", name="ck_friendships_ordered_pair"),
        sa.CheckConstraint(
            "requester_id = user_low_id OR requester_id = user_high_id",
            name="ck_friendships_requester_in_pair",
        ),
    )
    op.create_index("ix_friendships_user_high_id", "friendships", ["user_high_id"])

    # 3. Outbox de eventos de dominio.
    op.create_table(
        "outbox_events",
        sa.Column("id", sa.UUID(), primary_key=True),
        sa.Column("type", sa.String(64), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.clock_timestamp(), nullable=False
        ),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_outbox_events_pending", "outbox_events", ["next_retry_at", "created_at"])


def downgrade() -> None:
    """Downgrade schema. Los nombres renombrados por duplicados no se restauran."""
    op.drop_index("ix_outbox_events_pending", table_name="outbox_events")
    op.drop_table("outbox_events")
    op.drop_index("ix_friendships_user_high_id", table_name="friendships")
    op.drop_table("friendships")
    postgresql.ENUM(name="friendship_status").drop(op.get_bind(), checkfirst=True)
    op.drop_index("ux_users_name_lower", table_name="users")
