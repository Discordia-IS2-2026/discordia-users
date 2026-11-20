"""add user connections (Spotify)

Revision ID: e5b9c3d7f2a1
Revises: d4f8a2c6e1b3
Create Date: 2026-11-20

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "e5b9c3d7f2a1"
down_revision: Union[str, Sequence[str], None] = "d4f8a2c6e1b3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

connection_status = postgresql.ENUM(
    "active", "needs_reauth", "error", name="connection_status", create_type=False
)


def upgrade() -> None:
    """Upgrade schema."""
    connection_status.create(op.get_bind(), checkfirst=True)
    op.create_table(
        "user_connections",
        sa.Column(
            "id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("user_id", sa.UUID(), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("provider_user_id", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=True),
        sa.Column("refresh_token_encrypted", sa.Text(), nullable=False),
        sa.Column("scopes", sa.Text(), nullable=False),
        sa.Column(
            "show_activity",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "status", connection_status, server_default="active", nullable=False
        ),
        sa.Column("last_error", sa.String(length=500), nullable=True),
        sa.Column(
            "connected_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "user_id", "provider", name="uq_user_connections_user_provider"
        ),
    )
    op.create_index(
        "ix_user_connections_provider_provider_user_id",
        "user_connections",
        ["provider", "provider_user_id"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_user_connections_provider_provider_user_id",
        table_name="user_connections",
    )
    op.drop_table("user_connections")
    connection_status.drop(op.get_bind(), checkfirst=True)
