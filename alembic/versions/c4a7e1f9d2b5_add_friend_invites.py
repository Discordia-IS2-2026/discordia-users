"""add friend_invites

Revision ID: c4a7e1f9d2b5
Revises: b8d2e4f6a1c3
Create Date: 2026-11-22

US Amigos, link de invitacion: friend_invites guarda los links que crea cada
usuario (codigo aleatorio, vencimiento a 7 dias, revocable). Aceptar un link
crea la amistad directamente en friendships.
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = "c4a7e1f9d2b5"
down_revision: Union[str, Sequence[str], None] = "b8d2e4f6a1c3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "friend_invites",
        sa.Column("code", sa.String(64), primary_key=True),
        sa.Column(
            "inviter_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uses", sa.Integer(), server_default="0", nullable=False),
    )
    op.create_index("ix_friend_invites_inviter_id", "friend_invites", ["inviter_id"])


def downgrade() -> None:
    op.drop_index("ix_friend_invites_inviter_id", table_name="friend_invites")
    op.drop_table("friend_invites")
