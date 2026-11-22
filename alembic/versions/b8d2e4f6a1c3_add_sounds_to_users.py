"""add sounds to users

Revision ID: b8d2e4f6a1c3
Revises: f3a7c2e9b1d4
Create Date: 2026-11-22

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b8d2e4f6a1c3"
down_revision: Union[str, Sequence[str], None] = "f3a7c2e9b1d4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users",
        sa.Column("call_ringtone", sa.String(64), nullable=False, server_default="thunderstruck"),
    )
    op.add_column(
        "users",
        sa.Column("call_ringtone_start", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "users",
        sa.Column("message_sound", sa.String(64), nullable=False, server_default="pikmin"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "message_sound")
    op.drop_column("users", "call_ringtone_start")
    op.drop_column("users", "call_ringtone")
