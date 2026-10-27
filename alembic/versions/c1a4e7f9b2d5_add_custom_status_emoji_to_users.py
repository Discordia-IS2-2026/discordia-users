"""add custom status emoji to users

Revision ID: c1a4e7f9b2d5
Revises: b7f3c1d9e2a4
Create Date: 2026-10-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "c1a4e7f9b2d5"
down_revision: Union[str, Sequence[str], None] = "b7f3c1d9e2a4"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users", sa.Column("custom_status_emoji", sa.String(length=32), nullable=True)
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "custom_status_emoji")
