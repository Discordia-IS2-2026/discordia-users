"""add theme to users

Revision ID: f3a7c2e9b1d4
Revises: e5b9c3d7f2a1
Create Date: 2026-11-22

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "f3a7c2e9b1d4"
down_revision: Union[str, Sequence[str], None] = "e5b9c3d7f2a1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users",
        sa.Column("theme", sa.String(32), nullable=False, server_default="default"),
    )
    op.add_column("users", sa.Column("custom_theme_accent", sa.String(7), nullable=True))
    op.add_column("users", sa.Column("custom_theme_background", sa.String(7), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "custom_theme_background")
    op.drop_column("users", "custom_theme_accent")
    op.drop_column("users", "theme")
