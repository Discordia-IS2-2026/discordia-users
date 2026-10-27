"""add custom status to users

Revision ID: b7f3c1d9e2a4
Revises: 048c758a0ad1
Create Date: 2026-10-26

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "b7f3c1d9e2a4"
down_revision: Union[str, Sequence[str], None] = "048c758a0ad1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column(
        "users", sa.Column("custom_status", sa.String(length=64), nullable=True)
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("users", "custom_status")
