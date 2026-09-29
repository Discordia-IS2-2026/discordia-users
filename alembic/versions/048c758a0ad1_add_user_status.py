"""add user status

Revision ID: 048c758a0ad1
Revises: a1b2c3d4e5f6
Create Date: 2026-09-29 18:45:59.344114

"""

from typing import Sequence, Union

from alembic import op
from sqlalchemy.dialects import postgresql
import sqlalchemy as sa

# revision identifiers, used by Alembic.
revision: str = "048c758a0ad1"
down_revision: Union[str, Sequence[str], None] = "a1b2c3d4e5f6"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    user_status = postgresql.ENUM("active", "suspended", name="user_status")
    user_status.create(op.get_bind(), checkfirst=True)
    op.add_column(
        "users",
        sa.Column(
            "status",
            sa.Enum("active", "suspended", name="user_status"),
            server_default="active",
            nullable=False,
        ),
    )
    op.add_column(
        "users", sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("users", sa.Column("suspended_by", sa.UUID(), nullable=True))
    op.add_column(
        "users", sa.Column("suspended_reason", sa.String(length=500), nullable=True)
    )
    op.create_foreign_key(
        "fk_users_suspended_by",
        "users",
        "users",
        ["suspended_by"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_constraint("fk_users_suspended_by", "users", type_="foreignkey")
    op.drop_column("users", "suspended_reason")
    op.drop_column("users", "suspended_by")
    op.drop_column("users", "suspended_at")
    op.drop_column("users", "status")
    postgresql.ENUM(name="user_status").drop(op.get_bind(), checkfirst=True)
