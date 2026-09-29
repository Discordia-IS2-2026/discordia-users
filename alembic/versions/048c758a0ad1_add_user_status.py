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
    # Para que GET /admin/users?status=suspended no de un seq scan sobre toda la tabla de usuarios.
    
    # Es PARCIAL (WHERE status = 'suspended') y no un indice comun porque la mayoria de los listados se piden sin filtro de
    # status, y un indice completo obligaria a mantener entradas para los usuarios activos, que son mayoría. Con el predicado, el indice solo guarda las filas suspendidas.
    
    # La columna indexada es 'id' y no 'status'. El listado devuelve los ids para armar la fila en la tabla del backoffice, asi que el indice parcial resuelve directamente WHERE status = 'suspended' con su id.
    op.create_index(
        "ix_users_suspended",
        "users",
        ["id"],
        postgresql_where=sa.text("status = 'suspended'"),
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_users_suspended", table_name="users")
    op.drop_constraint("fk_users_suspended_by", "users", type_="foreignkey")
    op.drop_column("users", "suspended_reason")
    op.drop_column("users", "suspended_by")
    op.drop_column("users", "suspended_at")
    op.drop_column("users", "status")
    postgresql.ENUM(name="user_status").drop(op.get_bind(), checkfirst=True)
