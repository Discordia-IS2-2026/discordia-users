"""Preserve account moderation history for staff dossiers."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "f8c2a6d4e9b1"
down_revision = "c4a7e1f9d2b5"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "user_moderation_actions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.String(500), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_user_moderation_actions_user_date", "user_moderation_actions", ["user_id", "occurred_at", "id"])
    # Solo se puede recuperar la suspensión que todavía está registrada.
    op.execute("""
        INSERT INTO user_moderation_actions (id, user_id, action, actor_id, reason, occurred_at)
        SELECT gen_random_uuid(), id, 'ACCOUNT_SUSPENDED', suspended_by, suspended_reason, suspended_at
        FROM users WHERE suspended_at IS NOT NULL
    """)


def downgrade():
    op.drop_table("user_moderation_actions")
