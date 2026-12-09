"""Add context_hash and invalidation_reason to agent_approvals

Revision ID: 034
Revises: 033
"""
from alembic import op
import sqlalchemy as sa

revision = "034"
down_revision = "033"


def upgrade() -> None:
    op.add_column("agent_approvals", sa.Column("context_hash", sa.String(64), nullable=True))
    op.add_column("agent_approvals", sa.Column("invalidation_reason", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("agent_approvals", "invalidation_reason")
    op.drop_column("agent_approvals", "context_hash")
