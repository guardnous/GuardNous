"""Bridge agent approvals to change-gate policy tiers.

Adds required_approvals and approvers to agent_approvals so that an agent
action touching high-risk files inherits the two-person approval requirement
from the change-gate policy, closing the gap between the two systems.

Revision ID: 035
"""
from alembic import op
import sqlalchemy as sa

revision = "035"
down_revision = "034"


def upgrade():
    op.add_column("agent_approvals", sa.Column("required_approvals", sa.Integer(), nullable=False, server_default="1"))
    op.add_column("agent_approvals", sa.Column("approvers", sa.JSON(), nullable=True))
    op.add_column("agent_approvals", sa.Column("policy_tier", sa.String(20), nullable=True))


def downgrade():
    op.drop_column("agent_approvals", "policy_tier")
    op.drop_column("agent_approvals", "approvers")
    op.drop_column("agent_approvals", "required_approvals")
