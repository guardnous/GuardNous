"""Change approvals: pull requests that wait for a person before they may merge.

Revision ID: 033
Revises: 032
Create Date: 2026-12-06
"""
import sqlalchemy as sa
from alembic import op

revision = "033"
down_revision = "032"
branch_labels = None
depends_on = None


def upgrade() -> None:
    existing = set(sa.inspect(op.get_bind()).get_table_names())

    if "change_gate_policies" not in existing:
        op.create_table(
            "change_gate_policies",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("organization_id", sa.Integer, sa.ForeignKey("organizations.id", ondelete="CASCADE"),
                      nullable=False, unique=True),
            sa.Column("enabled", sa.Boolean, nullable=False, server_default="false"),
            sa.Column("scope", sa.String(20), nullable=False, server_default="agents"),
            sa.Column("default_tier", sa.String(20), nullable=False, server_default="review"),
            sa.Column("rules", sa.JSON, nullable=False),
            sa.Column("updated_by", sa.Integer, sa.ForeignKey("users.id", ondelete="SET NULL")),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )
        op.create_index("ix_change_gate_policies_organization_id", "change_gate_policies", ["organization_id"])

    if "gated_changes" not in existing:
        op.create_table(
            "gated_changes",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("organization_id", sa.Integer, sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
            sa.Column("integration_id", sa.Integer, sa.ForeignKey("integrations.id", ondelete="SET NULL")),
            sa.Column("provider", sa.String(30), nullable=False),
            sa.Column("repository", sa.String(300), nullable=False),
            sa.Column("pr_number", sa.Integer, nullable=False),
            sa.Column("title", sa.String(500)),
            sa.Column("url", sa.String(500)),
            sa.Column("base_branch", sa.String(255)),
            sa.Column("head_branch", sa.String(255)),
            sa.Column("head_sha", sa.String(64), nullable=False),
            sa.Column("author", sa.String(255)),
            sa.Column("author_kind", sa.String(20), nullable=False),
            sa.Column("agent_name", sa.String(100)),
            sa.Column("detection", sa.JSON),
            sa.Column("files", sa.JSON),
            sa.Column("files_truncated", sa.Boolean, nullable=False, server_default="false"),
            sa.Column("diff", sa.Text),
            sa.Column("diff_truncated", sa.Boolean, nullable=False, server_default="false"),
            sa.Column("tier", sa.String(20), nullable=False),
            sa.Column("tier_reasons", sa.JSON),
            sa.Column("required_approvals", sa.Integer, nullable=False, server_default="1"),
            sa.Column("status", sa.String(20), nullable=False, server_default="pending"),
            sa.Column("status_posted", sa.Boolean, nullable=False, server_default="false"),
            sa.Column("status_error", sa.Text),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
            sa.Column("decided_at", sa.DateTime(timezone=True)),
            sa.UniqueConstraint("organization_id", "provider", "repository", "pr_number", name="uq_gated_change_pr"),
        )
        op.create_index("ix_gated_changes_organization_id", "gated_changes", ["organization_id"])
        op.create_index("ix_gated_changes_status", "gated_changes", ["status"])

    if "gated_change_decisions" not in existing:
        op.create_table(
            "gated_change_decisions",
            sa.Column("id", sa.Integer, primary_key=True),
            sa.Column("change_id", sa.Integer, sa.ForeignKey("gated_changes.id", ondelete="CASCADE"), nullable=False),
            sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="SET NULL")),
            sa.Column("approve", sa.Boolean, nullable=False),
            sa.Column("note", sa.Text),
            sa.Column("head_sha", sa.String(64), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        )
        op.create_index("ix_gated_change_decisions_change_id", "gated_change_decisions", ["change_id"])


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS gated_change_decisions")
    op.execute("DROP TABLE IF EXISTS gated_changes")
    op.execute("DROP TABLE IF EXISTS change_gate_policies")
