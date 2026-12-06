"""Change approvals: pull requests that wait for a person before they may merge."""
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class ChangeGatePolicy(Base):
    """One organization's rules for which pull requests need approval, and how much."""

    __tablename__ = "change_gate_policies"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(
        Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, unique=True, index=True,
    )
    enabled = Column(Boolean, nullable=False, default=False, server_default="false")
    scope = Column(String(20), nullable=False, default="agents", server_default="agents")   # agents, all
    default_tier = Column(String(20), nullable=False, default="review", server_default="review")
    rules = Column(JSON, nullable=False, default=list)       # [{"name", "tier", "paths": [glob, ...]}]
    updated_by = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class GatedChange(Base):
    """One pull request under the gate. Approvals count only for ``head_sha``."""

    __tablename__ = "gated_changes"
    __table_args__ = (
        UniqueConstraint("organization_id", "provider", "repository", "pr_number", name="uq_gated_change_pr"),
    )

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    integration_id = Column(Integer, ForeignKey("integrations.id", ondelete="SET NULL"))
    provider = Column(String(30), nullable=False, default="github")
    repository = Column(String(300), nullable=False)
    pr_number = Column(Integer, nullable=False)
    title = Column(String(500))
    url = Column(String(500))
    base_branch = Column(String(255))
    head_branch = Column(String(255))
    head_sha = Column(String(64), nullable=False)

    author = Column(String(255))                     # account that opened the pull request
    author_kind = Column(String(20), nullable=False, default="human")   # agent, automation, human
    agent_name = Column(String(100))                 # e.g. "GitHub Copilot"
    detection = Column(JSON, default=list)           # the evidence, as plain sentences

    files = Column(JSON, default=list)               # [{"path", "status", "additions", "deletions", "tier", "rule"}]
    files_truncated = Column(Boolean, nullable=False, default=False, server_default="false")
    diff = Column(Text)
    diff_truncated = Column(Boolean, nullable=False, default=False, server_default="false")

    tier = Column(String(20), nullable=False)        # auto, review, two_person
    tier_reasons = Column(JSON, default=list)
    required_approvals = Column(Integer, nullable=False, default=1)
    # pending, approved, auto_approved, rejected, merged, closed
    status = Column(String(20), nullable=False, default="pending", server_default="pending", index=True)
    status_posted = Column(Boolean, nullable=False, default=False, server_default="false")
    status_error = Column(Text)                      # why the status could not be set on the pull request

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())
    decided_at = Column(DateTime(timezone=True))

    decisions = relationship(
        "GatedChangeDecision", back_populates="change", cascade="all, delete-orphan", order_by="GatedChangeDecision.id",
    )


class GatedChangeDecision(Base):
    """One person's decision on one commit of a gated pull request."""

    __tablename__ = "gated_change_decisions"

    id = Column(Integer, primary_key=True, index=True)
    change_id = Column(Integer, ForeignKey("gated_changes.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"))
    approve = Column(Boolean, nullable=False)
    note = Column(Text)
    head_sha = Column(String(64), nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    change = relationship("GatedChange", back_populates="decisions")
