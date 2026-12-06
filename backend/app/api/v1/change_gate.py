"""Change approvals: pull requests written by AI agents that wait for a person."""
from __future__ import annotations

from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.audit import write_audit_log
from app.core.database import get_db
from app.core.rbac import require_permission
from app.models.change_gate import GatedChange
from app.models.user import User
from app.services.change_gate import policy as rules
from app.services.change_gate import service

router = APIRouter()


class RuleIn(BaseModel):
    name: str = Field(max_length=100)
    tier: str
    paths: list[str]


class PolicyIn(BaseModel):
    enabled: bool
    scope: str = "agents"
    default_tier: str = rules.REVIEW
    rules: list[RuleIn]


class Decision(BaseModel):
    approve: bool
    note: str = Field(default="", max_length=2000)


class CheckIn(BaseModel):
    repository: str = Field(min_length=3, max_length=300, pattern=r"^[\w.-]+/[\w.-]+$")
    pr_number: int = Field(ge=1)


def _policy_out(p) -> dict:
    return {
        "enabled": p.enabled, "scope": p.scope, "default_tier": p.default_tier, "rules": p.rules or [],
        "updated_at": p.updated_at, "status_check": service.STATUS_CONTEXT,
        "tiers": [{"id": t, "label": rules.TIER_LABELS[t], "approvals": rules.APPROVALS[t]} for t in rules.TIERS],
    }


def _change_out(c: GatedChange, emails: dict[int, str], user: User, *, detail: bool = False) -> dict:
    counted = service.approvals_on_head(c)
    already = any(d.user_id == user.id and d.head_sha == c.head_sha for d in c.decisions)
    blocked = None
    if c.status != "pending":
        blocked = f"Already {c.status.replace('_', ' ')}."
    elif already:
        blocked = "You already decided on these commits. A second approval must come from someone else."
    out = {
        "id": c.id, "repository": c.repository, "pr_number": c.pr_number, "title": c.title, "url": c.url,
        "base_branch": c.base_branch, "head_branch": c.head_branch, "head_sha": c.head_sha,
        "author": c.author, "author_kind": c.author_kind, "agent_name": c.agent_name,
        "tier": c.tier, "tier_label": rules.TIER_LABELS.get(c.tier, c.tier), "tier_reasons": c.tier_reasons or [],
        "required_approvals": c.required_approvals, "approvals": len(counted), "status": c.status,
        "status_posted": c.status_posted, "status_error": c.status_error,
        "files_changed": len(c.files or []), "created_at": c.created_at, "updated_at": c.updated_at,
        "decided_at": c.decided_at, "blocked_reason": blocked,
    }
    if detail:
        out.update({
            "detection": c.detection or [], "files": c.files or [], "files_truncated": c.files_truncated,
            "diff": c.diff or "", "diff_truncated": c.diff_truncated,
            "decisions": [
                {"by": emails.get(d.user_id) or "a removed user", "approve": d.approve, "note": d.note,
                 "head_sha": d.head_sha, "counts": d.head_sha == c.head_sha, "at": d.created_at}
                for d in c.decisions
            ],
        })
    return out


async def _emails(db: AsyncSession, change: GatedChange) -> dict[int, str]:
    ids = {d.user_id for d in change.decisions if d.user_id}
    if not ids:
        return {}
    return dict((await db.execute(select(User.id, User.email).where(User.id.in_(ids)))).all())


async def _load(db: AsyncSession, change_id: int, user: User) -> GatedChange:
    change = (await db.execute(
        select(GatedChange)
        .where(GatedChange.id == change_id, GatedChange.organization_id == user.organization_id)
        .options(selectinload(GatedChange.decisions))
        .execution_options(populate_existing=True)
    )).scalar_one_or_none()
    if change is None:
        raise HTTPException(status_code=404, detail="Change not found")
    return change


# ── policy ──────────────────────────────────────────────────────────

@router.get("/policy")
async def read_policy(
    db: AsyncSession = Depends(get_db), user: User = Depends(require_permission("agents", "read")),
):
    return _policy_out(await service.get_policy(db, user.organization_id))


@router.put("/policy")
async def write_policy(
    body: PolicyIn, db: AsyncSession = Depends(get_db), user: User = Depends(require_permission("agents", "manage")),
):
    try:
        clean = rules.validate(body.scope, body.default_tier, [r.model_dump() for r in body.rules])
    except rules.PolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    policy = await service.get_policy(db, user.organization_id)
    before = {"enabled": policy.enabled, "scope": policy.scope, "default_tier": policy.default_tier, "rules": policy.rules}
    policy.enabled, policy.scope, policy.default_tier, policy.rules = body.enabled, body.scope, body.default_tier, clean
    policy.updated_by = user.id
    await write_audit_log(
        db, action="change_gate.policy_updated", resource_type="change_gate_policy", resource_id=policy.id,
        details={"before": before, "after": {"enabled": body.enabled, "scope": body.scope,
                                             "default_tier": body.default_tier, "rules": clean}},
        user=user,
    )
    await db.commit()
    await db.refresh(policy)
    return _policy_out(policy)


@router.post("/policy/reset")
async def reset_rules(
    db: AsyncSession = Depends(get_db), user: User = Depends(require_permission("agents", "manage")),
):
    """Put the built-in rules back. Whether the gate is on, and its scope, are kept."""
    policy = await service.get_policy(db, user.organization_id)
    policy.rules, policy.default_tier, policy.updated_by = [dict(r) for r in rules.DEFAULT_RULES], rules.REVIEW, user.id
    await write_audit_log(
        db, action="change_gate.policy_reset", resource_type="change_gate_policy", resource_id=policy.id, user=user,
    )
    await db.commit()
    await db.refresh(policy)
    return _policy_out(policy)


# ── changes ─────────────────────────────────────────────────────────

@router.get("/changes")
async def list_changes(
    status: Optional[str] = Query("pending"),
    limit: int = Query(100, ge=1, le=300),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("agents", "read")),
):
    query = (
        select(GatedChange).where(GatedChange.organization_id == user.organization_id)
        .options(selectinload(GatedChange.decisions))
    )
    if status and status != "all":
        query = query.where(GatedChange.status == status)
    changes = (await db.execute(query.order_by(desc(GatedChange.updated_at), desc(GatedChange.id)).limit(limit))).scalars().all()
    counts = dict((await db.execute(
        select(GatedChange.status, func.count()).where(GatedChange.organization_id == user.organization_id)
        .group_by(GatedChange.status)
    )).all())
    return {"changes": [_change_out(c, {}, user) for c in changes], "counts": counts}


@router.get("/changes/{change_id}")
async def get_change(
    change_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(require_permission("agents", "read")),
):
    change = await _load(db, change_id, user)
    return _change_out(change, await _emails(db, change), user, detail=True)


@router.post("/changes/{change_id}/decision")
async def decide(
    change_id: int, body: Decision, db: AsyncSession = Depends(get_db),
    user: User = Depends(require_permission("agents", "manage")),
):
    """Approve or reject the commits shown. An approval does not carry over to later commits."""
    change = await _load(db, change_id, user)
    if not body.approve and not body.note.strip():
        raise HTTPException(status_code=422, detail="Say why you are rejecting this, so its author knows what to change.")
    try:
        integration = await service.integration_for(db, user.organization_id, change.repository)
        github = await service.github_for(integration)
        change = await service.decide(db, change, user, approve=body.approve, note=body.note, github=github)
    except service.GateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
    await write_audit_log(
        db, action=f"change_gate.{'approved' if body.approve else 'rejected'}", resource_type="gated_change",
        resource_id=change.id,
        details={"repository": change.repository, "pr_number": change.pr_number, "head_sha": change.head_sha,
                 "written_by": change.agent_name or change.author, "tier": change.tier, "status": change.status,
                 "note": body.note.strip() or None},
        user=user,
    )
    await db.commit()
    change = await _load(db, change_id, user)
    return _change_out(change, await _emails(db, change), user, detail=True)


@router.post("/check")
async def check_pull_request(
    body: CheckIn, db: AsyncSession = Depends(get_db), user: User = Depends(require_permission("agents", "manage")),
):
    """Read one pull request from GitHub now and put it under the gate.

    For pull requests opened before the gate was switched on, or when a webhook
    did not arrive. Does the same as the webhook.
    """
    try:
        integration = await service.integration_for(db, user.organization_id, body.repository)
        github = await service.github_for(integration)
        try:
            pull_request = await github.pull_request(body.repository, body.pr_number)
        except Exception as exc:  # noqa: BLE001
            raise service.GateError(
                f"Pull request #{body.pr_number} could not be read from GitHub ({service._reason(exc)}).", 502,
            ) from exc
        try:
            return await service.evaluate_pull_request(
                db, user.organization_id, integration, body.repository, pull_request, github,
            )
        except httpx.HTTPError as exc:
            raise service.GateError(f"The pull request could not be read in full ({service._reason(exc)}).", 502) from exc
    except service.GateError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc))
