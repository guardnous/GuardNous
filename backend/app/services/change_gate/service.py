"""Put a pull request under the gate, and record what people decide about it.

The gate speaks to GitHub through a commit status named ``STATUS_CONTEXT`` on
the pull request's head commit: pending while approval is missing, success
once it is given, failure when the change is rejected. GitHub blocks the merge
only when the repository's branch protection requires that status check;
without that rule the status is a visible signal and nothing more.

An approval belongs to one commit. When new commits are pushed, the status on
the new head starts at pending again and earlier approvals no longer count.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.config import settings
from app.core.encryption import decrypt_token
from app.models.change_gate import ChangeGatePolicy, GatedChange, GatedChangeDecision
from app.models.integration import Integration
from app.services.change_gate import policy as rules
from app.services.change_gate.detect import HUMAN, Authorship, detect

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"
STATUS_CONTEXT = "GuardNous / change approval"
MAX_FILES = 300
MAX_DIFF_CHARS = 200_000
OPEN_STATES = ("pending", "approved", "auto_approved", "rejected")


class GateError(Exception):
    """Something a person asked for cannot be done; the message says why."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


# ── GitHub ──────────────────────────────────────────────────────────

class GitHubPullRequests:
    """The GitHub calls the gate needs."""

    def __init__(self, token: str):
        self._headers = {
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def _get(self, path: str, *, accept: str = "", **params) -> httpx.Response:
        headers = {**self._headers, **({"Accept": accept} if accept else {})}
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.get(f"{GITHUB_API}{path}", headers=headers, params=params)
        response.raise_for_status()
        return response

    async def _pages(self, path: str, limit: int) -> tuple[list[dict], bool]:
        """Items of a paged listing, and whether there were more than ``limit``."""
        items: list[dict] = []
        for page in range(1, limit // 100 + 2):
            batch = (await self._get(path, per_page=100, page=page)).json()
            items.extend(batch)
            if len(batch) < 100:
                return items[:limit], len(items) > limit
        return items[:limit], True

    async def pull_request(self, repo: str, number: int) -> dict:
        return (await self._get(f"/repos/{repo}/pulls/{number}")).json()

    async def files(self, repo: str, number: int) -> tuple[list[dict], bool]:
        return await self._pages(f"/repos/{repo}/pulls/{number}/files", MAX_FILES)

    async def commits(self, repo: str, number: int) -> list[dict]:
        return (await self._pages(f"/repos/{repo}/pulls/{number}/commits", 250))[0]   # GitHub lists at most 250

    async def diff(self, repo: str, number: int) -> str:
        return (await self._get(f"/repos/{repo}/pulls/{number}", accept="application/vnd.github.v3.diff")).text

    async def set_status(self, repo: str, sha: str, state: str, description: str, target_url: str) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{GITHUB_API}/repos/{repo}/statuses/{sha}", headers=self._headers,
                json={"state": state, "description": description[:140], "target_url": target_url, "context": STATUS_CONTEXT},
            )
        response.raise_for_status()

    async def comment(self, repo: str, number: int, body: str) -> None:
        async with httpx.AsyncClient(timeout=30) as client:
            response = await client.post(
                f"{GITHUB_API}/repos/{repo}/issues/{number}/comments", headers=self._headers, json={"body": body},
            )
        response.raise_for_status()


async def github_for(integration: Integration) -> GitHubPullRequests:
    """A GitHub client for a connected account. A GitHub App connection gets a one-hour token."""
    if integration.vcs_type != "github":
        raise GateError("Change approvals work with GitHub repositories only.")
    if integration.auth_method == "github_app" and integration.installation_id:
        from app.services.vcs.github import GitHubService

        try:
            token = (await GitHubService().create_installation_token(integration.installation_id))["token"]
        except Exception as exc:  # noqa: BLE001 - app key missing, installation removed, network
            raise GateError(f"A GitHub App token could not be issued ({type(exc).__name__}).", 502) from exc
        return GitHubPullRequests(token)
    token = decrypt_token(integration.access_token_encrypted) if integration.access_token_encrypted else ""
    if not token:
        raise GateError("The stored GitHub credential could not be read. Reconnect GitHub.", 409)
    return GitHubPullRequests(token)


async def integration_for(db: AsyncSession, organization_id: int, repository: str) -> Integration:
    """The active GitHub connection that has this repository enabled."""
    candidates = (await db.execute(
        select(Integration).where(
            Integration.organization_id == organization_id, Integration.vcs_type == "github",
            Integration.is_active == True,  # noqa: E712
        )
    )).scalars().all()
    for integration in candidates:
        if any(r.get("full_name") == repository and r.get("enabled") for r in integration.repositories or []):
            return integration
    raise GateError(f"{repository} is not an enabled repository of a connected GitHub account.", 404)


# ── policy ──────────────────────────────────────────────────────────

async def get_policy(db: AsyncSession, organization_id: int) -> ChangeGatePolicy:
    """The organization's policy; created switched off, with the default rules, on first use."""
    found = (await db.execute(
        select(ChangeGatePolicy).where(ChangeGatePolicy.organization_id == organization_id)
    )).scalar_one_or_none()
    if found is None:
        found = ChangeGatePolicy(
            organization_id=organization_id, enabled=False, scope="agents", default_tier=rules.REVIEW,
            rules=[dict(r) for r in rules.DEFAULT_RULES],
        )
        db.add(found)
        await db.flush()
    return found


# ── what GitHub is told ─────────────────────────────────────────────

def change_url(change_id: int) -> str:
    return f"{settings.FRONTEND_URL.rstrip('/')}/change-approvals?change={change_id}"


def approvals_on_head(change: GatedChange) -> list[GatedChangeDecision]:
    """Approvals given for the commit that is the head now, one per person."""
    seen: dict[Optional[int], GatedChangeDecision] = {}
    for decision in change.decisions:
        if decision.approve and decision.head_sha == change.head_sha:
            seen.setdefault(decision.user_id, decision)
    return list(seen.values())


def _status_for(change: GatedChange) -> tuple[str, str]:
    """(GitHub state, description) for the head commit."""
    who = change.agent_name or change.author or "this change"
    if change.status == "auto_approved":
        return "success", "No approval needed: only files the policy lets through were changed."
    if change.status == "approved":
        return "success", f"Approved in GuardNous ({change.required_approvals} of {change.required_approvals})."
    if change.status == "rejected":
        return "failure", "Rejected in GuardNous. Push new commits to ask again."
    given = len(approvals_on_head(change))
    return "pending", f"Written by {who}. Waiting for approval in GuardNous ({given} of {change.required_approvals})."


def _comment_for(change: GatedChange) -> str:
    author = {"agent": f"the AI agent **{change.agent_name}**", "automation": f"the bot **{change.agent_name}**"}.get(
        change.author_kind, f"**{change.author}**",
    )
    lines = ["### GuardNous change approval", "", f"This pull request was written by {author}."]
    lines += [f"- {sentence}" for sentence in (change.detection or [])[:5]]
    lines.append("")
    if change.status == "auto_approved":
        lines.append("It changes only files the policy lets through, so **no approval is needed**.")
    else:
        lines.append(f"It needs **{rules.TIER_LABELS[change.tier]}** before it may merge, because of:")
        lines += [f"- {reason}" for reason in (change.tier_reasons or [])[:6]]
        lines += ["", f"[Review and decide in GuardNous]({change_url(change.id)})", "",
                  "An approval covers the commits that exist now. New commits need a new approval."]
    return "\n".join(lines)


async def _publish(change: GatedChange, github: GitHubPullRequests, *, comment: bool = False) -> None:
    """Set the commit status (and optionally comment). A failure is recorded on the change, not raised."""
    state, description = _status_for(change)
    try:
        await github.set_status(change.repository, change.head_sha, state, description, change_url(change.id))
        change.status_posted, change.status_error = True, None
    except Exception as exc:  # noqa: BLE001 - token lacks permission, repository gone, network
        change.status_posted = False
        change.status_error = f"The status could not be set on the pull request ({_reason(exc)})."
        logger.warning("Change gate: status for %s#%s not set: %s", change.repository, change.pr_number, exc)
    if comment:
        try:
            await github.comment(change.repository, change.pr_number, _comment_for(change))
        except Exception as exc:  # noqa: BLE001
            logger.warning("Change gate: comment on %s#%s failed: %s", change.repository, change.pr_number, exc)


def _reason(exc: Exception) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        return f"GitHub returned HTTP {exc.response.status_code}"
    return type(exc).__name__


# ── putting a pull request under the gate ───────────────────────────

async def _existing(db: AsyncSession, organization_id: int, repository: str, number: int) -> Optional[GatedChange]:
    return (await db.execute(
        select(GatedChange)
        .where(
            GatedChange.organization_id == organization_id, GatedChange.provider == "github",
            GatedChange.repository == repository, GatedChange.pr_number == number,
        )
        .options(selectinload(GatedChange.decisions))
    )).scalar_one_or_none()


async def evaluate_pull_request(
    db: AsyncSession, organization_id: int, integration: Integration, repository: str, pull_request: dict,
    github: GitHubPullRequests,
) -> dict:
    """Decide whether a pull request is gated and tell GitHub. Returns what was done.

    ``pull_request`` is GitHub's pull request object (from a webhook or the API).
    """
    policy = await get_policy(db, organization_id)
    if not policy.enabled:
        return {"gated": False, "message": "Change approvals are switched off."}

    number = int(pull_request["number"])
    head_sha = (pull_request.get("head") or {}).get("sha", "")
    change = await _existing(db, organization_id, repository, number)

    if pull_request.get("state") == "closed":
        if change is not None and change.status in OPEN_STATES:
            if pull_request.get("merged") and change.status not in ("approved", "auto_approved"):
                # Merged without approval: branch protection does not require the status check.
                change.status_error = "Merged without approval. Require the status check in the branch protection rule."
            change.status = "merged" if pull_request.get("merged") else "closed"
            await db.commit()
        return {"gated": change is not None, "change_id": change.id if change else None, "message": "Pull request closed."}

    commits = await github.commits(repository, number)
    authorship: Authorship = detect(pull_request, commits)
    # Once gated, a pull request stays gated: rewriting its commits does not take it out.
    if authorship.kind == HUMAN and policy.scope != "all" and change is None:
        try:
            await github.set_status(
                repository, head_sha, "success", "Not written by an AI agent; no approval needed here.", "",
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("Change gate: status for %s#%s not set: %s", repository, number, exc)
        return {"gated": False, "message": "Not written by an agent; the policy gates agent changes only."}

    listed, more_files = await github.files(repository, number)
    diff = await github.diff(repository, number)
    files = [
        {"path": f["filename"], "status": f.get("status"), "additions": f.get("additions", 0),
         "deletions": f.get("deletions", 0),
         **({"previous_path": f["previous_filename"]} if f.get("previous_filename") else {})}
        for f in listed
    ]
    complete = not more_files and len(diff) <= MAX_DIFF_CHARS
    verdict = rules.evaluate(files, policy.rules or [], policy.default_tier, complete=complete)

    created = change is None
    if created:
        change = GatedChange(
            organization_id=organization_id, provider="github", repository=repository, pr_number=number,
            head_sha=head_sha, tier=verdict["tier"],
        )
        change.decisions = []
        db.add(change)
    new_commits = created or change.head_sha != head_sha
    reopened = change.status in ("merged", "closed")

    change.integration_id = integration.id
    change.title = (pull_request.get("title") or "")[:500]
    change.url = pull_request.get("html_url")
    change.base_branch = (pull_request.get("base") or {}).get("ref")
    change.head_branch = (pull_request.get("head") or {}).get("ref")
    change.author = (pull_request.get("user") or {}).get("login")
    if authorship.kind != HUMAN or created:          # keep the agent on record if later commits hide it
        change.author_kind, change.agent_name, change.detection = authorship.kind, authorship.agent_name, authorship.evidence
    change.files, change.files_truncated = verdict["files"], more_files
    change.diff, change.diff_truncated = diff[:MAX_DIFF_CHARS], len(diff) > MAX_DIFF_CHARS
    stricter = not created and rules.TIERS.index(verdict["tier"]) > rules.TIERS.index(change.tier)
    change.tier, change.tier_reasons = verdict["tier"], verdict["reasons"]
    change.required_approvals = verdict["required_approvals"]

    if new_commits or reopened or stricter:
        change.head_sha = head_sha
        change.status, change.decided_at = "pending", None
    if change.status == "pending":
        _settle(change)
    await db.flush()
    await _publish(change, github, comment=created or new_commits)
    await db.commit()
    return {
        "gated": True, "change_id": change.id, "status": change.status, "tier": change.tier,
        "message": f"{change.agent_name or change.author}: {rules.TIER_LABELS[change.tier]}.",
    }


def _settle(change: GatedChange) -> None:
    """Move a pending change to approved when it has the approvals its tier needs."""
    if change.required_approvals == 0:
        change.status, change.decided_at = "auto_approved", datetime.now(timezone.utc)
    elif len(approvals_on_head(change)) >= change.required_approvals:
        change.status, change.decided_at = "approved", datetime.now(timezone.utc)


# ── deciding ────────────────────────────────────────────────────────

async def decide(
    db: AsyncSession, change: GatedChange, user, *, approve: bool, note: str, github: GitHubPullRequests,
) -> GatedChange:
    """Record one person's decision on the commit they were shown."""
    if change.status != "pending":
        raise GateError(f"This change is already {change.status.replace('_', ' ')}.", 409)
    if any(d.user_id == user.id and d.head_sha == change.head_sha for d in change.decisions):
        raise GateError("You already decided on these commits. A second approval must come from someone else.", 409)
    try:
        live = await github.pull_request(change.repository, change.pr_number)
    except Exception as exc:  # noqa: BLE001
        raise GateError(f"The pull request could not be read from GitHub ({_reason(exc)}), so nothing was decided.", 502) from exc
    if live.get("state") != "open":
        raise GateError("The pull request is no longer open.", 409)
    if (live.get("head") or {}).get("sha") != change.head_sha:
        raise GateError(
            "The pull request has commits that are not shown here. Check it again to load them, then decide.", 409,
        )

    db.add(GatedChangeDecision(
        change=change, user_id=user.id, approve=approve, note=(note or "").strip() or None, head_sha=change.head_sha,
    ))
    await db.flush()
    await db.refresh(change, attribute_names=["decisions"])
    if approve:
        _settle(change)
    else:
        change.status, change.decided_at = "rejected", datetime.now(timezone.utc)
    await _publish(change, github)
    return change
