"""Who wrote a pull request: an AI coding agent, other automation, or a person.

Detection reads what the pull request says about itself: the account that
opened it, commit authors and co-author trailers, text the agent leaves in the
description, and the branch name. An agent that pushes with a person's
credentials and leaves none of these marks looks like that person. Where that
matters, set the policy scope to "all" so every pull request is gated.

Every bot account is gated even when its name is not in the tables below: an
unknown bot is reported as automation under its own login, never dropped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

AGENT, AUTOMATION, HUMAN = "agent", "automation", "human"

# Bot accounts of coding agents. Keys are lower-case logins without the "[bot]" suffix.
AGENT_LOGINS = {
    "copilot": "GitHub Copilot",
    "copilot-swe-agent": "GitHub Copilot",
    "claude": "Claude Code",
    "cursor": "Cursor",
    "cursoragent": "Cursor",
    "devin-ai-integration": "Devin",
    "chatgpt-codex-connector": "OpenAI Codex",
    "google-labs-jules": "Jules",
    "amazon-q-developer": "Amazon Q Developer",
    "sweep-ai": "Sweep",
}

# E-mail addresses agents commit or co-author with. Compared lower-case; a key
# starting with "+" matches the end of an address (GitHub's "<id>+<login>@..." form).
AGENT_EMAILS = {
    "noreply@anthropic.com": "Claude Code",
    "cursoragent@cursor.com": "Cursor",
    "+copilot@users.noreply.github.com": "GitHub Copilot",
    "+copilot-swe-agent[bot]@users.noreply.github.com": "GitHub Copilot",
    "+devin-ai-integration[bot]@users.noreply.github.com": "Devin",
    "+google-labs-jules[bot]@users.noreply.github.com": "Jules",
}

# Text agents put in the pull request description.
DESCRIPTION_MARKS = {
    "generated with [claude code]": "Claude Code",
    "claude.ai/code": "Claude Code",
    "claude.com/claude-code": "Claude Code",
    "devin.ai/sessions": "Devin",
    "chatgpt.com/codex": "OpenAI Codex",
    "jules.google.com": "Jules",
    "cursor.com/background-agent": "Cursor",
}

# Branch names agents create: "<prefix>/..." .
BRANCH_PREFIXES = {
    "copilot": "GitHub Copilot",
    "claude": "Claude Code",
    "cursor": "Cursor",
    "devin": "Devin",
    "codex": "OpenAI Codex",
}

_TRAILER = re.compile(r"^co-authored-by:\s*(?P<name>[^<\n]*)<(?P<email>[^>\n]+)>", re.IGNORECASE | re.MULTILINE)


@dataclass
class Authorship:
    kind: str                                   # agent, automation, human
    agent_name: str = ""                        # set for agents and automation
    evidence: list[str] = field(default_factory=list)


def _agent_for_email(email: str) -> str:
    email = (email or "").strip().lower()
    for key, name in AGENT_EMAILS.items():
        if email == key or (key.startswith("+") and email.endswith(key)):
            return name
    return ""


def _is_bot(user: dict) -> bool:
    return str(user.get("type", "")).lower() == "bot" or str(user.get("login", "")).lower().endswith("[bot]")


def detect(pull_request: dict, commits: list[dict]) -> Authorship:
    """Classify a pull request from GitHub's pull request object and its commits.

    ``commits`` are items of ``GET /repos/{repo}/pulls/{n}/commits``.
    """
    user = pull_request.get("user") or {}
    login = str(user.get("login", ""))
    bare = login.lower().removesuffix("[bot]")
    found: dict[str, list[str]] = {}            # agent name -> evidence

    def note(name: str, sentence: str) -> None:
        found.setdefault(name, []).append(sentence)

    opened_by_bot = _is_bot(user)
    if opened_by_bot and bare in AGENT_LOGINS:
        note(AGENT_LOGINS[bare], f"Opened by the {AGENT_LOGINS[bare]} account {login}.")

    for commit in commits:
        sha = str(commit.get("sha", ""))[:7]
        detail = commit.get("commit") or {}
        for role in ("author", "committer"):
            person = detail.get(role) or {}
            name = _agent_for_email(person.get("email", ""))
            if name:
                note(name, f"Commit {sha} has {name} as its {role}.")
            elif str(person.get("name", "")).strip().lower().endswith("(aider)"):
                note("Aider", f"Commit {sha} was {role}ed through Aider.")
        account = commit.get("author") or {}
        account_login = str(account.get("login", "")).lower().removesuffix("[bot]")
        if _is_bot(account) and account_login in AGENT_LOGINS:
            note(AGENT_LOGINS[account_login], f"Commit {sha} was pushed by the {AGENT_LOGINS[account_login]} account.")
        for match in _TRAILER.finditer(detail.get("message") or ""):
            name = _agent_for_email(match.group("email"))
            if name:
                note(name, f"Commit {sha} is co-authored by {name}.")

    body = (pull_request.get("body") or "").lower()
    for mark, name in DESCRIPTION_MARKS.items():
        if mark in body:
            note(name, f"The description carries the {name} signature.")

    branch = str((pull_request.get("head") or {}).get("ref", ""))
    prefix = branch.split("/", 1)[0].lower() if "/" in branch else ""
    if prefix in BRANCH_PREFIXES:
        note(BRANCH_PREFIXES[prefix], f"The branch {branch} uses the {BRANCH_PREFIXES[prefix]} naming.")

    if found:
        # The agent with the most evidence names the change; all evidence is kept.
        name = max(found, key=lambda n: len(found[n]))
        evidence = [s for sentences in found.values() for s in dict.fromkeys(sentences)]
        return Authorship(AGENT, name, evidence[:12])
    if opened_by_bot:
        return Authorship(AUTOMATION, login, [f"Opened by the bot account {login}."])
    return Authorship(HUMAN, "", [f"Opened by {login or 'an unknown account'}; no agent marks in its commits, description or branch."])
