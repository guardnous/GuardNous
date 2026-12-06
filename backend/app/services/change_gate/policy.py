"""How much approval a pull request needs, decided from the files it changes.

Each changed file gets the strictest tier of the rules whose paths match it,
or the policy's default tier when none matches. The pull request gets the
strictest tier of its files, so one infrastructure file among fifty test
files still needs two approvers.
"""
from __future__ import annotations

import re
from functools import lru_cache

AUTO, REVIEW, TWO_PERSON = "auto", "review", "two_person"
TIERS = (AUTO, REVIEW, TWO_PERSON)                       # least strict first
APPROVALS = {AUTO: 0, REVIEW: 1, TWO_PERSON: 2}
TIER_LABELS = {AUTO: "no approval", REVIEW: "one approver", TWO_PERSON: "two approvers"}
SCOPES = ("agents", "all")

DEFAULT_RULES: list[dict] = [
    {"name": "Infrastructure as code", "tier": TWO_PERSON, "paths": [
        "**/*.tf", "**/*.tfvars", "**/*.tfvars.json", "**/*.hcl", "**/*.bicep", "**/terraform/**",
        "**/cloudformation/**", "**/k8s/**", "**/kubernetes/**", "**/helm/**", "**/charts/**",
    ]},
    {"name": "CI/CD pipelines", "tier": TWO_PERSON, "paths": [
        ".github/workflows/**", ".github/actions/**", ".gitlab-ci.yml", "azure-pipelines*.yml", "**/Jenkinsfile",
        ".circleci/**", "bitbucket-pipelines.yml",
    ]},
    {"name": "Deployment and containers", "tier": TWO_PERSON, "paths": [
        "**/Dockerfile*", "**/docker-compose*.yml", "**/docker-compose*.yaml", "**/deploy/**", "**/deployment/**",
    ]},
    {"name": "Access and secrets", "tier": TWO_PERSON, "paths": [
        "**/CODEOWNERS", "**/.env*", "**/*.pem", "**/*.key", "**/iam/**", "**/rbac/**",
    ]},
    {"name": "Documentation", "tier": AUTO, "paths": ["**/*.md", "**/*.mdx", "**/*.rst", "docs/**", "LICENSE"]},
    {"name": "Tests", "tier": AUTO, "paths": [
        "**/tests/**", "**/test/**", "**/__tests__/**", "**/*.test.*", "**/*.spec.*", "**/test_*.py", "**/*_test.py",
        "**/*_test.go",
    ]},
]


class PolicyError(ValueError):
    """The policy a person submitted cannot be used."""


@lru_cache(maxsize=2048)
def _compile(pattern: str) -> re.Pattern:
    """A path glob as a regular expression.

    ``*`` and ``?`` stay inside one path segment, ``**`` crosses segments, and a
    leading ``**/`` also matches a file at the top of the repository.
    """
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def matches(pattern: str, path: str) -> bool:
    return _compile(pattern.strip().lstrip("/")).match(path.lstrip("/")) is not None


def validate(scope: str, default_tier: str, rules: list[dict]) -> list[dict]:
    """The rules in stored form, or :class:`PolicyError` saying what is wrong."""
    if scope not in SCOPES:
        raise PolicyError(f"Scope must be one of: {', '.join(SCOPES)}.")
    if default_tier not in TIERS:
        raise PolicyError(f"The default must be one of: {', '.join(TIERS)}.")
    if len(rules) > 50:
        raise PolicyError("A policy can have at most 50 rules.")
    clean = []
    for index, rule in enumerate(rules, start=1):
        name = str(rule.get("name", "")).strip()
        paths = [str(p).strip() for p in rule.get("paths") or [] if str(p).strip()]
        if not name:
            raise PolicyError(f"Rule {index} needs a name.")
        if rule.get("tier") not in TIERS:
            raise PolicyError(f"Rule '{name}' must be one of: {', '.join(TIERS)}.")
        if not paths:
            raise PolicyError(f"Rule '{name}' needs at least one path.")
        if len(paths) > 100 or any(len(p) > 300 for p in paths):
            raise PolicyError(f"Rule '{name}' has too many paths or a path that is too long.")
        clean.append({"name": name[:100], "tier": rule["tier"], "paths": paths})
    return clean


def tier_of_file(path: str, rules: list[dict], default_tier: str) -> tuple[str, str]:
    """(tier, name of the rule that set it) for one changed file."""
    best: tuple[str, str] | None = None
    for rule in rules:
        if any(matches(p, path) for p in rule.get("paths") or []):
            if best is None or TIERS.index(rule["tier"]) > TIERS.index(best[0]):
                best = (rule["tier"], rule["name"])
    return best or (default_tier, "")


def evaluate(files: list[dict], rules: list[dict], default_tier: str, *, complete: bool = True) -> dict:
    """Tier of a pull request.

    ``files`` are ``{"path", "previous_path"?, ...}``. A renamed file is judged
    under both its old and its new path, so moving a file out of a protected
    folder does not lower its tier. ``complete=False`` means the file list or
    the diff could not be read in full; the change then needs two approvers.
    """
    judged, reasons_by_tier = [], {t: {} for t in TIERS}
    for item in files:
        tier, rule = tier_of_file(item["path"], rules, default_tier)
        if item.get("previous_path"):
            old_tier, old_rule = tier_of_file(item["previous_path"], rules, default_tier)
            if TIERS.index(old_tier) > TIERS.index(tier):
                tier, rule = old_tier, old_rule
        judged.append({**item, "tier": tier, "rule": rule})
        reasons_by_tier[tier].setdefault(rule or "No rule matches (policy default)", []).append(item["path"])

    tier = max((f["tier"] for f in judged), key=TIERS.index, default=default_tier)
    reasons = [
        f"{rule}: {', '.join(paths[:3])}" + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")
        for rule, paths in reasons_by_tier[tier].items()
    ]
    if not judged:
        tier, reasons = max(default_tier, REVIEW, key=TIERS.index), ["The pull request changes no files that could be read."]
    if not complete:
        tier = TWO_PERSON
        reasons = ["The change is too large to show in full, so it is treated as the strictest tier.", *reasons]
    return {"tier": tier, "required_approvals": APPROVALS[tier], "reasons": reasons, "files": judged}
