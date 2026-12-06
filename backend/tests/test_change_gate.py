"""Change approvals: who wrote a pull request, how much approval it needs, and what GitHub is told.

GitHub is replaced by a fake that records the statuses and comments it is sent.
"""
import hashlib
import hmac
import json

import pytest

from app.core.encryption import encrypt_token
from app.models.integration import Integration
from app.models.organization import Organization
from app.services.change_gate import policy as rules
from app.services.change_gate import service
from app.services.change_gate.detect import AGENT, AUTOMATION, HUMAN, detect
from tests.test_agent_actions import _second_admin
from tests.test_agent_runtime import _user, get_auth_headers_for

REPO = "acme/infra"


# ── who wrote it ────────────────────────────────────────────────────

def _pr(login="alice", kind="User", body="", branch="feature/x", sha="aaa111", number=7, **extra) -> dict:
    return {
        "number": number, "state": "open", "title": "Change", "html_url": f"https://github.com/{REPO}/pull/{number}",
        "user": {"login": login, "type": kind}, "body": body, "head": {"ref": branch, "sha": sha},
        "base": {"ref": "main"}, **extra,
    }


def _commit(message="Change", email="alice@acme.example", name="Alice", sha="aaa111") -> dict:
    return {"sha": sha, "commit": {"message": message, "author": {"name": name, "email": email},
                                   "committer": {"name": name, "email": email}}, "author": {"login": "alice", "type": "User"}}


def test_agents_are_recognised_by_account_trailer_description_and_branch():
    by_account = detect(_pr("copilot-swe-agent[bot]", "Bot"), [_commit()])
    by_trailer = detect(_pr(), [_commit("Fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>")])
    by_copilot_trailer = detect(_pr(), [_commit("Fix\n\nCo-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>")])
    by_description = detect(_pr(body="Done.\n\n🤖 Generated with [Claude Code](https://claude.com/claude-code)"), [_commit()])
    by_branch = detect(_pr(branch="cursor/fix-login-1a2b"), [_commit()])
    by_author = detect(_pr(), [_commit(email="cursoragent@cursor.com", name="Cursor Agent")])

    assert (by_account.kind, by_account.agent_name) == (AGENT, "GitHub Copilot")
    assert (by_trailer.kind, by_trailer.agent_name) == (AGENT, "Claude Code")
    assert (by_copilot_trailer.kind, by_copilot_trailer.agent_name) == (AGENT, "GitHub Copilot")
    assert (by_description.kind, by_description.agent_name) == (AGENT, "Claude Code")
    assert (by_branch.kind, by_branch.agent_name) == (AGENT, "Cursor")
    assert (by_author.kind, by_author.agent_name) == (AGENT, "Cursor")
    assert "aaa111" in by_trailer.evidence[0]


def test_unknown_bots_are_automation_and_people_are_people():
    unknown_bot = detect(_pr("some-new-tool[bot]", "Bot"), [_commit()])
    person = detect(_pr("claude", "User", body="I asked a colleague about Claude Code."), [_commit()])

    assert (unknown_bot.kind, unknown_bot.agent_name) == (AUTOMATION, "some-new-tool[bot]")   # gated, not dropped
    assert person.kind == HUMAN                       # a person whose login is an agent's name is not an agent


# ── how much approval ───────────────────────────────────────────────

def _tier(*paths, complete=True, default=rules.REVIEW) -> str:
    return rules.evaluate([{"path": p} for p in paths], rules.DEFAULT_RULES, default, complete=complete)["tier"]


def test_the_strictest_file_decides_the_tier():
    assert _tier("README.md", "docs/guide/setup.md", "backend/tests/test_api.py") == rules.AUTO
    assert _tier("README.md", "src/app.py") == rules.REVIEW
    assert _tier("src/app.py", "modules/network/main.tf") == rules.TWO_PERSON
    assert _tier("main.tf") == rules.TWO_PERSON                                    # "**/" also matches the top level
    assert _tier(".github/workflows/deploy.yml") == rules.TWO_PERSON
    assert _tier("docs/deploy/Dockerfile.md", "services/api/Dockerfile.prod") == rules.TWO_PERSON
    assert _tier("src/latest.tfx") == rules.REVIEW                                 # "*.tf" does not match "*.tfx"
    assert _tier("README.md", complete=False) == rules.TWO_PERSON                  # could not be shown in full
    assert _tier() == rules.REVIEW                                                 # nothing readable is not "auto"


def test_a_file_moved_out_of_a_protected_folder_keeps_its_tier():
    moved = rules.evaluate(
        [{"path": "notes/pipeline.md", "previous_path": ".github/workflows/deploy.yml"}], rules.DEFAULT_RULES, rules.REVIEW,
    )
    assert (moved["tier"], moved["files"][0]["rule"]) == (rules.TWO_PERSON, "CI/CD pipelines")


def test_a_policy_with_mistakes_is_refused():
    with pytest.raises(rules.PolicyError, match="at least one path"):
        rules.validate("agents", rules.REVIEW, [{"name": "Empty", "tier": rules.AUTO, "paths": [" "]}])
    with pytest.raises(rules.PolicyError, match="must be one of"):
        rules.validate("agents", rules.REVIEW, [{"name": "Typo", "tier": "none", "paths": ["**"]}])
    with pytest.raises(rules.PolicyError, match="Scope"):
        rules.validate("bots", rules.REVIEW, [])


# ── the gate, against a fake GitHub ─────────────────────────────────

class FakeGitHub:
    def __init__(self):
        self.pr = _pr("copilot-swe-agent[bot]", "Bot", branch="copilot/fix-bucket")
        self.changed = [{"filename": "src/app.py", "status": "modified", "additions": 3, "deletions": 1}]
        self.commit_list = [_commit()]
        self.statuses: list[tuple[str, str, str]] = []          # (sha, state, description)
        self.comments: list[str] = []
        self.status_fails = False

    async def pull_request(self, repo, number):
        return self.pr

    async def files(self, repo, number):
        return self.changed, False

    async def commits(self, repo, number):
        return self.commit_list

    async def diff(self, repo, number):
        return "diff --git a/src/app.py b/src/app.py\n+new line\n"

    async def set_status(self, repo, sha, state, description, target_url):
        if self.status_fails:
            raise PermissionError("403")
        self.statuses.append((sha, state, description))

    async def comment(self, repo, number, body):
        self.comments.append(body)

    def push(self, sha, *files):
        self.pr = {**self.pr, "head": {**self.pr["head"], "sha": sha}}
        if files:
            self.changed = [{"filename": f, "status": "modified"} for f in files]


@pytest.fixture
def github(monkeypatch):
    fake = FakeGitHub()

    async def github_for(integration):
        return fake

    monkeypatch.setattr(service, "github_for", github_for)
    return fake


async def _setup(db, client, *, enabled=True, scope="agents"):
    user, headers = await _user(db, client)
    integration = Integration(
        organization_id=user.organization_id, vcs_type="github", access_token_encrypted=encrypt_token("tok"),
        account_name="acme", is_active=True, repositories=[{"full_name": REPO, "enabled": True}], scan_on_pr=False,
    )
    db.add(integration)
    policy = await service.get_policy(db, user.organization_id)
    policy.enabled, policy.scope = enabled, scope
    await db.commit()
    return user, headers, integration


async def _check(client, headers) -> dict:
    response = await client.post("/api/v1/change-gate/check", json={"repository": REPO, "pr_number": 7}, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


async def _decide(client, headers, change_id, approve=True, note=""):
    return await client.post(
        f"/api/v1/change-gate/changes/{change_id}/decision", json={"approve": approve, "note": note}, headers=headers,
    )


async def test_an_agent_pull_request_waits_for_one_approver(db_session, client, github):
    user, headers, _ = await _setup(db_session, client)

    result = await _check(client, headers)

    assert (result["gated"], result["status"], result["tier"]) == (True, "pending", "review")
    assert github.statuses[-1][:2] == ("aaa111", "pending") and "GitHub Copilot" in github.statuses[-1][2]
    assert "one approver" in github.comments[0] and "GitHub Copilot" in github.comments[0]
    detail = (await client.get(f"/api/v1/change-gate/changes/{result['change_id']}", headers=headers)).json()
    assert detail["diff"].startswith("diff --git") and detail["files"][0]["path"] == "src/app.py"
    assert (detail["author_kind"], detail["agent_name"], detail["approvals"]) == ("agent", "GitHub Copilot", 0)

    approved = await _decide(client, headers, result["change_id"])

    assert approved.status_code == 200 and approved.json()["status"] == "approved"
    assert github.statuses[-1][:2] == ("aaa111", "success")
    assert approved.json()["decisions"][0]["by"] == user.email


async def test_infrastructure_needs_two_different_people(db_session, client, github):
    user, headers, _ = await _setup(db_session, client)
    other = await _second_admin(db_session, client, user)
    github.changed = [{"filename": "modules/network/main.tf", "status": "modified"}]
    change_id = (await _check(client, headers))["change_id"]

    first = await _decide(client, headers, change_id)
    again = await _decide(client, headers, change_id)

    assert (first.json()["status"], first.json()["approvals"], first.json()["required_approvals"]) == ("pending", 1, 2)
    assert again.status_code == 409 and "someone else" in again.json()["detail"]
    assert github.statuses[-1][1] == "pending" and "(1 of 2)" in github.statuses[-1][2]

    change = await service._existing(db_session, user.organization_id, REPO, 7)
    await db_session.refresh(change, attribute_names=["decisions"])
    await service.decide(db_session, change, other, approve=True, note="", github=github)
    await db_session.commit()

    assert change.status == "approved" and github.statuses[-1][:2] == ("aaa111", "success")


async def test_new_commits_need_a_new_approval(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    change_id = (await _check(client, headers))["change_id"]
    assert (await _decide(client, headers, change_id)).json()["status"] == "approved"

    github.push("bbb222", "src/app.py", ".github/workflows/release.yml")       # the agent pushes again
    stale = await _decide(client, headers, change_id)                            # before GuardNous has seen the push
    result = await _check(client, headers)

    assert stale.status_code == 409
    assert (result["status"], result["tier"]) == ("pending", "two_person")
    assert github.statuses[-1][:2] == ("bbb222", "pending") and "(0 of 2)" in github.statuses[-1][2]
    detail = (await client.get(f"/api/v1/change-gate/changes/{change_id}", headers=headers)).json()
    assert detail["decisions"][0]["counts"] is False                             # kept on record, no longer counted


async def test_a_decision_is_refused_when_github_has_commits_not_shown(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    change_id = (await _check(client, headers))["change_id"]
    github.push("ccc333")

    response = await _decide(client, headers, change_id)

    assert response.status_code == 409 and "commits that are not shown" in response.json()["detail"]
    assert github.statuses[-1][1] == "pending"


async def test_rejecting_needs_a_reason_and_fails_the_check(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    change_id = (await _check(client, headers))["change_id"]

    silent = await _decide(client, headers, change_id, approve=False)
    rejected = await _decide(client, headers, change_id, approve=False, note="Opens the bucket to everyone.")

    assert silent.status_code == 422
    assert rejected.json()["status"] == "rejected" and github.statuses[-1][:2] == ("aaa111", "failure")
    assert (await _decide(client, headers, change_id)).status_code == 409        # stays rejected until new commits


async def test_documentation_only_changes_pass_without_a_person(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    github.changed = [{"filename": "README.md", "status": "modified"}, {"filename": "docs/setup.md", "status": "added"}]

    result = await _check(client, headers)

    assert result["status"] == "auto_approved" and github.statuses[-1][:2] == ("aaa111", "success")


async def test_people_are_let_through_unless_the_policy_gates_everyone(db_session, client, github):
    user, headers, _ = await _setup(db_session, client)
    github.pr = _pr("alice")

    let_through = await _check(client, headers)

    assert let_through["gated"] is False and github.statuses[-1][:2] == ("aaa111", "success")
    listed = (await client.get("/api/v1/change-gate/changes?status=all", headers=headers)).json()
    assert listed["changes"] == []

    policy = await service.get_policy(db_session, user.organization_id)
    policy.scope = "all"
    await db_session.commit()
    gated = await _check(client, headers)

    assert (gated["gated"], gated["status"]) == (True, "pending")


async def test_a_gated_pull_request_stays_gated_when_its_marks_are_removed(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    github.pr = _pr("alice")
    github.commit_list = [_commit("Fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>")]
    change_id = (await _check(client, headers))["change_id"]

    github.commit_list = [_commit("Fix", sha="ddd444")]                          # history rewritten without the trailer
    github.push("ddd444")
    result = await _check(client, headers)

    detail = (await client.get(f"/api/v1/change-gate/changes/{change_id}", headers=headers)).json()
    assert (result["gated"], result["status"]) == (True, "pending")
    assert (detail["author_kind"], detail["agent_name"]) == ("agent", "Claude Code")


async def test_a_status_github_refuses_is_shown_not_hidden(db_session, client, github):
    _, headers, _ = await _setup(db_session, client)
    github.status_fails = True

    result = await _check(client, headers)

    detail = (await client.get(f"/api/v1/change-gate/changes/{result['change_id']}", headers=headers)).json()
    assert detail["status_posted"] is False and "could not be set" in detail["status_error"]


async def test_nothing_happens_while_the_gate_is_off_and_other_organizations_see_nothing(db_session, client, github):
    _, headers, _ = await _setup(db_session, client, enabled=False)

    off = await _check(client, headers)

    assert off["gated"] is False and github.statuses == []

    await client.put("/api/v1/change-gate/policy", headers=headers, json={
        "enabled": True, "scope": "agents", "default_tier": "review",
        "rules": [{"name": "Everything", "tier": "two_person", "paths": ["**"]}],
    })
    change_id = (await _check(client, headers))["change_id"]
    _, stranger = await _user(db_session, client, email="other@elsewhere.test", org="Elsewhere")

    assert (await client.get(f"/api/v1/change-gate/changes/{change_id}", headers=headers)).json()["tier"] == "two_person"
    assert (await client.get(f"/api/v1/change-gate/changes/{change_id}", headers=stranger)).status_code == 404
    assert (await _decide(client, stranger, change_id)).status_code == 404


async def test_the_github_webhook_puts_a_pull_request_under_the_gate(db_session, client, github):
    user, headers, _ = await _setup(db_session, client)
    secret = (await db_session.get(Organization, user.organization_id)).webhook_secret

    async def deliver(action, pull_request):
        body = json.dumps({"action": action, "number": 7, "repository": {"full_name": REPO}, "pull_request": pull_request}).encode()
        signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return await client.post(
            f"/api/v1/webhooks/github/{user.organization_id}", content=body,
            headers={"Content-Type": "application/json", "X-GitHub-Event": "pull_request", "X-Hub-Signature-256": signature},
        )

    opened = await deliver("opened", github.pr)

    assert opened.status_code == 200 and "one approver" in opened.json()["message"]
    assert github.statuses[-1][:2] == ("aaa111", "pending")

    await deliver("closed", {**github.pr, "state": "closed", "merged": True})      # merged though never approved

    headers = await get_auth_headers_for(client, user.email)
    listed = (await client.get("/api/v1/change-gate/changes?status=all", headers=headers)).json()["changes"]
    assert listed[0]["status"] == "merged" and "Merged without approval" in listed[0]["status_error"]
