"""AGY Scrum Swarm Board webhook event router for HA Sentinel (full Hermes parity + RBAC)."""

from __future__ import annotations

from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_AGY_SCRUM_ENABLED,
    CONF_GITHUB_PROJECT_ENABLED,
    CONF_GITHUB_PROJECT_NUMBER,
    CONF_GITHUB_PROJECT_OWNER,
    CONF_GITHUB_TOKEN,
    DEFAULT_AGY_SCRUM_ENABLED,
    DEFAULT_GITHUB_PROJECT_ENABLED,
)
from .github_webhook_security import (
    SECURITY_ALERT_EVENTS,
    process_github_security_alert_event,
)
from .scrum_bridge import async_enroll_issue_in_project, async_forward_to_agy_scrum
from .scrum_hub_client import (
    async_forward_commits_to_scrum,
    async_forward_release_to_scrum,
)

SCRUM_WEBHOOK_EVENTS: tuple[str, ...] = (
    "issues",
    "pull_request",
    "pull_request_review",
    "pull_request_review_comment",
    "issue_comment",
    "workflow_run",
    "projects_v2_item",
    "push",
    "release",
    "dependabot_alert",
    "code_scanning_alert",
    "secret_scanning_alert",
)
PRIVILEGED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
MUTATING_COMMANDS: dict[str, tuple[str, str]] = {
    "/solve": ("auto", ""),
    "/resolve": ("auto", ""),
    "/autofix": ("auto", "/bug-fix"),
    "/agy": ("agy", ""),
    "/paseo": ("paseo", ""),
    "/plan": ("agy", "/plan"),
    "/swarm-review": ("agy", "/swarm-review"),
    "/pause": ("auto", ""),
}
PUBLIC_COMMANDS = frozenset({"/review", "/help"})
LIGHT_REVIEW_KEYWORDS = ("lint", "ruff", "eslint", "typo", "format", "whitespace", "nit", "docs", "readme")
SKIP_BRANCH_PREFIXES = ("ai/", "scrum/")
PROJECT_STATUS_MAP = {
    "backlog": "backlog",
    "todo": "backlog",
    "planned": "planned",
    "ready": "planned",
    "in progress": "queued",
    "in review": "in_review",
    "done": "done",
    "completed": "done",
}


def is_bot_or_loop(payload: dict[str, Any]) -> bool:
    """Strict anti-loop filter matching Hermes bot guards."""
    sender = payload.get("sender") if isinstance(payload.get("sender"), dict) else {}
    login = str(sender.get("login") or "").lower()
    stype = str(sender.get("type") or "")
    if stype == "Bot" or login == "faserf-hermes-agent[bot]" or login.endswith("[bot]") or login.startswith("app/"):
        return True
    for key in ("comment", "review"):
        obj = payload.get(key)
        if isinstance(obj, dict) and isinstance(obj.get("user"), dict):
            ulogin = str(obj["user"].get("login") or "").lower()
            utype = str(obj["user"].get("type") or "")
            if utype == "Bot" or ulogin.endswith("[bot]") or ulogin.startswith("app/"):
                return True
    issue = payload.get("issue")
    if isinstance(issue, dict):
        title = str(issue.get("title") or "")
        if any(tok in title for tok in ("Dependency Dashboard", "Renovate", "Dependabot")):
            return True
    return False


def is_privileged_author(author_association: str) -> bool:
    """Check GitHub author_association for mutating slash commands."""
    return str(author_association or "").upper() in PRIVILEGED_ASSOCIATIONS


def parse_slash_command(body: str) -> str | None:
    """Extract first known slash command from an issue/PR comment body."""
    for line in (body or "").strip().lower().splitlines():
        token = line.strip().split()[0] if line.strip() else ""
        if token in MUTATING_COMMANDS or token in PUBLIC_COMMANDS:
            return token
    return None


def _priority_from_labels(labels: list[Any]) -> str:
    names = {str(lb.get("name") or "").lower() for lb in labels if isinstance(lb, dict)}
    if names & {"p0", "critical", "priority:p0"}:
        return "P0"
    if names & {"p1", "high", "priority:p1"}:
        return "P1"
    if names & {"p3", "low", "priority:p3"}:
        return "P3"
    return "P2"


async def process_github_scrum_event(
    hass: HomeAssistant,
    config: dict[str, Any],
    event_name: str,
    payload: dict[str, Any],
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Route verified GitHub webhook event to AGY Scrum Swarm Board & Projects v2."""
    if not force and not config.get(CONF_AGY_SCRUM_ENABLED, DEFAULT_AGY_SCRUM_ENABLED) and not config.get(CONF_GITHUB_PROJECT_ENABLED, DEFAULT_GITHUB_PROJECT_ENABLED):
        return {"ok": True, "ignored": "scrum_disabled"}
    ev = str(event_name or "").lower()
    # Security alert events are commonly sent by dependabot[bot] / GitHub scanners; never drop via bot filter.
    if ev in SECURITY_ALERT_EVENTS:
        return await process_github_security_alert_event(hass, ev, payload)
    if is_bot_or_loop(payload):
        return {"ok": True, "ignored": "bot_or_loop"}

    repo_obj = payload.get("repository") if isinstance(payload.get("repository"), dict) else {}
    repo_full = str(repo_obj.get("full_name") or "")
    default_branch = str(repo_obj.get("default_branch") or "main")
    action = str(payload.get("action") or "").lower()

    if ev == "issues" and action in ("opened", "labeled", "edited", "closed", "reopened"):
        issue = payload.get("issue") or {}
        num = issue.get("number")
        labels = issue.get("labels") or []
        label_names = {str(lb.get("name") or "").lower() for lb in labels if isinstance(lb, dict)}
        prio = _priority_from_labels(labels)
        status = "done" if action == "closed" else ("planned" if ("status:ai-ready" in label_names or prio in ("P0", "P1")) else "backlog")
        ok = await async_forward_to_agy_scrum(
            hass, title=str(issue.get("title") or f"{repo_full}#{num}"),
            body=str(issue.get("body") or issue.get("title") or ""), repo_full_name=repo_full,
            severity="critical" if prio == "P0" else ("error" if prio == "P1" else "warning"),
            source="github_issue", dedup_key=f"gh:{repo_full}#{num}",
            issue_number=int(num) if num is not None else None,
            issue_url=str(issue.get("html_url") or ""), status=status,
        )
        if action == "opened" and config.get(CONF_GITHUB_PROJECT_ENABLED, DEFAULT_GITHUB_PROJECT_ENABLED):
            node_id = str(issue.get("node_id") or "")
            token = str(config.get(CONF_GITHUB_TOKEN) or "")
            owner = str(config.get(CONF_GITHUB_PROJECT_OWNER) or (repo_full.split("/")[0] if "/" in repo_full else ""))
            pnum = int(config.get(CONF_GITHUB_PROJECT_NUMBER) or 0)
            if node_id and token and owner and pnum:
                await async_enroll_issue_in_project(async_get_clientsession(hass), token, owner=owner, project_number=pnum, issue_node_id=node_id)
        return {"ok": ok, "event": ev, "action": action, "status": status}

    if ev == "pull_request" and action in ("opened", "edited", "ready_for_review", "converted_to_draft", "review_requested", "closed", "reopened"):
        pr = payload.get("pull_request") or {}
        num = pr.get("number")
        branch = str(((pr.get("head") or {}).get("ref")) or "")
        preset = "/swarm-review" if action == "review_requested" else ""
        status = "done" if action == "closed" else ("planned" if action == "review_requested" else ("backlog" if action == "converted_to_draft" else "in_review"))
        ok = await async_forward_to_agy_scrum(
            hass, title=str(pr.get("title") or f"PR #{num}"), body=str(pr.get("body") or pr.get("title") or ""),
            repo_full_name=repo_full, source="github_pr", dedup_key=f"gh:{repo_full}#pr-{num}",
            skill_preset=preset, branch_name=branch,
            pr_number=int(num) if num is not None else None, pr_url=str(pr.get("html_url") or ""), status=status,
        )
        return {"ok": ok, "event": ev, "action": action, "status": status, "skill_preset": preset}

    if ev in ("pull_request_review", "pull_request_review_comment"):
        pr = payload.get("pull_request") or {}
        num = pr.get("number")
        branch = str(((pr.get("head") or {}).get("ref")) or "")
        if ev == "pull_request_review":
            rev = payload.get("review") or {}
            state = str(rev.get("state") or "").lower()
            text = str(rev.get("body") or f"Review state: {state}").strip()
            status = "planned" if state == "changes_requested" else "in_review"
        else:
            text = str((payload.get("comment") or {}).get("body") or "").strip()
            status = "planned"
        executor = "paseo" if any(k in text.lower() for k in LIGHT_REVIEW_KEYWORDS) else "auto"
        ok = await async_forward_to_agy_scrum(
            hass, title=str(pr.get("title") or f"PR #{num}"), body=text, repo_full_name=repo_full,
            source="github_pr_review", dedup_key=f"gh:{repo_full}#pr-{num}", executor=executor,
            branch_name=branch, pr_number=int(num) if num is not None else None,
            pr_url=str(pr.get("html_url") or ""), status=status,
            comment_body=text[:1500], comment_visibility="external",
        )
        return {"ok": ok, "event": ev, "executor": executor, "status": status}

    if ev == "issue_comment" and action in ("created", "edited"):
        cmt = payload.get("comment") or {}
        issue = payload.get("issue") or {}
        body = str(cmt.get("body") or "")
        cmd = parse_slash_command(body)
        if not cmd:
            return {"ok": True, "ignored": "no_command"}
        assoc = str(cmt.get("author_association") or "")
        if cmd in MUTATING_COMMANDS and not is_privileged_author(assoc):
            return {"ok": False, "rejected": "rbac_denied", "command": cmd}
        executor, preset = MUTATING_COMMANDS.get(cmd, ("auto", "/swarm-review" if cmd == "/review" else ""))
        num = issue.get("number")
        is_pr = bool(issue.get("pull_request"))
        ok = await async_forward_to_agy_scrum(
            hass, title=str(issue.get("title") or f"{repo_full}#{num}"), body=body,
            repo_full_name=repo_full, source="github_command",
            dedup_key=f"gh:{repo_full}#{'pr-' if is_pr else ''}{num}",
            executor=executor, skill_preset=preset,
            issue_number=None if is_pr else (int(num) if num is not None else None),
            issue_url="" if is_pr else str(issue.get("html_url") or ""),
            pr_number=int(num) if is_pr and num is not None else None,
            pr_url=str(issue.get("html_url") or "") if is_pr else "",
            status="paused_quota" if cmd == "/pause" else "planned",
            comment_body=f"Command `{cmd}` triggered by {assoc or 'USER'}:\n{body[:800]}",
            comment_visibility="external",
        )
        return {"ok": ok, "event": ev, "command": cmd, "executor": executor, "skill_preset": preset}

    if ev == "workflow_run" and action == "completed":
        wr = payload.get("workflow_run") or {}
        if str(wr.get("conclusion") or "").lower() != "failure":
            return {"ok": True, "ignored": "not_failure"}
        branch = str(wr.get("head_branch") or "")
        if branch.startswith(SKIP_BRANCH_PREFIXES) or (branch != default_branch and not wr.get("pull_requests")):
            return {"ok": True, "ignored": "filtered_branch"}
        run_id = wr.get("id")
        ok = await async_forward_to_agy_scrum(
            hass, title=f"CI failed: {wr.get('name', 'workflow')} ({branch})",
            body=f"Workflow run failed on `{repo_full}` branch `{branch}`: {wr.get('html_url', '')}",
            repo_full_name=repo_full, severity="warning", source="ci_failure",
            dedup_key=f"ci:{repo_full}:{run_id}", executor="paseo", branch_name=branch, status="planned",
        )
        return {"ok": ok, "event": ev, "executor": "paseo", "dedup_key": f"ci:{repo_full}:{run_id}"}

    if ev == "projects_v2_item" and action in ("created", "edited"):
        item = payload.get("projects_v2_item") or {}
        raw_status = str((((payload.get("changes") or {}).get("field_value") or {}).get("to") or {}).get("name") or "").strip().lower()
        mapped = PROJECT_STATUS_MAP.get(raw_status)
        if not mapped:
            return {"ok": True, "ignored": "unmapped_status"}
        node_id = str(item.get("content_node_id") or item.get("node_id") or "")
        ok = await async_forward_to_agy_scrum(
            hass, title=f"Project item sync ({raw_status})",
            body=f"GitHub Project item `{node_id}` moved to `{raw_status}`.",
            repo_full_name=repo_full, source="github_project", dedup_key=f"proj:{node_id}", status=mapped,
        )
        return {"ok": ok, "event": ev, "status": mapped}

    if ev == "push":
        branch = str(payload.get("ref") or "").removeprefix("refs/heads/")
        sha = str(payload.get("after") or "")[:7]
        head_msg = str(((payload.get("head_commit") or {}).get("message")) or "").splitlines()[0][:120]
        raw_commits = payload.get("commits") if isinstance(payload.get("commits"), list) else []
        if branch and raw_commits:
            await async_forward_commits_to_scrum(
                hass,
                config,
                repo_full_name=repo_full,
                commits=raw_commits,
                branch=branch,
            )
        if not branch or branch == default_branch or not sha:
            return {"ok": True, "ignored": "default_or_empty_push"}
        ok = await async_forward_to_agy_scrum(
            hass, title=f"Branch push: {branch} ({sha})", body=f"Push to `{branch}` at `{sha}`: {head_msg}",
            repo_full_name=repo_full, source="github_push", dedup_key=f"branch:{repo_full}:{branch}",
            branch_name=branch, comment_body=f"Pushed `{sha}` to `{branch}`: {head_msg}", comment_visibility="internal",
        )
        return {"ok": ok, "event": ev, "branch": branch, "sha": sha}

    if ev == "release" and action in ("published", "released", "prereleased"):
        rel = payload.get("release") or {}
        tag = str(rel.get("tag_name") or "").strip()
        version = tag.lstrip("vV")
        prerelease = bool(rel.get("prerelease", False))
        channel = "beta" if ("b" in version.lower() or "beta" in version.lower()) else ("rc" if "rc" in version.lower() else ("beta" if prerelease else "stable"))
        ok = await async_forward_release_to_scrum(
            hass,
            config,
            repo_full_name=repo_full,
            version=version,
            channel=channel,
            tag=tag,
            release_url=str(rel.get("html_url") or ""),
            prerelease=prerelease,
        )
        return {"ok": ok, "event": ev, "action": action, "version": version, "channel": channel}

    return {"ok": True, "ignored": f"unhandled:{ev}:{action}"}
