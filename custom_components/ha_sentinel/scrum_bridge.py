"""Opt-in bridge from HA Sentinel to AGY Headless Scrum & GitHub Projects v2."""

from __future__ import annotations

from typing import Any

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_AGY_SCRUM_AUTO_PLAN,
    CONF_AGY_SCRUM_ENABLED,
    CONF_GITHUB_PROJECT_ENABLED,
    CONF_GITHUB_PROJECT_NUMBER,
    CONF_GITHUB_PROJECT_OWNER,
    CONF_GITHUB_TOKEN,
    DEFAULT_AGY_SCRUM_AUTO_PLAN,
    DEFAULT_AGY_SCRUM_ENABLED,
    DEFAULT_GITHUB_PROJECT_ENABLED,
    GITHUB_GRAPHQL_URL,
    LOGGER,
)

AGY_DOMAIN = "agy_headless"
AGY_INTAKE_SERVICE = "intake_sentinel_scrum_task"
AGY_CREATE_SERVICE = "create_scrum_task"


def _is_scope_error(errors: Any) -> bool:
    txt = str(errors).lower()
    return any(tok in txt for tok in ("insufficient_scopes", "read:project", "project scope", "forbidden"))


def severity_to_priority(severity: str) -> str:
    """Map Sentinel severity strings to Scrum priorities."""
    low = str(severity or "error").strip().lower()
    if low in ("critical", "fatal"):
        return "P0"
    if low == "error":
        return "P1"
    if low == "warning":
        return "P2"
    return "P3"


async def async_forward_to_agy_scrum(
    hass: HomeAssistant,
    *,
    title: str,
    body: str,
    repo_full_name: str,
    severity: str = "error",
    priority: str = "",
    source: str = "sentinel",
    dedup_key: str = "",
    executor: str = "auto",
    skill_preset: str = "",
    issue_number: int | None = None,
    issue_url: str = "",
    pr_number: int | None = None,
    pr_url: str = "",
    branch_name: str = "",
    status: str = "",
    comment_body: str = "",
    comment_visibility: str = "external",
    auto_plan: bool = False,
) -> bool:
    """Forward a Sentinel or GitHub event to AGY Headless Scrum via HA service call.

    Prefers `agy_headless.intake_sentinel_scrum_task` and falls back cleanly to
    `agy_headless.create_scrum_task`. Never raises; returns False when absent.
    """
    services = getattr(hass, "services", None)
    if services is None:
        return False

    has_intake = bool(services.has_service(AGY_DOMAIN, AGY_INTAKE_SERVICE))
    has_create = bool(services.has_service(AGY_DOMAIN, AGY_CREATE_SERVICE))
    if not has_intake and not has_create:
        LOGGER.debug("agy_headless Scrum service unavailable; skipping forward")
        return False

    try:
        if has_intake:
            payload: dict[str, Any] = {
                "title": str(title)[:200],
                "body": str(body),
                "repo_full_name": str(repo_full_name),
                "severity": str(severity),
                "source": str(source),
                "dedup_key": str(dedup_key),
                "executor": str(executor or "auto"),
                "skill_preset": str(skill_preset),
                "status": str(status),
                "branch_name": str(branch_name),
                "issue_url": str(issue_url),
                "pr_url": str(pr_url),
                "comment_body": str(comment_body),
                "comment_visibility": comment_visibility if comment_visibility in ("internal", "external") else "external",
                "auto_plan": bool(auto_plan),
            }
            if issue_number is not None:
                payload["issue_number"] = int(issue_number)
            if priority:
                payload["priority"] = str(priority).upper()
            if pr_number is not None:
                payload["pr_number"] = int(pr_number)
            await services.async_call(AGY_DOMAIN, AGY_INTAKE_SERVICE, payload, blocking=False)
            return True

        fallback: dict[str, Any] = {
            "title": str(title)[:200],
            "prompt": str(body or title),
            "priority": str(priority).upper() if priority else severity_to_priority(severity),
            "status": status or ("planned" if auto_plan else "backlog"),
        }
        await services.async_call(AGY_DOMAIN, AGY_CREATE_SERVICE, fallback, blocking=False)
        return True
    except Exception as exc:  # noqa: BLE001
        LOGGER.warning("Failed forwarding event to agy_headless Scrum: %s", exc)
        return False


async def _graphql_post(
    session: aiohttp.ClientSession,
    token: str,
    query: str,
    variables: dict[str, Any],
) -> dict[str, Any] | None:
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}
    try:
        async with session.post(
            GITHUB_GRAPHQL_URL,
            json={"query": query, "variables": variables},
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            if resp.status in (401, 403):
                LOGGER.warning("GitHub Projects GraphQL HTTP %s (missing 'project' scope?)", resp.status)
                return None
            data = await resp.json()
            if not isinstance(data, dict):
                return None
            if data.get("errors"):
                if _is_scope_error(data["errors"]):
                    LOGGER.warning("GitHub token missing 'project' scope for Projects v2 sync")
                else:
                    LOGGER.debug("GitHub Projects GraphQL error: %s", data["errors"][0])
                return None
            return data
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
        LOGGER.debug("GitHub Projects GraphQL request failed: %s", exc)
        return None


async def async_enroll_issue_in_project(
    session: aiohttp.ClientSession,
    token: str,
    *,
    owner: str,
    project_number: int,
    issue_node_id: str,
) -> str | None:
    """Enroll a GitHub Issue/PR node_id into a Project v2; returns item ID or None."""
    if not token or not owner or not project_number or not issue_node_id:
        return None
    q = (
        "query($owner:String!,$num:Int!){"
        "user(login:$owner){projectV2(number:$num){id}}"
        "organization(login:$owner){projectV2(number:$num){id}}}"
    )
    res = await _graphql_post(session, token, q, {"owner": owner, "num": int(project_number)})
    if not res:
        return None
    data = res.get("data") or {}
    proj = ((data.get("user") or {}).get("projectV2")) or ((data.get("organization") or {}).get("projectV2"))
    project_id = str((proj or {}).get("id") or "")
    if not project_id:
        LOGGER.debug("GitHub Project v2 %s#%s not found", owner, project_number)
        return None
    mut = (
        "mutation($p:ID!,$c:ID!){addProjectV2ItemById(input:{projectId:$p,contentId:$c})"
        "{item{id}}}"
    )
    m_res = await _graphql_post(session, token, mut, {"p": project_id, "c": issue_node_id})
    if not m_res:
        return None
    item_id = str((((m_res.get("data") or {}).get("addProjectV2ItemById") or {}).get("item") or {}).get("id") or "")
    return item_id or None


async def async_sync_project_item_status(
    session: aiohttp.ClientSession,
    token: str,
    *,
    owner: str,
    project_number: int,
    item_id: str,
    status_name: str,
) -> bool:
    """Update a Project v2 item's Status single-select option via GraphQL."""
    if not token or not owner or not project_number or not item_id or not status_name:
        return False
    q = (
        "query($owner:String!,$num:Int!){"
        "user(login:$owner){projectV2(number:$num){id field(name:\"Status\"){... on ProjectV2SingleSelectField{id options{id name}}}}}"
        "organization(login:$owner){projectV2(number:$num){id field(name:\"Status\"){... on ProjectV2SingleSelectField{id options{id name}}}}}}"
    )
    res = await _graphql_post(session, token, q, {"owner": owner, "num": int(project_number)})
    if not res:
        return False
    data = res.get("data") or {}
    proj = ((data.get("user") or {}).get("projectV2")) or ((data.get("organization") or {}).get("projectV2"))
    if not proj:
        return False
    field = proj.get("field") or {}
    opt_id = next(
        (str(o["id"]) for o in (field.get("options") or []) if str(o.get("name") or "").lower() == status_name.lower()),
        "",
    )
    if not field.get("id") or not opt_id:
        return False
    mut = (
        "mutation($p:ID!,$i:ID!,$f:ID!,$v:String!){"
        "updateProjectV2ItemFieldValue(input:{projectId:$p,itemId:$i,fieldId:$f,value:{singleSelectOptionId:$v}})"
        "{projectV2Item{id}}}"
    )
    m_res = await _graphql_post(session, token, mut, {"p": proj["id"], "i": item_id, "f": field["id"], "v": opt_id})
    return bool(m_res)


async def async_post_issue_hooks(
    hass: HomeAssistant,
    config: dict[str, Any],
    *,
    title: str,
    body: str,
    repo_full_name: str,
    created: dict[str, Any],
    internal_only: bool = False,
    session: aiohttp.ClientSession | None = None,
) -> None:
    """Best-effort post-create hook: forward to AGY Scrum and enroll in Project v2."""
    issue_num = created.get("number")
    issue_url = str(created.get("html_url") or "")
    node_id = str(created.get("node_id") or "")
    if config.get(CONF_AGY_SCRUM_ENABLED, DEFAULT_AGY_SCRUM_ENABLED):
        await async_forward_to_agy_scrum(
            hass,
            title=title,
            body=body,
            repo_full_name=repo_full_name,
            severity="error",
            source="sentinel",
            dedup_key=f"gh:{repo_full_name}#{issue_num}" if (not internal_only and repo_full_name and issue_num) else str(created.get("dedup_key") or ""),
            issue_number=int(issue_num) if (not internal_only and issue_num) else None,
            issue_url="" if internal_only else issue_url,
            auto_plan=bool(config.get(CONF_AGY_SCRUM_AUTO_PLAN, DEFAULT_AGY_SCRUM_AUTO_PLAN)),
        )
    if internal_only or bool(created.get("internal_only")):
        return
    if config.get(CONF_GITHUB_PROJECT_ENABLED, DEFAULT_GITHUB_PROJECT_ENABLED) and node_id:
        owner = str(config.get(CONF_GITHUB_PROJECT_OWNER) or (repo_full_name.split("/")[0] if "/" in repo_full_name else ""))
        number = int(config.get(CONF_GITHUB_PROJECT_NUMBER) or 0)
        token = str(config.get(CONF_GITHUB_TOKEN) or "")
        if owner and number and token:
            client = session or async_get_clientsession(hass)
            await async_enroll_issue_in_project(client, token, owner=owner, project_number=number, issue_node_id=node_id)
