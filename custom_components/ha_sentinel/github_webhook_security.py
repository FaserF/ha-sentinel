"""GitHub Security Alert webhook router for HA Sentinel -> AGY Scrum Board."""

from __future__ import annotations

from typing import Any

from homeassistant.components import persistent_notification
from homeassistant.core import HomeAssistant

from .const import SECURITY_ALERT_BUS_EVENT, SENTINEL_WEBHOOK_MANAGER_KEY
from .scrum_bridge import async_forward_to_agy_scrum

_MAX_TRACKED_SECURITY_ALERTS = 100


async def async_emit_unified_security_alert(
    hass: HomeAssistant,
    *,
    provider: str,
    alert_type: str,
    repo_full_name: str,
    alert_id: str,
    action: str,
    severity: str,
    priority: str,
    status: str,
    title: str,
    url: str = "",
    summary: str = "",
) -> None:
    """Emit unified HA bus event, update telemetry ring buffer, and manage critical alerts."""
    event_data = {
        "provider": str(provider),
        "alert_type": str(alert_type),
        "repo": str(repo_full_name),
        "alert_id": str(alert_id),
        "action": str(action),
        "severity": str(severity),
        "priority": str(priority),
        "status": str(status),
        "title": str(title)[:200],
        "url": str(url),
        "summary": str(summary)[:500],
    }
    bus = getattr(hass, "bus", None)
    if bus is not None and hasattr(bus, "async_fire"):
        bus.async_fire(SECURITY_ALERT_BUS_EVENT, event_data)

    key = f"{provider}:{alert_type}:{repo_full_name}:{alert_id}"
    data_map = getattr(hass, "data", None)
    mgr = data_map.get(SENTINEL_WEBHOOK_MANAGER_KEY) if isinstance(data_map, dict) else None
    if mgr is not None and isinstance(getattr(mgr, "security_alerts", None), dict):
        store: dict[str, dict[str, Any]] = mgr.security_alerts
        store.pop(key, None)
        store[key] = event_data
        while len(store) > _MAX_TRACKED_SECURITY_ALERTS:
            oldest = next(iter(store))
            store.pop(oldest, None)

    safe_repo = "".join(c if c.isalnum() else "_" for c in str(repo_full_name or "ws"))
    notif_id = f"ha_sentinel_sec_{provider}_{alert_type}_{safe_repo}_{alert_id}"[:120]
    try:
        if status == "done":
            persistent_notification.async_dismiss(hass, notif_id)
        elif severity == "critical":
            msg = f"{summary or title}"
            if url:
                msg += f"\n\n[Open alert]({url})"
            persistent_notification.async_create(hass, msg, title=title[:120], notification_id=notif_id)
    except Exception:  # noqa: BLE001
        return

SECURITY_ALERT_EVENTS: frozenset[str] = frozenset(
    {"dependabot_alert", "code_scanning_alert", "secret_scanning_alert"}
)

_DEPENDABOT_OPEN = frozenset({"created", "reopened", "reintroduced", "auto_reopened"})
_DEPENDABOT_CLOSED = frozenset({"fixed", "dismissed", "auto_dismissed"})
_CODEQL_OPEN = frozenset({"created", "reopened", "reopened_by_user", "appeared_in_branch"})
_CODEQL_CLOSED = frozenset({"fixed", "closed_by_user"})
_SECRET_OPEN = frozenset({"created", "reopened"})
_SECRET_CLOSED = frozenset({"resolved"})


def _map_security_severity(raw: str) -> tuple[str, str, str, bool]:
    """Map alert severity to (normalized_severity, priority, status, auto_plan)."""
    sev = str(raw or "medium").strip().lower()
    if sev == "critical":
        return "critical", "P0", "planned", True
    if sev in ("high", "error"):
        return "high", "P1", "planned", True
    if sev in ("low", "note"):
        return "low", "P3", "backlog", False
    return "medium", "P2", "backlog", False


async def _handle_dependabot(
    hass: HomeAssistant, repo_full: str, action: str, alert: dict[str, Any]
) -> dict[str, Any]:
    num = alert.get("number")
    if num is None or action not in (_DEPENDABOT_OPEN | _DEPENDABOT_CLOSED):
        return {"ok": True, "ignored": f"unhandled:dependabot_alert:{action}"}
    advisory = alert.get("security_advisory") or {}
    dep = alert.get("dependency") or {}
    pkg = (dep.get("package") or {}) if isinstance(dep, dict) else {}
    vuln = alert.get("security_vulnerability") or {}
    patched = ((vuln.get("first_patched_version") or {}).get("identifier")) if isinstance(vuln, dict) else None
    pkg_name = str(pkg.get("name") or "dependency")
    manifest = str(dep.get("manifest_path") or "")
    html_url = str(alert.get("html_url") or "")
    dedup_key = f"gh-alert:{repo_full}:dependabot:{num}"

    if action in _DEPENDABOT_CLOSED:
        reason = str(alert.get("dismissed_reason") or "").strip()
        note = str(alert.get("dismissed_comment") or "").strip()
        cmt = f"Dependabot alert #{num} {action}."
        if reason:
            cmt += f" Reason: `{reason}`."
        if note:
            cmt += f" Note: {note[:600]}"
        ok = await async_forward_to_agy_scrum(
            hass,
            title=f"Dependabot #{num} ({pkg_name})",
            body=cmt,
            repo_full_name=repo_full,
            source="github_dependabot_alert",
            dedup_key=dedup_key,
            issue_url=html_url,
            status="done",
            comment_body=cmt,
            comment_visibility="internal",
            auto_plan=False,
        )
        await async_emit_unified_security_alert(
            hass,
            provider="github",
            alert_type="dependabot",
            repo_full_name=repo_full,
            alert_id=str(num),
            action=action,
            severity=str(advisory.get("severity") or "medium").lower(),
            priority="P2",
            status="done",
            title=f"Dependabot #{num} ({pkg_name})",
            url=html_url,
            summary=cmt,
        )
        return {"ok": ok, "event": "dependabot_alert", "action": action, "status": "done"}

    norm_sev, prio, status, auto_plan = _map_security_severity(str(advisory.get("severity") or "medium"))
    ghsa = str(advisory.get("ghsa_id") or "")
    cve = str(advisory.get("cve_id") or "")
    summary = str(advisory.get("summary") or f"Vulnerability in {pkg_name}")
    title = f"[Dependabot {norm_sev.upper()}] {pkg_name}: {summary}"[:200]
    details = [
        f"Alert: {html_url}" if html_url else f"Alert #{num}",
        f"Package: `{pkg_name}` ({pkg.get('ecosystem') or 'unknown'}) in `{manifest}`",
        f"Severity: `{norm_sev}` | Priority: `{prio}` | GHSA: `{ghsa}` | CVE: `{cve or 'n/a'}`",
        f"Vulnerable range: `{vuln.get('vulnerable_version_range') or 'unknown'}`",
        f"First patched version: `{patched or 'none yet'}`",
        "",
        "Autonomy contract: fix on feature branch + PR (`branch_pr`), run tests/lint, reference the alert URL.",
        "Auto-dismiss ONLY if no upstream patch exists and affected API usage is verified absent.",
    ]
    body = "\n".join(details)
    ok = await async_forward_to_agy_scrum(
        hass,
        title=title,
        body=body,
        repo_full_name=repo_full,
        severity=norm_sev,
        priority=prio,
        source="github_dependabot_alert",
        dedup_key=dedup_key,
        issue_url=html_url,
        status=status,
        comment_body=f"Alert `{action}` details:\n{body[:1200]}",
        comment_visibility="internal",
        auto_plan=auto_plan,
    )
    await async_emit_unified_security_alert(
        hass,
        provider="github",
        alert_type="dependabot",
        repo_full_name=repo_full,
        alert_id=str(num),
        action=action,
        severity=norm_sev,
        priority=prio,
        status=status,
        title=title,
        url=html_url,
        summary=f"{pkg_name} in {manifest}: {summary}",
    )
    return {
        "ok": ok,
        "event": "dependabot_alert",
        "action": action,
        "priority": prio,
        "status": status,
        "auto_plan": auto_plan,
    }


async def _handle_code_scanning(
    hass: HomeAssistant, repo_full: str, action: str, alert: dict[str, Any]
) -> dict[str, Any]:
    num = alert.get("number")
    if num is None or action not in (_CODEQL_OPEN | _CODEQL_CLOSED):
        return {"ok": True, "ignored": f"unhandled:code_scanning_alert:{action}"}
    rule = alert.get("rule") or {}
    inst = alert.get("most_recent_instance") or {}
    loc = (inst.get("location") or {}) if isinstance(inst, dict) else {}
    msg = ((inst.get("message") or {}).get("text")) if isinstance(inst, dict) else ""
    tool = str((alert.get("tool") or {}).get("name") or "CodeQL")
    rule_id = str(rule.get("id") or "code-scanning")
    html_url = str(alert.get("html_url") or "")
    dedup_key = f"gh-alert:{repo_full}:codeql:{num}"

    if action in _CODEQL_CLOSED:
        reason = str(alert.get("dismissed_reason") or "").strip()
        note = str(alert.get("dismissed_comment") or "").strip()
        cmt = f"{tool} alert #{num} (`{rule_id}`) {action}."
        if reason:
            cmt += f" Reason: `{reason}`."
        if note:
            cmt += f" Note: {note[:600]}"
        ok = await async_forward_to_agy_scrum(
            hass,
            title=f"[{tool}] {rule_id} #{num}",
            body=cmt,
            repo_full_name=repo_full,
            source="github_code_scanning_alert",
            dedup_key=dedup_key,
            issue_url=html_url,
            status="done",
            comment_body=cmt,
            comment_visibility="internal",
            auto_plan=False,
        )
        await async_emit_unified_security_alert(
            hass,
            provider="github",
            alert_type="code_scanning",
            repo_full_name=repo_full,
            alert_id=str(num),
            action=action,
            severity=str(rule.get("security_severity_level") or "medium").lower(),
            priority="P2",
            status="done",
            title=f"[{tool}] {rule_id} #{num}",
            url=html_url,
            summary=cmt,
        )
        return {"ok": ok, "event": "code_scanning_alert", "action": action, "status": "done"}

    raw_sev = str(rule.get("security_severity_level") or rule.get("severity") or "medium")
    norm_sev, prio, status, auto_plan = _map_security_severity(raw_sev)
    path_line = f"{loc.get('path') or ''}:{loc.get('start_line') or ''}".strip(":")
    title = f"[{tool} {norm_sev.upper()}] {rule_id} ({path_line or repo_full})"[:200]
    details = [
        f"Alert: {html_url}" if html_url else f"Alert #{num}",
        f"Tool: `{tool}` | Rule: `{rule_id}` | Severity: `{norm_sev}` | Priority: `{prio}`",
        f"Location: `{path_line or 'unknown'}`",
        f"Description: {str(rule.get('description') or '').strip()}",
        f"Message: {str(msg or '').strip()[:500]}",
        "",
        "Autonomy contract: fix root cause on feature branch + PR (`branch_pr`), run lint/tests, reference alert URL.",
    ]
    body = "\n".join(details)
    ok = await async_forward_to_agy_scrum(
        hass,
        title=title,
        body=body,
        repo_full_name=repo_full,
        severity=norm_sev,
        priority=prio,
        source="github_code_scanning_alert",
        dedup_key=dedup_key,
        issue_url=html_url,
        status=status,
        comment_body=f"Alert `{action}` details:\n{body[:1200]}",
        comment_visibility="internal",
        auto_plan=auto_plan,
    )
    await async_emit_unified_security_alert(
        hass,
        provider="github",
        alert_type="code_scanning",
        repo_full_name=repo_full,
        alert_id=str(num),
        action=action,
        severity=norm_sev,
        priority=prio,
        status=status,
        title=title,
        url=html_url,
        summary=f"{tool} {rule_id} at {path_line or repo_full}",
    )
    return {
        "ok": ok,
        "event": "code_scanning_alert",
        "action": action,
        "priority": prio,
        "status": status,
        "auto_plan": auto_plan,
    }


async def _handle_secret_scanning(
    hass: HomeAssistant, repo_full: str, action: str, alert: dict[str, Any]
) -> dict[str, Any]:
    num = alert.get("number")
    if num is None or action not in (_SECRET_OPEN | _SECRET_CLOSED):
        return {"ok": True, "ignored": f"unhandled:secret_scanning_alert:{action}"}
    secret_type = str(alert.get("secret_type") or "secret")
    display_name = str(alert.get("secret_type_display_name") or secret_type)
    html_url = str(alert.get("html_url") or "")
    dedup_key = f"gh-alert:{repo_full}:secret:{num}"

    if action in _SECRET_CLOSED:
        resolution = str(alert.get("resolution") or "").strip()
        note = str(alert.get("resolution_comment") or "").strip()
        cmt = f"Secret scanning alert #{num} (`{secret_type}`) {action}."
        if resolution:
            cmt += f" Resolution: `{resolution}`."
        if note:
            cmt += f" Note: {note[:600]}"
        ok = await async_forward_to_agy_scrum(
            hass,
            title=f"[Secret] {display_name} #{num}",
            body=cmt,
            repo_full_name=repo_full,
            source="github_secret_scanning_alert",
            dedup_key=dedup_key,
            issue_url=html_url,
            status="done",
            comment_body=cmt,
            comment_visibility="internal",
            auto_plan=False,
        )
        await async_emit_unified_security_alert(
            hass,
            provider="github",
            alert_type="secret_scanning",
            repo_full_name=repo_full,
            alert_id=str(num),
            action=action,
            severity="critical",
            priority="P0",
            status="done",
            title=f"[Secret] {display_name} #{num}",
            url=html_url,
            summary=cmt,
        )
        return {"ok": ok, "event": "secret_scanning_alert", "action": action, "status": "done"}

    # STRICT SECURITY GUARD: NEVER read, copy, log, or forward `alert.secret`.
    title = f"[SECRET CRITICAL] {display_name} leaked in {repo_full} (#{num})"[:200]
    details = [
        f"Alert: {html_url}" if html_url else f"Alert #{num}",
        f"Secret type: `{secret_type}` ({display_name}) | Severity: `critical` | Priority: `P0`",
        "",
        "Remediation steps (NEVER print or commit the raw secret):",
        "1. Revoke/rotate the exposed credential immediately.",
        "2. Scrub the secret reference from code/config and git history if required.",
        "3. Open a remediation PR (`branch_pr`) referencing the alert URL and run checks.",
    ]
    body = "\n".join(details)
    ok = await async_forward_to_agy_scrum(
        hass,
        title=title,
        body=body,
        repo_full_name=repo_full,
        severity="critical",
        priority="P0",
        source="github_secret_scanning_alert",
        dedup_key=dedup_key,
        issue_url=html_url,
        status="planned",
        comment_body=f"Secret alert `{action}` metadata (raw secret omitted):\n{body[:1200]}",
        comment_visibility="internal",
        auto_plan=True,
    )
    await async_emit_unified_security_alert(
        hass,
        provider="github",
        alert_type="secret_scanning",
        repo_full_name=repo_full,
        alert_id=str(num),
        action=action,
        severity="critical",
        priority="P0",
        status="planned",
        title=title,
        url=html_url,
        summary=f"{display_name} secret leaked in {repo_full}",
    )
    return {
        "ok": ok,
        "event": "secret_scanning_alert",
        "action": action,
        "priority": "P0",
        "status": "planned",
        "auto_plan": True,
    }


async def process_github_security_alert_event(
    hass: HomeAssistant,
    event_name: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Dispatch a verified GitHub security alert webhook event to AGY Scrum Board."""
    repo_obj = payload.get("repository") if isinstance(payload.get("repository"), dict) else {}
    repo_full = str(repo_obj.get("full_name") or "").strip()
    action = str(payload.get("action") or "").strip().lower()
    alert = payload.get("alert") if isinstance(payload.get("alert"), dict) else {}
    ev = str(event_name or "").strip().lower()
    if ev == "dependabot_alert":
        return await _handle_dependabot(hass, repo_full, action, alert)
    if ev == "code_scanning_alert":
        return await _handle_code_scanning(hass, repo_full, action, alert)
    if ev == "secret_scanning_alert":
        return await _handle_secret_scanning(hass, repo_full, action, alert)
    return {"ok": True, "ignored": f"unhandled:{ev}:{action}"}
