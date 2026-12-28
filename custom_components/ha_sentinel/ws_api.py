"""WebSocket API for the HA Sentinel embedded panel and dashboard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import callback
from homeassistant.util.hass_dict import HassKey

from .const import (
    CONF_DRY_RUN,
    CONF_MIN_SEVERITY,
    CONF_OWNER_FILTER_MODE,
    CONF_REQUIRE_APPROVAL,
    CONF_SECURITY_SCAN_ENABLED,
    CONF_STRICT_ENTROPY_GUARD,
    DOMAIN,
    OWNER_FILTER_CUSTOM,
    OWNER_FILTER_MANUAL,
    OWNER_FILTER_OFFICIAL_AND_SELF,
    OWNER_FILTER_SELF,
)
from .ecosystem import build_ecosystem_pairs
from .github_proxy import async_register_github_proxy_ws
from .manual_reporter import (
    async_build_manual_preview,
    async_get_target_forms,
    async_submit_manual_issue,
)
from .ws_issues import async_register_issue_ws
from .ws_updates import async_register_update_ws

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

    from .coordinator import HaSentinelCoordinator

DATA_WS_REGISTERED: HassKey[bool] = HassKey(f"{DOMAIN}_ws_registered")


def _get_coordinator(
    hass: HomeAssistant,
) -> tuple[Any, HaSentinelCoordinator] | None:
    entries = hass.config_entries.async_entries(DOMAIN)
    for entry in entries:
        coord = getattr(entry, "runtime_data", None)
        if coord is not None:
            return entry, coord
    return None


@callback
def async_setup_ws_api(hass: HomeAssistant) -> None:
    """Register HA Sentinel WebSocket commands once per HA process."""
    if DATA_WS_REGISTERED in hass.data:
        return
    websocket_api.async_register_command(hass, ws_snapshot)
    websocket_api.async_register_command(hass, ws_scan_now)
    websocket_api.async_register_command(hass, ws_run_security_scan)
    websocket_api.async_register_command(hass, ws_approve_draft)
    websocket_api.async_register_command(hass, ws_dismiss_draft)
    websocket_api.async_register_command(hass, ws_clear_cooldowns)
    websocket_api.async_register_command(hass, ws_update_options)
    websocket_api.async_register_command(hass, ws_delete_learned_rule)
    websocket_api.async_register_command(hass, ws_reset_learning)
    websocket_api.async_register_command(hass, ws_get_issue_forms)
    websocket_api.async_register_command(hass, ws_preview_manual_issue)
    websocket_api.async_register_command(hass, ws_submit_manual_issue)
    async_register_issue_ws(hass)
    async_register_github_proxy_ws(hass)
    async_register_update_ws(hass)
    hass.data[DATA_WS_REGISTERED] = True


@websocket_api.websocket_command({"type": "ha_sentinel/snapshot"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_snapshot(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Return stats, pending drafts, security findings, profiles, and live options."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, coord = found
    stats = coord.stats
    opts = {**entry.data, **entry.options}
    drafts = [
        {
            "draft_id": d_id,
            "target_key": d.target_key,
            "repo": d.repo,
            "title": d.title,
            "severity": d.severity,
            "occurrences": d.occurrences,
            "first_seen": d.created_at,
            "last_seen": d.created_at,
            "body_preview": d.body[:1200],
        }
        for d_id, d in coord.pending_drafts.items()
    ]
    suppressed = (
        stats.duplicates_suppressed
        + stats.outdated_suppressed
        + stats.filtered_local
        + stats.rate_limited_suppressed
        + stats.leak_guard_blocks
    )
    webhook_mgr = hass.data.get("ha_sentinel_webhook_manager")
    wh_alerts = list(webhook_mgr.security_alerts.values())[-50:] if webhook_mgr is not None and hasattr(webhook_mgr, "security_alerts") else []
    connection.send_result(
        msg["id"],
        {
            "instance_id": coord.instance_id,
            "profiles": coord.active_profiles,
            "stats": {
                "scanned": stats.issues_created + suppressed + len(drafts),
                "submitted": stats.issues_created,
                "suppressed": suppressed,
                "pending_drafts": len(drafts),
                "security_findings": len(coord.security_analyzer.findings),
                "webhook_security_alerts_open": sum(1 for a in wh_alerts if a.get("status") != "done"),
                "analytics_reports": stats.analytics_reports_sent,
                "last_scan": stats.last_scan_at,
                "last_security_scan": stats.last_security_scan_at,
            },
            "drafts": drafts,
            "security_findings": [
                f.to_dict() for f in coord.security_analyzer.findings[:50]
            ],
            "webhook_security_alerts": wh_alerts,
            "classification_counts": dict(coord.store.classification_counts),
            "local_hints": list(coord.store.local_hints[-15:]),
            "ecosystem_pairs": build_ecosystem_pairs(coord.targets),
            "targets": sorted(
                [
                    {
                        "target_key": t.target_key,
                        "name": t.name,
                        "short_name": t.short_name,
                        "domain": t.identifier,
                        "kind": t.kind,
                        "repo": t.full_repo,
                        "version": t.version,
                        "channel": t.channel,
                        "enabled": t.enabled,
                    }
                    for t in coord.targets.values()
                    if t.full_repo
                ],
                key=lambda item: (str(item["name"]).lower(), str(item["repo"]).lower()),
            ),
            "learned_rules": [r.to_dict() for r in coord.learning.rules.values()],
            "tracked_issues": [
                t.to_dict() for t in coord.store.tracked_issues.values()
            ],
            "options": {
                "dry_run": bool(opts.get(CONF_DRY_RUN, False)),
                "require_approval": bool(opts.get(CONF_REQUIRE_APPROVAL, False)),
                "strict_entropy_guard": bool(opts.get(CONF_STRICT_ENTROPY_GUARD, True)),
                "security_scan_enabled": bool(
                    opts.get(CONF_SECURITY_SCAN_ENABLED, True)
                ),
                "min_severity": str(opts.get(CONF_MIN_SEVERITY, "ERROR")),
                "sidebar_panel": bool(opts.get("sidebar_panel", True)),
            },
        },
    )


@websocket_api.websocket_command({"type": "ha_sentinel/scan_now"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_scan_now(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Trigger an immediate log and discovery scan."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.async_scan_now()
    connection.send_result(msg["id"], {"ok": True})


@websocket_api.websocket_command({"type": "ha_sentinel/run_security_scan"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_run_security_scan(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Trigger an immediate dynamic security analysis scan."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    findings = await coord.async_run_security_scan(force=True)
    connection.send_result(msg["id"], {"ok": True, "findings": len(findings)})


_APPROVE_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/approve_draft",
    vol.Required("draft_id"): str,
}


@websocket_api.websocket_command(_APPROVE_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_approve_draft(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Approve and submit a pending draft."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    res = await coord.async_approve_draft(msg["draft_id"])
    connection.send_result(msg["id"], res)


_DISMISS_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/dismiss_draft",
    vol.Required("draft_id"): str,
}


@websocket_api.websocket_command(_DISMISS_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_dismiss_draft(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Dismiss a pending draft."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.async_dismiss_draft(msg["draft_id"])
    connection.send_result(msg["id"], {"ok": True})


_COOLDOWN_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/clear_cooldowns",
    vol.Optional("target_key"): str,
}


@websocket_api.websocket_command(_COOLDOWN_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_clear_cooldowns(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Clear submission cooldowns."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.async_clear_cooldowns(msg.get("target_key"))
    connection.send_result(msg["id"], {"ok": True})


_OPTIONS_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/update_options",
    vol.Required("options"): dict,
}


@websocket_api.websocket_command(_OPTIONS_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_update_options(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Persist live rule/panel option toggles without restart."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, _ = found
    allowed = {
        CONF_DRY_RUN,
        CONF_REQUIRE_APPROVAL,
        CONF_STRICT_ENTROPY_GUARD,
        CONF_SECURITY_SCAN_ENABLED,
        CONF_MIN_SEVERITY,
        CONF_OWNER_FILTER_MODE,
        "sidebar_panel",
    }
    valid_owner_modes = {
        OWNER_FILTER_OFFICIAL_AND_SELF,
        OWNER_FILTER_SELF,
        OWNER_FILTER_CUSTOM,
        OWNER_FILTER_MANUAL,
    }
    updates = {k: v for k, v in msg["options"].items() if k in allowed}
    if (
        CONF_OWNER_FILTER_MODE in updates
        and updates[CONF_OWNER_FILTER_MODE] not in valid_owner_modes
    ):
        connection.send_error(
            msg["id"],
            "invalid_owner_filter_mode",
            f"Unsupported owner_filter_mode: {updates[CONF_OWNER_FILTER_MODE]!r}",
        )
        return
    hass.config_entries.async_update_entry(entry, options={**entry.options, **updates})
    connection.send_result(msg["id"], {"ok": True, "updated": list(updates)})


_DELETE_RULE_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/delete_learned_rule",
    vol.Required("signature"): str,
}


@websocket_api.websocket_command(_DELETE_RULE_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_delete_learned_rule(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Delete a specific adaptive learned suppression rule."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    deleted = coord.learning.delete_rule(msg["signature"])
    if deleted:
        await coord.store.async_save()
    connection.send_result(msg["id"], {"ok": deleted})


@websocket_api.websocket_command({"type": "ha_sentinel/reset_learning"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_reset_learning(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Clear all adaptive learned rules."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    coord.learning.clear_all()
    await coord.store.async_save()
    connection.send_result(msg["id"], {"ok": True})


_GET_FORMS_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/get_issue_forms",
    vol.Required("target_key"): str,
}


@websocket_api.websocket_command(_GET_FORMS_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_get_issue_forms(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Fetch and parse modern YAML Issue Forms for a target repository."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        res = await async_get_target_forms(hass, coord, msg["target_key"])
    except ValueError as err:
        connection.send_error(msg["id"], "invalid_target", str(err))
        return
    connection.send_result(msg["id"], res)


_MANUAL_ISSUE_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/preview_manual_issue",
    vol.Required("target_key"): str,
    vol.Required("title"): str,
    vol.Optional("labels", default=[]): [str],
    vol.Optional("fields", default=[]): list,
    vol.Optional("values", default={}): dict,
    vol.Optional("include_diagnostics", default=True): bool,
    vol.Optional("include_environment", default=True): bool,
}


@websocket_api.websocket_command(_MANUAL_ISSUE_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_preview_manual_issue(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Render and leak-check a manual issue preview."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        res = await async_build_manual_preview(hass, coord, msg)
    except ValueError as err:
        connection.send_error(msg["id"], "validation_error", str(err))
        return
    connection.send_result(msg["id"], res)


_SUBMIT_MANUAL_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/submit_manual_issue",
    vol.Required("target_key"): str,
    vol.Required("title"): str,
    vol.Optional("target", default="github"): vol.In(["github", "scrum", "both"]),
    vol.Optional("labels", default=[]): [str],
    vol.Optional("fields", default=[]): list,
    vol.Optional("values", default={}): dict,
    vol.Optional("include_diagnostics", default=True): bool,
    vol.Optional("include_environment", default=True): bool,
}


@websocket_api.websocket_command(_SUBMIT_MANUAL_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_submit_manual_issue(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Submit a manually composed issue directly to GitHub."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        res = await async_submit_manual_issue(hass, coord, msg)
    except ValueError as err:
        connection.send_error(msg["id"], "submit_blocked", str(err))
        return
    except Exception as err:
        connection.send_error(msg["id"], "submit_failed", str(err))
        return
    connection.send_result(msg["id"], res)
