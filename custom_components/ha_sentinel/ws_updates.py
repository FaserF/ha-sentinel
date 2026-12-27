"""WebSocket API commands for HA Sentinel Autonomous Update Manager & Rclone Backup Synergy."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import callback

from .const import (
    CONF_DEP_PRS_ENABLED,
    CONF_DEP_PRS_MERGE_METHOD,
    CONF_DEP_PRS_POLL_HOURS,
    CONF_DEP_PRS_REPOS,
    CONF_RCLONE_OFFLOAD_ENABLED,
    CONF_RCLONE_OFFLOAD_MODE,
    CONF_UPDATE_CATEGORY_POLICIES,
    CONF_UPDATE_ENTITY_OVERRIDES,
    CONF_UPDATE_MANAGER_DRY_RUN,
    CONF_UPDATE_MANAGER_ENABLED,
    CONF_UPDATE_MANAGER_PAUSED,
    CONF_UPDATE_MANAGER_PRESET,
    DOMAIN,
)

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant


def _get_entry_and_coord(hass: HomeAssistant) -> tuple[Any, Any] | None:
    for entry in hass.config_entries.async_entries(DOMAIN):
        coord = getattr(entry, "runtime_data", None)
        if coord is not None and getattr(coord, "update_manager", None) is not None:
            return entry, coord
    return None


@callback
def async_register_update_ws(hass: HomeAssistant) -> None:
    """Register update-manager WebSocket commands."""
    for cmd in (
        ws_updates_snapshot,
        ws_updates_evaluate,
        ws_updates_set_config,
        ws_updates_set_override,
        ws_updates_set_category_policy,
        ws_updates_approve,
        ws_updates_defer,
        ws_updates_skip,
        ws_updates_unquarantine,
        ws_updates_offload_backups,
        ws_dependency_prs_snapshot,
        ws_dependency_prs_set_config,
        ws_dependency_prs_refresh,
    ):
        websocket_api.async_register_command(hass, cmd)


@websocket_api.websocket_command({"type": "ha_sentinel/updates_snapshot"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_snapshot(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.update_manager.async_evaluate_all(execute=False)
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command({"type": "ha_sentinel/updates_evaluate", vol.Optional("execute", default=True): bool})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_evaluate(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    res = await coord.update_manager.async_evaluate_all(execute=bool(msg["execute"]))
    conn.send_result(msg["id"], {"result": res, "snapshot": coord.update_manager.snapshot()})


@websocket_api.websocket_command(
    {
        "type": "ha_sentinel/updates_set_config",
        vol.Optional("enabled"): bool,
        vol.Optional("paused"): bool,
        vol.Optional("dry_run"): bool,
        vol.Optional("preset"): str,
        vol.Optional("rclone_offload_enabled"): bool,
        vol.Optional("rclone_offload_mode"): str,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_set_config(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, coord = found
    opts = dict(entry.options)
    mapping = {
        "enabled": CONF_UPDATE_MANAGER_ENABLED,
        "paused": CONF_UPDATE_MANAGER_PAUSED,
        "dry_run": CONF_UPDATE_MANAGER_DRY_RUN,
        "preset": CONF_UPDATE_MANAGER_PRESET,
        "rclone_offload_enabled": CONF_RCLONE_OFFLOAD_ENABLED,
        "rclone_offload_mode": CONF_RCLONE_OFFLOAD_MODE,
    }
    for k, conf_k in mapping.items():
        if k in msg:
            opts[conf_k] = msg[k]
    hass.config_entries.async_update_entry(entry, options=opts)
    coord.config.update(opts)
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command(
    {
        "type": "ha_sentinel/updates_set_override",
        vol.Required("entity_id"): str,
        vol.Optional("action"): str,
        vol.Optional("window"): str,
        vol.Optional("clear", default=False): bool,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_set_override(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, coord = found
    opts = dict(entry.options)
    overrides = dict(opts.get(CONF_UPDATE_ENTITY_OVERRIDES) or {})
    eid = str(msg["entity_id"])
    if msg.get("clear"):
        overrides.pop(eid, None)
    else:
        entry_ov = dict(overrides.get(eid) or {})
        if msg.get("action"):
            entry_ov["action"] = str(msg["action"])
        if msg.get("window"):
            entry_ov["window"] = str(msg["window"])
        overrides[eid] = entry_ov
    opts[CONF_UPDATE_ENTITY_OVERRIDES] = overrides
    hass.config_entries.async_update_entry(entry, options=opts)
    coord.config[CONF_UPDATE_ENTITY_OVERRIDES] = overrides
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command(
    {
        "type": "ha_sentinel/updates_set_category_policy",
        vol.Required("category"): str,
        vol.Required("severity"): str,
        vol.Required("action"): str,
        vol.Required("window"): str,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_set_category_policy(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, coord = found
    opts = dict(entry.options)
    cats = dict(opts.get(CONF_UPDATE_CATEGORY_POLICIES) or {})
    cat_cfg = dict(cats.get(msg["category"]) or {})
    cat_cfg[str(msg["severity"])] = {"action": str(msg["action"]), "window": str(msg["window"])}
    cats[str(msg["category"])] = cat_cfg
    opts[CONF_UPDATE_CATEGORY_POLICIES] = cats
    hass.config_entries.async_update_entry(entry, options=opts)
    coord.config[CONF_UPDATE_CATEGORY_POLICIES] = cats
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command({"type": "ha_sentinel/updates_approve", vol.Required("entity_id"): str, vol.Optional("dry_run", default=False): bool})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_approve(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    res = await coord.update_manager.async_approve_update(str(msg["entity_id"]), dry_run=bool(msg["dry_run"]))
    conn.send_result(msg["id"], {"result": res, "snapshot": coord.update_manager.snapshot()})


@websocket_api.websocket_command({"type": "ha_sentinel/updates_defer", vol.Required("entity_id"): str, vol.Optional("hours", default=24): int})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_defer(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.update_manager.async_defer_update(str(msg["entity_id"]), hours=int(msg["hours"]))
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command({"type": "ha_sentinel/updates_skip", vol.Required("entity_id"): str, vol.Required("version"): str})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_skip(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.update_manager.async_skip_version(str(msg["entity_id"]), str(msg["version"]))
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command({"type": "ha_sentinel/updates_unquarantine", vol.Required("entity_id"): str})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_unquarantine(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    await coord.update_manager.async_unquarantine(str(msg["entity_id"]))
    conn.send_result(msg["id"], coord.update_manager.snapshot())


@websocket_api.websocket_command({"type": "ha_sentinel/updates_offload_backups"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_updates_offload_backups(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    res = await coord.update_manager.async_offload_all_backups()
    conn.send_result(msg["id"], {"result": res, "snapshot": coord.update_manager.snapshot()})


@websocket_api.websocket_command({"type": "ha_sentinel/dependency_prs_snapshot"})
@websocket_api.require_admin
@websocket_api.async_response
async def ws_dependency_prs_snapshot(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    conn.send_result(msg["id"], coord.dependency_prs.snapshot())


@websocket_api.websocket_command(
    {
        "type": "ha_sentinel/dependency_prs_set_config",
        vol.Optional("enabled"): bool,
        vol.Optional("repos"): list,
        vol.Optional("poll_hours"): vol.All(vol.Coerce(int), vol.Range(min=1, max=168)),
        vol.Optional("merge_method"): vol.In(("squash", "merge", "rebase")),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_dependency_prs_set_config(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    entry, coord = found
    opts = dict(entry.options)
    mapping = {
        "enabled": CONF_DEP_PRS_ENABLED,
        "repos": CONF_DEP_PRS_REPOS,
        "poll_hours": CONF_DEP_PRS_POLL_HOURS,
        "merge_method": CONF_DEP_PRS_MERGE_METHOD,
    }
    for k, conf_k in mapping.items():
        if k in msg:
            opts[conf_k] = msg[k]
    hass.config_entries.async_update_entry(entry, options=opts)
    coord.config.update(opts)
    coord.dependency_prs.reconfigure()
    conn.send_result(msg["id"], coord.dependency_prs.snapshot())


@websocket_api.websocket_command(
    {
        "type": "ha_sentinel/dependency_prs_refresh",
        vol.Optional("force", default=True): bool,
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_dependency_prs_refresh(hass: HomeAssistant, conn: websocket_api.ActiveConnection, msg: dict[str, Any]) -> None:
    found = _get_entry_and_coord(hass)
    if found is None:
        conn.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    snap = await coord.dependency_prs.async_refresh(force=bool(msg["force"]))
    conn.send_result(msg["id"], snap)
