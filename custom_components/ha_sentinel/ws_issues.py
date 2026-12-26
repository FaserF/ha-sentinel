"""WebSocket commands for the built-in HA Sentinel GitHub Issue Tracker."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import voluptuous as vol
from homeassistant.components import websocket_api
from homeassistant.core import callback

from .const import DOMAIN, LOGGER
from .issue_tracker import (
    async_attach_reaction_comment,
    async_get_issue_detail,
    async_list_target_issues,
    async_search_similar_open_issues,
)

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

    from .coordinator import HaSentinelCoordinator


def _get_coordinator(
    hass: HomeAssistant,
) -> tuple[Any, HaSentinelCoordinator] | None:
    for entry in hass.config_entries.async_entries(DOMAIN):
        coord = getattr(entry, "runtime_data", None)
        if coord is not None:
            return entry, coord
    return None


@callback
def async_register_issue_ws(hass: HomeAssistant) -> None:
    """Register issue tracker WebSocket commands."""
    websocket_api.async_register_command(hass, ws_list_repo_issues)
    websocket_api.async_register_command(hass, ws_get_issue_detail)
    websocket_api.async_register_command(hass, ws_attach_issue_reaction_comment)
    websocket_api.async_register_command(hass, ws_search_similar_issues)


_LIST_ISSUES_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/list_repo_issues",
    vol.Optional("target_key", default="__tracked__"): str,
    vol.Optional("state", default="open"): str,
    vol.Optional("search", default=""): str,
    vol.Optional("limit", default=30): int,
}


@websocket_api.websocket_command(_LIST_ISSUES_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_list_repo_issues(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """List ETag-cached repository or instance-tracked issues."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        issues = await async_list_target_issues(
            coord,
            target_key=msg.get("target_key"),
            state=msg.get("state", "open"),
            search=msg.get("search", ""),
            limit=int(msg.get("limit", 30)),
        )
    except ValueError as err:
        connection.send_error(msg["id"], "invalid_target", str(err))
        return
    except Exception as err:
        connection.send_error(msg["id"], "fetch_failed", str(err))
        return
    connection.send_result(msg["id"], {"issues": issues})


_DETAIL_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/get_issue_detail",
    vol.Required("target_key"): str,
    vol.Required("issue_number"): int,
}


@websocket_api.websocket_command(_DETAIL_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_get_issue_detail(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Fetch full details and recent comments for a single issue."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        detail = await async_get_issue_detail(
            coord,
            target_key=msg["target_key"],
            issue_number=int(msg["issue_number"]),
        )
    except ValueError as err:
        connection.send_error(msg["id"], "not_found", str(err))
        return
    except Exception as err:
        connection.send_error(msg["id"], "fetch_failed", str(err))
        return
    connection.send_result(msg["id"], detail)


_REACT_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/attach_issue_reaction_comment",
    vol.Required("target_key"): str,
    vol.Required("issue_number"): int,
    vol.Optional("note", default=""): str,
    vol.Optional("include_diagnostics", default=True): bool,
    vol.Optional("preview_only", default=False): bool,
}


@websocket_api.websocket_command(_REACT_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_attach_issue_reaction_comment(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Preview or post a redacted '+1 / Me Too' diagnostic comment."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        res = await async_attach_reaction_comment(
            hass,
            coord,
            target_key=msg["target_key"],
            issue_number=int(msg["issue_number"]),
            note=str(msg.get("note") or ""),
            include_diagnostics=bool(msg.get("include_diagnostics", True)),
            preview_only=bool(msg.get("preview_only", False)),
        )
    except ValueError as err:
        connection.send_error(msg["id"], "comment_blocked", str(err))
        return
    except Exception as err:
        connection.send_error(msg["id"], "comment_failed", str(err))
        return
    connection.send_result(msg["id"], res)


_SIMILAR_SCHEMA: dict[Any, Any] = {
    "type": "ha_sentinel/search_similar_issues",
    vol.Required("target_key"): str,
    vol.Required("query"): str,
    vol.Optional("limit", default=5): int,
}


@websocket_api.websocket_command(_SIMILAR_SCHEMA)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_search_similar_issues(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Search open issues matching title keywords for live duplicate hints."""
    found = _get_coordinator(hass)
    if found is None:
        connection.send_error(msg["id"], "not_ready", "HA Sentinel is not loaded")
        return
    _, coord = found
    try:
        matches = await async_search_similar_open_issues(
            coord,
            target_key=msg["target_key"],
            query=str(msg.get("query") or ""),
            limit=int(msg.get("limit", 5)),
        )
    except Exception as err:
        LOGGER.debug("Similar issues WS search failed: %s", err)
        matches = []
    connection.send_result(msg["id"], {"issues": matches})
