"""Tests for HA Sentinel frontend, WebSocket API, and guarded LLM API."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from custom_components.ha_sentinel import llm_api, ws_api
from custom_components.ha_sentinel.frontend import (
    dashboard_bundle,
    panel,
    static_files,
)


async def test_static_files_noop_when_missing(hass, tmp_path: Path) -> None:
    """Static files setup safely no-ops if static directory is absent."""
    hass.data.pop(static_files.DATA_STATIC_SERVED, None)
    with patch.object(static_files, "STATIC_PATH", tmp_path / "missing"):
        await static_files.async_setup_static_files(hass)
    assert static_files.DATA_STATIC_SERVED not in hass.data


async def test_static_files_idempotent_across_reloads(hass, tmp_path: Path) -> None:
    """Static files path is only registered once per HA process."""
    hass.data.pop(static_files.DATA_STATIC_SERVED, None)
    tmp_path.mkdir(exist_ok=True)
    hass.http = MagicMock()
    hass.http.async_register_static_paths = AsyncMock()
    with patch.object(static_files, "STATIC_PATH", tmp_path):
        await static_files.async_setup_static_files(hass)
        await static_files.async_setup_static_files(hass)
    assert hass.http.async_register_static_paths.await_count == 1
    assert hass.data[static_files.DATA_STATIC_SERVED] is True


async def test_panel_and_bundle_lifecycle(hass, tmp_path: Path) -> None:
    """Panel and dashboard bundle register when built and clean up on unload."""
    (tmp_path / "panel").mkdir(parents=True)
    (tmp_path / "panel" / panel.PANEL_ENTRY).write_text(
        "console.log(1)", encoding="utf-8"
    )
    (tmp_path / "dashboard").mkdir(parents=True)
    (tmp_path / "dashboard" / "ha-sentinel.js").write_text(
        "console.log(2)", encoding="utf-8"
    )

    with (
        patch.object(static_files, "STATIC_PATH", tmp_path),
        patch.object(
            panel.panel_custom, "async_register_panel", AsyncMock()
        ) as reg_panel,
        patch.object(panel.frontend, "async_remove_panel") as rm_panel,
        patch.object(dashboard_bundle, "add_extra_js_url") as add_js,
        patch.object(dashboard_bundle, "remove_extra_js_url") as rm_js,
    ):
        unload_panel = await panel.async_setup_panel(hass, show_in_sidebar=True)
        unload_bundle = await dashboard_bundle.async_setup_dashboard_bundle(hass)
        assert reg_panel.await_count == 1
        assert add_js.call_count == 1
        unload_panel()
        unload_bundle()
        assert rm_panel.call_count == 1
        assert rm_js.call_count == 1


async def test_llm_api_gracefully_skips_when_unsupported(hass) -> None:
    """LLM API returns None cleanly on older HA without ToolResult/admin API."""
    entry = MagicMock()
    with patch.object(llm_api, "TOOLS_SUPPORTED", False):
        assert await llm_api.async_setup_llm_api(hass, entry) is None


async def test_ws_api_registration_idempotent(hass) -> None:
    """WS commands register once per HA process."""
    hass.data.pop(ws_api.DATA_WS_REGISTERED, None)
    with patch.object(ws_api.websocket_api, "async_register_command") as reg:
        ws_api.async_setup_ws_api(hass)
        ws_api.async_setup_ws_api(hass)
    assert reg.call_count == 16
