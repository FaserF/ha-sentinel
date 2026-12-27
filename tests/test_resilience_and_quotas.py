"""Tests for HA Sentinel retry outbox, flood breaker, deprecation threshold, and monorepo quotas."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, patch

from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ha_sentinel.const import (
    AUTH_PAT,
    CONF_AUTH_METHOD,
    CONF_DRY_RUN,
    CONF_GITHUB_TOKEN,
    CONF_GITHUB_USER,
    CONF_OWNER_FILTER_MODE,
    DOMAIN,
    OWNER_FILTER_SELF,
)
from custom_components.ha_sentinel.github_types import GitHubNetworkError
from custom_components.ha_sentinel.models import LogEvent
from custom_components.ha_sentinel.submission import async_flush_retry_queue

from .test_coordinator_and_entities import _setup_integration


async def test_retry_outbox_and_flood_breaker(
    hass,
    mock_custom_components,
    mock_supervisor_client,
) -> None:
    """Test fallback retry outbox on network failure + flush, and anti-flood breaker."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=DOMAIN,
        data={
            CONF_AUTH_METHOD: AUTH_PAT,
            CONF_GITHUB_TOKEN: "ghp_test",
            CONF_GITHUB_USER: "FaserF",
        },
        options={CONF_OWNER_FILTER_MODE: OWNER_FILTER_SELF, CONF_DRY_RUN: False},
    )
    entry.add_to_hass(hass)
    with (
        patch(
            "custom_components.ha_sentinel.discovery.async_get_custom_components",
            return_value=mock_custom_components,
        ),
        patch(
            "custom_components.ha_sentinel.auth.GitHubAuthManager.async_initialize",
            return_value=None,
        ),
        patch("custom_components.ha_sentinel.discovery.is_hassio", return_value=True),
        patch(
            "custom_components.ha_sentinel.discovery.get_supervisor_client",
            return_value=mock_supervisor_client,
        ),
        patch(
            "custom_components.ha_sentinel.coordinator_part1.is_hassio",
            return_value=False,
        ),
        patch(
            "custom_components.ha_sentinel.coordinator_part1.async_fetch_core_logs",
            return_value=[],
        ),
        patch(
            "custom_components.ha_sentinel.github_client.GitHubClient.async_get_repo_info",
            return_value={"has_issues": True, "archived": False, "disabled": False},
        ),
        patch(
            "custom_components.ha_sentinel.github_client.GitHubClient.async_get_latest_release",
            return_value="v2.5.7",
        ),
    ):
        await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()

    coord = entry.runtime_data
    coord.targets["integration:openwrt"].mode = "auto"
    coord.github.async_get_latest_release = AsyncMock(return_value="v2.5.7")
    coord.github.async_get_repo_issues = AsyncMock(return_value=([], False))
    coord.github.async_fetch_bug_templates = AsyncMock(return_value=[])
    coord.github.async_create_issue = AsyncMock(
        side_effect=GitHubNetworkError("Temporary DNS outage")
    )

    ev = LogEvent(
        target_key="integration:openwrt",
        kind="integration",
        logger_name="custom_components.openwrt",
        severity="ERROR",
        levelno=40,
        message="Transient failure should buffer",
        exception_type="RuntimeError",
    )
    assert await coord._async_process_event(ev) == "queued_retry"
    assert len(coord.store.retry_queue) == 1

    for item in coord.store.retry_queue.values():
        item.next_retry_at = (datetime.now(UTC) - timedelta(seconds=5)).isoformat()
    coord.github.async_create_issue = AsyncMock(
        return_value={
            "number": 200,
            "html_url": "https://github.com/FaserF/ha-openwrt/issues/200",
        }
    )
    await async_flush_retry_queue(coord)
    assert len(coord.store.retry_queue) == 0
    assert coord.stats.issues_created == 1

    for idx in range(5):
        tripped = coord.store.record_target_unique_event(
            "integration:openwrt", f"fp_{idx}"
        )
    assert tripped is True
    assert coord.store.is_target_flood_paused("integration:openwrt") is True
    await hass.config_entries.async_unload(entry.entry_id)


async def test_startup_deprecation_threshold_and_monorepo_rate_limit(
    hass,
    mock_custom_components,
    mock_supervisor_client,
) -> None:
    """Verify 1x deprecation threshold and per-target monorepo daily quotas."""
    entry = await _setup_integration(
        hass, mock_custom_components, mock_supervisor_client, dry_run=True
    )
    coord = entry.runtime_data
    coord.targets["integration:aegisbot"].min_severity = "WARNING"
    coord.targets["integration:aegisbot"].latest_version = "1.0.3"
    coord.github.async_get_latest_release = AsyncMock(return_value="1.0.3")
    coord.github.async_get_repo_issues = AsyncMock(return_value=([], False))
    coord.github.async_fetch_bug_templates = AsyncMock(return_value=[])

    normal_warn = LogEvent(
        target_key="integration:aegisbot",
        kind="integration",
        logger_name="custom_components.aegisbot.coordinator",
        severity="WARNING",
        levelno=logging.WARNING,
        message="Normal non-deprecation warning",
    )
    assert await coord._async_process_event(normal_warn) == "below_threshold"

    frame_dep = LogEvent(
        target_key="integration:aegisbot",
        kind="integration",
        logger_name="homeassistant.helpers.frame",
        severity="WARNING",
        levelno=logging.WARNING,
        message="Detected that custom integration 'aegisbot' calls deprecated via_device",
    )
    assert await coord._async_process_event(frame_dep) == "dry_run_draft"

    ce_dep = LogEvent(
        target_key="integration:aegisbot",
        kind="integration",
        logger_name="homeassistant.config_entries",
        severity="WARNING",
        levelno=logging.WARNING,
        message="Custom integration 'aegisbot' is using deprecated async_forward_entry_setup",
    )
    assert await coord._async_process_event(ce_dep) == "dry_run_draft"

    coord.targets["addon:edfe50eb_entramirror"].is_monorepo = True
    coord.targets["addon:605cee21_dbf"].is_monorepo = True
    for _ in range(2):
        coord.store.record_post_rate(
            "FaserF/hassio-addons", target_key="addon:edfe50eb_entramirror"
        )

    assert (
        coord.store.within_rate_limits(
            "FaserF/hassio-addons",
            target_key="addon:edfe50eb_entramirror",
            is_monorepo=True,
        )
        is False
    )
    assert (
        coord.store.within_rate_limits(
            "FaserF/hassio-addons",
            target_key="addon:605cee21_dbf",
            is_monorepo=True,
        )
        is True
    )
    for _ in range(2):
        coord.store.record_post_rate(
            "FaserF/ha-openwrt", target_key="integration:openwrt"
        )
    assert (
        coord.store.within_rate_limits(
            "FaserF/ha-openwrt",
            target_key="integration:openwrt",
            is_monorepo=False,
        )
        is False
    )
    await hass.config_entries.async_unload(entry.entry_id)
