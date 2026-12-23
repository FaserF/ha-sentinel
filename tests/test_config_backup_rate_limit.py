"""Regression tests for ConfigBackupManager rate-limit cooldown and digest skip."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.ha_sentinel.config_backup_git import compute_local_digest
from custom_components.ha_sentinel.config_backup_manager import ConfigBackupManager
from custom_components.ha_sentinel.const import (
    AUTH_DEVICE_FLOW,
    CONF_BACKUP_AUTH_SOURCE,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_REPO,
)
from custom_components.ha_sentinel.github_client_cache import GitHubRateLimitError
from custom_components.ha_sentinel.profiles.config_backup import PROFILE_CONFIG_BACKUP
from custom_components.ha_sentinel.redactor import PrivacyRedactor


def _make_coord(store: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(
        active_profiles=[PROFILE_CONFIG_BACKUP],
        config={
            CONF_BACKUP_REPO: "FaserF/homeassistant",
            CONF_BACKUP_BRANCH: "main",
            CONF_BACKUP_AUTH_SOURCE: AUTH_DEVICE_FLOW,
        },
        auth=SimpleNamespace(accounts={}),
        redactor=PrivacyRedactor({}),
        store=store,
        github=MagicMock(),
    )


@pytest.mark.asyncio
async def test_rate_limit_sets_cooldown_and_skips_network(tmp_path: Path) -> None:
    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)
    store = SimpleNamespace(config_backup_state={}, dirty=False)
    mgr = ConfigBackupManager(hass, _make_coord(store))
    future_reset = datetime.now(UTC) + timedelta(minutes=30)

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(
            mgr,
            "_api_json",
            new=AsyncMock(
                side_effect=GitHubRateLimitError(
                    "GitHub API rate limited (403)", reset_at=future_reset
                )
            ),
        ) as mock_api,
    ):
        assert await mgr.async_check_remote_updates() == "rate_limited"
        assert mgr.rate_limit_reset_at is not None
        assert (
            store.config_backup_state["rate_limit_reset_at"] == mgr.rate_limit_reset_at
        )
        # Second poll skips network completely while cooldown is active
        assert await mgr.async_check_remote_updates() == "rate_limited"
        assert mock_api.await_count == 1


@pytest.mark.asyncio
async def test_sync_skips_auto_push_when_local_digest_unchanged(tmp_path: Path) -> None:
    (tmp_path / "configuration.yaml").write_text("homeassistant:\n", encoding="utf-8")
    hass = MagicMock()
    hass.config.config_dir = str(tmp_path)

    async def _exec(fn, *args):
        return fn(*args)

    hass.async_add_executor_job = AsyncMock(side_effect=_exec)
    digest = compute_local_digest({"configuration.yaml": b"homeassistant:\n"})
    store = SimpleNamespace(
        config_backup_state={
            "last_synced_sha": "same_sha",
            "last_local_digest": digest,
        },
        dirty=False,
    )
    mgr = ConfigBackupManager(hass, _make_coord(store))
    mgr.load_persisted_state()

    with (
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_backup_token",
            new=AsyncMock(return_value=("tok", "device_flow:FaserF")),
        ),
        patch(
            "custom_components.ha_sentinel.config_backup_manager.async_get_clientsession",
            return_value=MagicMock(),
        ),
        patch.object(
            mgr, "_api_json", new=AsyncMock(return_value=(304, None, "etag1"))
        ),
        patch.object(mgr, "async_backup_config", new=AsyncMock()) as mock_push,
    ):
        assert await mgr.async_sync_bidirectional() == "synced"
        mock_push.assert_not_awaited()
