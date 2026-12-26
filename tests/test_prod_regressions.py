"""Regression tests for Wave 1 prod findings: Supervisor backoff, repairs, frontend guard, diagnostics."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from custom_components.ha_sentinel.const import DOMAIN
from custom_components.ha_sentinel.diagnostics import TO_REDACT
from custom_components.ha_sentinel.frontend.dashboard_bundle import (
    async_setup_dashboard_bundle,
)
from custom_components.ha_sentinel.repairs import async_create_fix_flow
from custom_components.ha_sentinel.self_update_base import (
    FaserFIntegrationSelfUpdateEntity,
)
from custom_components.ha_sentinel.supervisor_client import (
    async_list_addons_and_repos,
    format_exception,
    reset_supervisor_backoff,
)


def test_format_exception_never_empty() -> None:
    """Empty exception messages still produce a readable type name."""
    assert format_exception(TimeoutError()) == "TimeoutError"
    assert (
        format_exception(TimeoutError("Timeout connecting to Supervisor"))
        == "TimeoutError: Timeout connecting to Supervisor"
    )


async def test_supervisor_client_timeout_triggers_backoff_and_reset(
    hass: HomeAssistant,
) -> None:
    """Timeout connecting to Supervisor backs off repeated calls until reset."""
    sup = MagicMock()
    sup.store.repositories_list = AsyncMock(side_effect=TimeoutError())
    sup.addons.list = AsyncMock(return_value=[])

    res1 = await async_list_addons_and_repos(
        hass,
        timeout=1.0,
        backoff_seconds=60.0,
        is_hassio_fn=lambda _h: True,
        get_supervisor_fn=lambda _h: sup,
    )
    assert res1 is None
    assert sup.store.repositories_list.await_count == 1

    # Second call during backoff skips Supervisor completely.
    res2 = await async_list_addons_and_repos(
        hass,
        timeout=1.0,
        backoff_seconds=60.0,
        is_hassio_fn=lambda _h: True,
        get_supervisor_fn=lambda _h: sup,
    )
    assert res2 is None
    assert sup.store.repositories_list.await_count == 1

    # Reset clears backoff so a manual scan retries.
    reset_supervisor_backoff(hass)
    sup.store.repositories_list = AsyncMock(return_value=["repo"])
    sup.addons.list = AsyncMock(return_value=["addon"])
    res3 = await async_list_addons_and_repos(
        hass,
        timeout=1.0,
        backoff_seconds=60.0,
        is_hassio_fn=lambda _h: True,
        get_supervisor_fn=lambda _h: sup,
    )
    assert res3 == (["repo"], ["addon"])


async def test_config_pull_repair_keeps_issue_on_rollback(
    hass: HomeAssistant,
) -> None:
    """Failed/rolled-back config pull aborts repair without silently deleting the issue."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        "config_pull_available",
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key="config_pull_available",
        data={"kind": "config_pull_available", "full_sha": "deadbeef"},
    )
    coord = SimpleNamespace(
        config_backup=SimpleNamespace(
            async_pull_config=AsyncMock(return_value=SimpleNamespace(success=False))
        ),
        async_set_updated_data=MagicMock(),
        _build_snapshot=MagicMock(return_value={}),
    )
    entry = SimpleNamespace(runtime_data=coord)
    flow = await async_create_fix_flow(
        hass,
        "config_pull_available",
        {"kind": "config_pull_available", "full_sha": "deadbeef"},
    )
    flow.hass = hass
    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        res = await flow.async_step_init({"action": "pull_now"})

    assert res["type"] == "abort"
    assert res["reason"] == "action_failed"
    issue_reg = ir.async_get(hass)
    assert issue_reg.async_get_issue(DOMAIN, "config_pull_available") is not None


async def test_dashboard_bundle_skips_when_frontend_manager_missing(
    hass: HomeAssistant,
) -> None:
    """Missing frontend_extra_module_url in hass.data must not raise KeyError."""
    hass.data.pop("frontend_extra_module_url", None)
    unsub = await async_setup_dashboard_bundle(hass)
    unsub()


def test_diagnostics_redacts_sensitive_urls_and_app_ids() -> None:
    """Diagnostics TO_REDACT covers backup repo, webhook URLs, and GitHub App IDs."""
    for key in (
        "backup_repo",
        "webhook_url",
        "hermes_webhook_url",
        "oauth_client_id",
        "app_id",
        "installation_id",
    ):
        assert key in TO_REDACT


async def test_self_update_entity_schedules_non_blocking_refresh(
    hass: HomeAssistant,
) -> None:
    """When HA is already running, self-update schedules refresh as a task instead of blocking."""
    entry = SimpleNamespace(domain="ha_sentinel", options={})
    entity = FaserFIntegrationSelfUpdateEntity(
        hass,
        entry,
        owner_repo="FaserF/ha-sentinel",
        manifest={"domain": "ha_sentinel", "name": "HA Sentinel", "version": "1.0.0"},
    )
    entity.hass = hass
    entity.async_update = AsyncMock()  # type: ignore[method-assign]
    with (
        patch.object(hass, "is_running", True, create=True),
        patch.object(hass, "async_create_task") as mock_task,
    ):
        await entity.async_added_to_hass()
    assert mock_task.call_count >= 1
    assert entity.async_update.await_count == 0
    for call in mock_task.call_args_list:
        if call.args and hasattr(call.args[0], "close"):
            call.args[0].close()
    if entity._unsub_interval:
        entity._unsub_interval()
    if entity._unsub_start:
        entity._unsub_start()
