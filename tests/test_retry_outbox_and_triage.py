"""Unit tests for PersistentRetryOutbox adapter, services, sensor, Hermes pre-triage & leak guard."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from homeassistant.const import EVENT_SERVICE_REGISTERED
from homeassistant.core import HomeAssistant, ServiceCall
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ha_sentinel.config_filter import (
    ConfigSecretLeakError,
    collect_sanitized_config_files,
)
from custom_components.ha_sentinel.const import (
    AUTH_PAT,
    CONF_AUTH_METHOD,
    CONF_GITHUB_TOKEN,
    CONF_GITHUB_USER,
    CONF_HERMES_PRETRIAGE_ENABLED,
    CONF_HERMES_TOPIC_IDS,
    CONF_HERMES_WEBHOOK_TOKEN,
    CONF_HERMES_WEBHOOK_URL,
    CONF_OWNER_FILTER_MODE,
    DOMAIN,
    OWNER_FILTER_SELF,
    SERVICE_EXECUTE_WITH_RETRY,
    SERVICE_FLUSH_RETRY_OUTBOX,
)
from custom_components.ha_sentinel.hermes_triage import (
    async_emit_hermes_pretriage,
    resolve_hermes_triage_settings,
)
from custom_components.ha_sentinel.redactor import PrivacyRedactor
from custom_components.ha_sentinel.redactor_rules import is_non_sensitive_key
from custom_components.ha_sentinel.retry_outbox import (
    RETRY_BACKOFF_SCHEDULE_S,
    PersistentRetryOutbox,
)


async def _setup_sentinel(
    hass: HomeAssistant,
    mock_custom_components: dict,
    mock_supervisor_client: MagicMock,
) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=DOMAIN,
        title="HA Sentinel",
        data={
            CONF_AUTH_METHOD: AUTH_PAT,
            CONF_GITHUB_TOKEN: "example-token",
            CONF_GITHUB_USER: "FaserF",
        },
        options={CONF_OWNER_FILTER_MODE: OWNER_FILTER_SELF},
    )
    entry.add_to_hass(hass)
    with (
        patch(
            "custom_components.ha_sentinel.auth.async_validate_pat",
            return_value={"login": "FaserF", "scopes": ["public_repo"]},
        ),
        patch(
            "custom_components.ha_sentinel.discovery.async_get_custom_components",
            return_value=mock_custom_components,
        ),
        patch("custom_components.ha_sentinel.discovery.is_hassio", return_value=False),
        patch("custom_components.ha_sentinel.redactor.is_hassio", return_value=False),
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
            return_value={"has_issues": True, "archived": False},
        ),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    return entry


@pytest.mark.asyncio
async def test_retry_outbox_enqueue_backoff_and_flush(tmp_path: Path) -> None:
    """Verify PersistentRetryOutbox enqueue, coalescing, exponential backoff, and flush."""
    now = 1000.0
    outbox = PersistentRetryOutbox(
        storage_path=tmp_path / "outbox.json",
        backoff_schedule_s=(5.0, 30.0, 120.0),
        max_attempts=3,
        clock=lambda: now,
    )
    fallback_calls: list[dict] = []

    async def _primary_fail(_payload: dict) -> None:
        raise OSError("target down")

    async def _fallback(payload: dict) -> dict:
        fallback_calls.append(payload)
        return {"ok": True, "fallback_id": "fb-1"}

    ok1, entry1 = await outbox.async_dispatch_or_enqueue(
        {"service": "notify.telegram", "text": "Alert 1"},
        primary_sender=_primary_fail,
        instant_fallback=_fallback,
        replace_tag="alert-tag",
    )
    assert ok1 is False
    assert entry1 is not None
    assert len(outbox) == 1
    assert entry1.next_retry_ts == 1005.0
    assert entry1.fallback_alerted is True
    assert entry1.reconcile_silent is True
    assert len(fallback_calls) == 1

    # Second enqueue with same replace_tag coalesces & increments occurrence_count, skips duplicate fallback
    ok2, entry2 = await outbox.async_dispatch_or_enqueue(
        {"service": "notify.telegram", "text": "Alert 2"},
        primary_sender=_primary_fail,
        instant_fallback=_fallback,
        replace_tag="alert-tag",
    )
    assert ok2 is False
    assert entry2 is entry1
    assert len(outbox) == 1
    assert entry1.occurrence_count == 2
    assert len(fallback_calls) == 1

    # Advance clock past first retry -> fail again -> backoff steps to 30.0s
    now = 1006.0
    delivered_fail = await outbox.async_flush_due(_primary_fail, force_on_healthy=False)
    assert delivered_fail == []
    assert entry1.attempt == 1
    assert entry1.next_retry_ts == 1006.0 + 30.0
    assert RETRY_BACKOFF_SCHEDULE_S[0] == 5.0

    # Reload from disk and flush successfully when primary recovers
    reloaded = PersistentRetryOutbox(
        storage_path=tmp_path / "outbox.json",
        backoff_schedule_s=(5.0, 30.0, 120.0),
        clock=lambda: 1050.0,
    )
    await reloaded.async_load()
    assert len(reloaded) == 1

    replayed: list[dict] = []

    async def _primary_ok(payload: dict) -> None:
        replayed.append(payload)

    delivered_ok = await reloaded.async_flush_due(_primary_ok, force_on_healthy=False)
    assert len(delivered_ok) == 1
    assert len(reloaded) == 0
    assert replayed[0]["reconcile_silent"] is True
    assert replayed[0]["silent"] is True
    assert replayed[0]["occurrence_count"] == 2


@pytest.mark.asyncio
async def test_services_sensor_and_recovery_hook(
    hass: HomeAssistant,
    mock_custom_components: dict,
    mock_supervisor_client: MagicMock,
) -> None:
    """Verify execute_with_retry, flush_retry_outbox, sensor state, and recovery hook."""
    entry = await _setup_sentinel(hass, mock_custom_components, mock_supervisor_client)
    coord = entry.runtime_data

    fallback_calls: list[dict] = []

    async def _handle_fb(call: ServiceCall) -> None:
        fallback_calls.append(dict(call.data))

    hass.services.async_register("notify", "fallback_sink", _handle_fb)

    # Primary service 'notify.outage_target' is missing -> fallback fires & retry queued
    resp = await hass.services.async_call(
        DOMAIN,
        SERVICE_EXECUTE_WITH_RETRY,
        {
            "service": "notify.outage_target",
            "data": {"message": "Gateway unreachable"},
            "fallback_service": "notify.fallback_sink",
            "idempotency_key": "idem-outage-1",
            "triage_tier": "urgent",
            "topic": "infra",
        },
        blocking=True,
        return_response=True,
    )
    assert resp["dispatched"] is False
    assert resp["queued"] is True
    assert resp["queue_depth"] == 1
    assert resp["fallback_sent"] is True
    assert len(fallback_calls) == 1

    sensor = hass.states.get("sensor.ha_sentinel_retry_queue_depth")
    assert sensor is not None
    assert int(sensor.state) == 1
    assert "unavailable" in str(sensor.attributes.get("last_error") or "")
    assert sensor.attributes["pending_count"] == 1

    # Register the missing target service -> EVENT_SERVICE_REGISTERED auto-flushes outbox
    primary_calls: list[dict] = []

    async def _handle_primary(call: ServiceCall) -> None:
        primary_calls.append(dict(call.data))

    hass.services.async_register("notify", "outage_target", _handle_primary)
    await hass.async_block_till_done()

    assert len(primary_calls) == 1
    assert primary_calls[0]["data"]["silent"] is True
    assert coord.retry_outbox.pending_count == 0

    sensor_after = hass.states.get("sensor.ha_sentinel_retry_queue_depth")
    assert sensor_after is not None
    assert int(sensor_after.state) == 0
    assert sensor_after.attributes["last_flush_count"] == 1
    assert sensor_after.attributes["last_flush_at"] is not None
    assert sensor_after.attributes["last_error"] is None

    # Explicit flush_retry_outbox service also works cleanly on empty queue
    flush_resp = await hass.services.async_call(
        DOMAIN,
        SERVICE_FLUSH_RETRY_OUTBOX,
        {"force": True},
        blocking=True,
        return_response=True,
    )
    assert flush_resp["flushed_count"] == 0
    assert flush_resp["remaining"] == 0
    assert EVENT_SERVICE_REGISTERED


@pytest.mark.asyncio
async def test_hermes_pretriage_webhook_env_and_config_gated(
    hass: HomeAssistant,
) -> None:
    """Verify Hermes pre-triage webhook is gated, redacts secrets, and has no hardcoded URLs."""
    # Default with empty env/config: never emits HTTP request
    enabled, url, _, _ = resolve_hermes_triage_settings(config={}, env={})
    assert enabled is False
    assert url == ""

    res_disabled = await async_emit_hermes_pretriage(
        hass,
        event_kind="alert",
        title="Disabled test",
        message="Nothing sent",
        config={},
        env={},
    )
    assert res_disabled.emitted is False
    assert res_disabled.reason == "disabled_or_unconfigured"

    # Config/env gated emission redacts secrets and resolves topic_id from config/env
    posted: list[dict] = []

    class _FakeResp:
        status = 202

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return False

        async def text(self) -> str:
            return "accepted"

    class _FakeSession:
        def post(self, target_url: str, *, json: dict, headers: dict, timeout):
            posted.append({"url": target_url, "json": json, "headers": headers})
            return _FakeResp()

    redactor = PrivacyRedactor({})
    sample_ip = ".".join(["192", "168", "1", "44"])
    sample_secret = "example-secret-value"
    res_sent = await async_emit_hermes_pretriage(
        hass,
        event_kind="outbox_queued",
        title=f"Alert on {sample_ip}",
        message=f"Auth token={sample_secret} failed",
        severity="warning",
        triage_tier="urgent",
        topic="infra",
        target_key="service:notify.telegram",
        idempotency_key="idem-hermes-1",
        config={
            CONF_HERMES_PRETRIAGE_ENABLED: True,
            CONF_HERMES_WEBHOOK_URL: "https://hermes-gateway.example.invalid/webhook/triage",
            CONF_HERMES_WEBHOOK_TOKEN: "example-webhook-token",
            CONF_HERMES_TOPIC_IDS: {"infra": 312249},
        },
        env={},
        redactor=redactor,
        session=_FakeSession(),  # type: ignore[arg-type]
    )
    assert res_sent.emitted is True
    assert res_sent.status_code == 202
    assert len(posted) == 1
    assert posted[0]["url"] == "https://hermes-gateway.example.invalid/webhook/triage"
    assert posted[0]["headers"]["Authorization"] == "Bearer example-webhook-token"
    assert posted[0]["json"]["topic"] == "infra"
    assert posted[0]["json"]["topic_id"] == 312249
    assert sample_ip not in posted[0]["json"]["title"]
    assert "[REDACTED_IP]" in posted[0]["json"]["title"]
    assert sample_secret not in posted[0]["json"]["message"]
    assert "[REDACTED_SECRET]" in posted[0]["json"]["message"]


def test_config_backup_leak_guard_false_positive_fixes(tmp_path: Path) -> None:
    """Verify HA entity IDs >= 12 chars, list keys, *_version, prose, and topic paths pass."""
    assert is_non_sensitive_key("target_key") is True
    assert is_non_sensitive_key("auth_method") is True
    assert is_non_sensitive_key("auth_source") is True
    assert is_non_sensitive_key("docs_url") is True

    redactor = PrivacyRedactor({})
    redactor._harvested_sources = {
        "pixel_9_pro_xl": "secrets.yaml:device_name",
        "my_long_list_key": "secrets.yaml:list_label",
    }
    redactor.register_harvested_literals(["pixel_9_pro_xl", "my_long_list_key"])

    sample_version = ".".join(["10", "0", "1", "2"])
    (tmp_path / "automations.yaml").write_text(
        "- alias: Battery check\n"
        f"  ha_version: {sample_version}\n"
        "  auth_note: Bearer authentication required by gateway\n"
        "  topic: zigbee2mqtt/LivingRoom_Ceiling_Light_01/availability\n"
        "  constant: HOME_ASSISTANT_CONFIG_BACKUP_ENABLED\n"
        "  trigger:\n"
        "    - platform: state\n"
        "      entity_id: sensor.pixel_9_pro_xl_battery\n"
        "    - my_long_list_key: true\n",
        encoding="utf-8",
    )

    res = collect_sanitized_config_files(
        tmp_path,
        use_gitignore=False,
        redactor=redactor,
        secret_action="block",
    )
    assert "automations.yaml" in res.files

    # Real secret value in non-entity context still blocks fail-closed
    (tmp_path / "configuration.yaml").write_text(
        "api_password: pixel_9_pro_xl\n", encoding="utf-8"
    )
    with pytest.raises(ConfigSecretLeakError):
        collect_sanitized_config_files(
            tmp_path,
            use_gitignore=False,
            redactor=redactor,
            secret_action="block",
        )
