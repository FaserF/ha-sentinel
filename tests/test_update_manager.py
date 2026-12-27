"""Tests for HA Sentinel Autonomous Update Manager policy, executor, and Rclone offload."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

import pytest
from homeassistant.core import HomeAssistant

from custom_components.ha_sentinel.const import (
    CONF_RCLONE_OFFLOAD_ENABLED,
    CONF_UPDATE_AUTO_RESTART,
    CONF_UPDATE_MANAGER_ENABLED,
    CONF_UPDATE_MANAGER_PRESET,
    CONF_UPDATE_PRESENCE_GUARD_ENTITY,
)
from custom_components.ha_sentinel.models import SecurityFinding
from custom_components.ha_sentinel.update_executor import UpdateExecutor
from custom_components.ha_sentinel.update_manager import AutonomousUpdateManager
from custom_components.ha_sentinel.update_policy import (
    classify_update_entity,
    detect_semver_severity,
    evaluate_candidate,
    is_in_window,
    is_presence_guard_active,
)


def _fake_state(entity_id: str, state: str = "on", attrs: dict | None = None) -> MagicMock:
    s = MagicMock()
    s.entity_id = entity_id
    s.state = state
    s.attributes = attrs or {}
    return s


def test_detect_semver_severity() -> None:
    assert detect_semver_severity("1.0.0", "2.0.0") == "major"
    assert detect_semver_severity("1.0.0", "1.2.0") == "minor"
    assert detect_semver_severity("1.0.0", "1.0.3") == "patch"
    assert detect_semver_severity("1.0.0", "1.1.0-beta.1") == "prerelease"
    assert detect_semver_severity("v2026.12.0", "v2026.12.1") == "patch"


def test_classify_categories_and_security_promotion() -> None:
    ent_openwrt = MagicMock(platform="openwrt")
    c_ow = classify_update_entity(
        _fake_state(
            "update.openwrt_router_firmware",
            attrs={
                "friendly_name": "OpenWrt Router",
                "device_class": "firmware",
                "installed_version": "24.10.0",
                "latest_version": "24.10.1",
                "supported_features": 1 | 4,
            },
        ),
        ent_openwrt,
    )
    assert c_ow is not None
    assert c_ow.category == "network_firmware"
    assert c_ow.supports_backup is True

    ent_oci = MagicMock(platform="oraclecloud")
    c_oci = classify_update_entity(
        _fake_state(
            "update.oracle_vm_os",
            attrs={
                "oci_update_type": "os_management_hub",
                "security_updates_available": 3,
                "installed_version": "1.0.0",
                "latest_version": "1.0.1",
                "supported_features": 1 | 4,
            },
        ),
        ent_oci,
    )
    assert c_oci is not None
    assert c_oci.category == "host_os_vm"
    assert c_oci.is_security is True
    assert c_oci.severity == "security"

    finding = SecurityFinding(
        finding_id="f1",
        domain="komodo",
        integration_name="Komodo",
        repo="FaserF/ha-komodo",
        source="osv",
        severity="high",
        title="CVE-2026-9999",
        summary="Security issue",
        advisory_url="https://example.invalid",
        package="demo",
        installed_version="1.0.0",
        fixed_version="1.0.1",
    )
    c_kom = classify_update_entity(
        _fake_state(
            "update.komodo_app",
            attrs={"installed_version": "1.0.0", "latest_version": "1.0.1", "supported_features": 1},
        ),
        MagicMock(platform="komodo"),
        security_findings=[finding],
    )
    assert c_kom is not None
    assert c_kom.category == "komodo_docker"
    assert c_kom.severity == "security"

    c_manual = classify_update_entity(
        _fake_state(
            "update.agy_headless",
            attrs={
                "installed_version": "1.0.0",
                "latest_version": "1.1.0",
                "supported_features": 1 | 16,
                "updatable_via_ha": False,
                "update_method": "docker_compose",
            },
        ),
        MagicMock(platform="agy_headless"),
    )
    assert c_manual is not None
    assert c_manual.supports_install is False


def test_windows_soak_guard_and_quarantine() -> None:
    cfg = {
        CONF_UPDATE_MANAGER_PRESET: "smart_autonomous",
        CONF_UPDATE_PRESENCE_GUARD_ENTITY: "binary_sensor.home_occupied",
    }
    now_utc = datetime(2026, 12, 27, 2, 0, tzinfo=UTC)
    now_night = datetime(2026, 12, 27, 3, 0, tzinfo=UTC)  # Sunday 03:00
    assert is_in_window("nightly", cfg, now_night) is True
    assert is_in_window("weekend", cfg, now_night) is True
    assert is_in_window("nightly", cfg, datetime(2026, 12, 27, 12, 0, tzinfo=UTC)) is False

    cand = classify_update_entity(
        _fake_state(
            "update.demo_self_update",
            attrs={
                "faserf_managed": True,
                "installed_version": "1.0.0",
                "latest_version": "1.0.1",
                "supported_features": 1 | 4,
            },
        ),
        MagicMock(platform="demo"),
        first_seen_at=(now_utc - timedelta(hours=30)).isoformat(),
    )
    assert cand is not None
    dec_ok = evaluate_candidate(cand, cfg, {}, now_utc=now_utc, now_local=now_night, guard_active=False)
    assert dec_ok.eligible_now is True

    dec_soak = evaluate_candidate(
        cand, cfg, {}, now_utc=now_utc, now_local=now_night, guard_active=False
    )
    assert dec_soak.action == "auto_install"

    dec_q = evaluate_candidate(
        cand,
        cfg,
        {"quarantined_versions": {cand.entity_id: {"version": "1.0.1", "attempts": 3}}},
        now_utc=now_utc,
        now_local=now_night,
    )
    assert dec_q.quarantined is True
    assert dec_q.eligible_now is False


@pytest.mark.asyncio
async def test_executor_retry_quarantine_and_batched_restart(hass: HomeAssistant) -> None:
    exec_ = UpdateExecutor(hass)
    cand = classify_update_entity(
        _fake_state(
            "update.demo_self_update",
            attrs={"faserf_managed": True, "installed_version": "1.0.0", "latest_version": "1.0.1", "supported_features": 1 | 4},
        ),
        MagicMock(platform="demo"),
    )
    assert cand is not None
    state_dict: dict = {}
    cfg = {CONF_UPDATE_AUTO_RESTART: False}

    # Dry-run succeeds cleanly
    dry = await exec_.async_execute_candidate(cand, state_dict, cfg, dry_run=True)
    assert dry.status == "dry_run"
    assert dry.backup_used == "entity_backup"

    # Simulate 3 failures -> quarantine
    async def _fail_install(call) -> None:
        raise RuntimeError("boom")

    hass.services.async_register("update", "install", _fail_install)
    r1 = await exec_.async_execute_candidate(cand, state_dict, cfg)
    r2 = await exec_.async_execute_candidate(cand, state_dict, cfg)
    r3 = await exec_.async_execute_candidate(cand, state_dict, cfg)
    assert r1.status == "failed" and r1.attempts == 1
    assert r2.status == "failed" and r2.attempts == 2
    assert r3.status == "quarantined" and r3.attempts == 3

    # Batched restart raises repair when auto_restart=False
    state_dict["pending_restart_domains"] = ["demo"]
    res = await exec_.async_maybe_execute_batched_restart(state_dict, cfg, guard_active=False)
    assert res == "repair_raised"

    # Presence guard check
    hass.states.async_set("binary_sensor.home_occupied", "on")
    blocked, eid = is_presence_guard_active(hass, {CONF_UPDATE_PRESENCE_GUARD_ENTITY: "binary_sensor.home_occupied"})
    assert blocked is True and eid == "binary_sensor.home_occupied"


@pytest.mark.asyncio
async def test_update_manager_rclone_offload_call(hass: HomeAssistant) -> None:
    coord = MagicMock()
    coord.config = {CONF_UPDATE_MANAGER_ENABLED: True, CONF_RCLONE_OFFLOAD_ENABLED: True}
    coord.store.update_manager_state = {}
    coord.store.dirty = False
    coord.targets = {}
    coord.security_analyzer.findings = []

    called: list[tuple[str, str, dict]] = []

    async def _fake_svc(call) -> dict:
        called.append((call.domain, call.service, dict(call.data)))
        return {"uploaded": True, "verified": True}

    from homeassistant.core import SupportsResponse

    hass.services.async_register(
        "rclone_backup",
        "upload_backup_artifact",
        _fake_svc,
        supports_response=SupportsResponse.OPTIONAL,
    )
    mgr = AutonomousUpdateManager(hass, coord)
    res = await mgr.async_offload_single_backup(file_path="/tmp/b.zip", domain="openwrt", sha256="abc")
    assert res["uploaded"] is True
    assert called and called[0][0] == "rclone_backup"
