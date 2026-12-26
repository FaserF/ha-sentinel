"""Unit tests for Wave B redactor hardening, pull corruption guard, and local scanners."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from homeassistant.const import CONF_NAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ha_sentinel.config_backup_manager import ConfigBackupManager
from custom_components.ha_sentinel.config_filter import (
    collect_sanitized_config_files,
    find_new_redacted_tokens,
)
from custom_components.ha_sentinel.const import (
    CONF_BACKUP_REPO,
    CONF_STRICT_ENTROPY_GUARD,
    DOMAIN,
    INTEGRATION_NAME,
)
from custom_components.ha_sentinel.diagnostics import async_get_config_entry_diagnostics
from custom_components.ha_sentinel.entity_health_scanner import (
    ISSUE_ID_DUPLICATE_UPDATES,
    ISSUE_ID_SELF_UPDATE_FAILURE,
    async_scan_entity_health,
)
from custom_components.ha_sentinel.host_health_scanner import (
    ISSUE_ID_HOST_MEMORY,
    ISSUE_ID_SUPERVISOR_FREEZE,
    async_scan_host_health,
    parse_meminfo,
)
from custom_components.ha_sentinel.models import TargetInfo
from custom_components.ha_sentinel.pii_leak_scanner import (
    ISSUE_ID_LOCAL_PII,
    async_scan_local_pii_leaks,
)
from custom_components.ha_sentinel.redactor import PrivacyRedactor
from custom_components.ha_sentinel.redactor_harvest import (
    harvest_literal_pattern,
    harvested_literal_matches,
)
from custom_components.ha_sentinel.redactor_rules import filter_harvested_literals
from custom_components.ha_sentinel.repairs import async_create_fix_flow
from custom_components.ha_sentinel.sensor import HaSentinelSensor, _backup_attrs
from custom_components.ha_sentinel.yaml_hygiene_scanner import (
    ISSUE_ID_YAML_HYGIENE,
    async_scan_yaml_hygiene,
)


def test_find_new_redacted_tokens_and_yaml_quoting(tmp_path: Path) -> None:
    """Detect newly introduced [REDACTED_*] tokens and quote bare YAML placeholders."""
    local = tmp_path / "configuration.yaml"
    local.write_text("homeassistant:\n  name: Home\n", encoding="utf-8")
    remote = {"configuration.yaml": b"homeassistant:\n  name: [REDACTED_SECRET]\n"}
    flagged = find_new_redacted_tokens(tmp_path, remote)
    assert flagged == {"configuration.yaml": ["[REDACTED_SECRET]"]}

    # Existing matching placeholder is not flagged as new
    local.write_text("homeassistant:\n  name: [REDACTED_SECRET]\n", encoding="utf-8")
    assert find_new_redacted_tokens(tmp_path, remote) == {}

    # secret_action=redact quotes bare [REDACTED_*] placeholders in YAML
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    fake_tok = "ghp_" + "a1b2c3d4e5" * 4
    (cfg / "configuration.yaml").write_text(f"token: {fake_tok}\n", encoding="utf-8")
    res = collect_sanitized_config_files(
        cfg, use_gitignore=False, redactor=PrivacyRedactor({}), secret_action="redact"
    )
    rendered = res.files["configuration.yaml"].decode("utf-8")
    assert 'token: "[REDACTED_TOKEN]"' in rendered


@pytest.mark.asyncio
async def test_pull_config_blocks_redacted_writeback(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    """async_pull_config must refuse to overwrite local files with new [REDACTED_*]."""
    hass.config.config_dir = str(tmp_path)
    target = tmp_path / "automations.yaml"
    target.write_text("- alias: Keep Me\n  id: keep_me\n", encoding="utf-8")

    coord = SimpleNamespace(
        active_profiles=["config_backup"],
        config={CONF_BACKUP_REPO: "owner/repo"},
        github=MagicMock(),
        auth=MagicMock(),
        redactor=PrivacyRedactor({}),
        store=SimpleNamespace(config_backup_state={}, dirty=False),
    )
    mgr = ConfigBackupManager(hass, coord)
    mgr._async_fetch_commit_files = AsyncMock(
        return_value={"automations.yaml": b"- alias: [REDACTED_SECRET]\n"}
    )
    res = await mgr.async_pull_config(commit_sha="abc1234567890")
    assert res.applied is False
    assert res.rolled_back is False
    assert "Keep Me" in target.read_text(encoding="utf-8")
    assert ir.async_get(hass).async_get_issue(DOMAIN, "config_pull_failed") is not None


@pytest.mark.asyncio
async def test_redactor_label_harvesting_slugs_and_boundaries(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    """Harvest sensitive labels + slugs, ignore short first names, match _ boundaries."""
    entry = MockConfigEntry(
        domain="bank_sync",
        title="alice@example.org",
        data={CONF_NAME: "DE89 3704 0044 0532 0130 00"},
        options={},
    )
    entry.add_to_hass(hass)
    short_entry = MockConfigEntry(
        domain="person_helper",
        title="Fabian",
        data={CONF_NAME: "Jonas"},
        options={},
    )
    short_entry.add_to_hass(hass)

    dev_reg = dr.async_get(hass)
    dev_reg.async_get_or_create(
        config_entry_id=entry.entry_id,
        identifiers={("bank_sync", "dev1")},
        name="node1.tailnet.example.invalid",
    )
    dev_reg.async_get_or_create(
        config_entry_id=short_entry.entry_id,
        identifiers={("person_helper", "p1")},
        name="Fabian",
    )

    secrets_file = tmp_path / "secrets.yaml"
    secrets_file.write_text("my_short_name: fabian\n", encoding="utf-8")

    redactor = PrivacyRedactor({CONF_STRICT_ENTROPY_GUARD: True})
    with (
        patch.object(hass.config, "path", return_value=str(secrets_file)),
        patch("custom_components.ha_sentinel.redactor.is_hassio", return_value=False),
    ):
        await redactor.async_refresh_secrets(hass)

    assert "fabian" not in redactor._harvested_literals
    assert "Fabian" not in redactor._harvested_literals
    assert "Jonas" not in redactor._harvested_literals
    assert "alice_example_org" in redactor._harvested_literals
    assert "de89_3704_0044_0532_0130_00" in redactor._harvested_literals
    assert "node1_tailnet_example_invalid" in redactor._harvested_literals
    assert "fabian" not in filter_harvested_literals(["fabian", "SuperSecret99"])

    # Underscore boundary matching >=6 chars & no HA entity prefix exemption
    assert "A-Za-z0-9_" not in harvest_literal_pattern("secret99")
    assert harvested_literal_matches("secret99", "sensor.prefix_secret99_value")
    assert harvested_literal_matches(
        "alice_example_org", "sensor.mail_alice_example_org"
    )


def test_scrubber_new_rules_and_expanded_github_urls() -> None:
    """Verify grouped/slug IBAN, GPS pair, _-prefixed tailnet, and expanded GitHub URLs."""
    redactor = PrivacyRedactor({"github_user": "FaserF", CONF_STRICT_ENTROPY_GUARD: True})
    redactor.set_public_targets(
        [
            TargetInfo(
                target_key="integration:ha_sentinel",
                kind="integration",
                identifier="ha_sentinel",
                short_name="ha_sentinel",
                name="HA Sentinel",
                version="1.2.0",
                repo_owner="FaserF",
                repo_name="ha-sentinel",
                repo_url="https://github.com/FaserF/ha-sentinel",
                enabled=True,
            )
        ],
        owner="FaserF",
    )

    sample = (
        "iban1=DE89 3704 0044 0532 0130 00 "
        "iban2=de89_3704_0044_0532_0130_00 "
        "gps1=48.137154, 11.576124 "
        "gps2=48_137154_11_576124 "
        "host=sensor.prefix_oracle.tailnet.example.invalid"
    )
    scrubbed = redactor.redact(sample).text
    for leaked in (
        "DE89 3704",
        "de89_3704",
        "48.137154",
        "11.576124",
        "48_137154_11_576124",
        "tailnet.example.invalid",
    ):
        assert leaked not in scrubbed

    urls_body = "\n".join(
        [
            "https://github.com/FaserF/ha-sentinel/commit/1234567890abcdef1234567890abcdef12345678",
            "https://github.com/FaserF/ha-sentinel/actions/runs/987654321",
            "https://github.com/FaserF/ha-sentinel/discussions/42",
            "https://github.com/FaserF/ha-sentinel/releases/download/v1.2.0/ha_sentinel.zip",
            "https://raw.githubusercontent.com/FaserF/ha-sentinel/main/hacs.json",
            "https://faserf.github.io/ha-sentinel/docs/privacy/",
        ]
    )
    ok, reasons = redactor.verify_no_leaks("Safe title", urls_body)
    assert ok is True, reasons


@pytest.mark.asyncio
async def test_sensor_diagnostics_and_local_scanners(
    hass: HomeAssistant, tmp_path: Path
) -> None:
    """Test redacted sensor/diagnostics metadata plus all 4 local scanners."""
    assert "repo" in HaSentinelSensor._unrecorded_attributes
    coord = SimpleNamespace(
        config={CONF_BACKUP_REPO: "privateowner/ha-config"},
        config_backup=SimpleNamespace(
            last_backup_sha="aaa",
            last_synced_sha="bbb",
            last_backup_files=5,
            last_error="err",
            rate_limit_reset_at=None,
        ),
        redactor=PrivacyRedactor({}),
    )
    assert _backup_attrs(coord)["repo"] == "[REDACTED]/ha-config"

    entry = MockConfigEntry(
        domain=DOMAIN, title=f"{INTEGRATION_NAME} (privateowner)", data={}
    )
    diag = await async_get_config_entry_diagnostics(hass, entry)
    assert "privateowner" not in diag["entry"]["title"]

    # 1) PII leak scanner
    storage = tmp_path / ".storage"
    storage.mkdir()
    (storage / "core.entity_registry").write_text(
        json.dumps(
            {"data": {"entities": [{"entity_id": "sensor.iban", "name": "DE89 3704 0044 0532 0130 00"}]}}
        ),
        encoding="utf-8",
    )
    (tmp_path / "notes.yaml").write_text(
        "host: box.tailnet.example.invalid\naddr: 100.64.0.1\nphone: +4915112345678\n",
        encoding="utf-8",
    )
    hass.states.async_set("sensor.gps", "ok", {"loc": "48.13715, 11.57612"})
    pii_hits = await async_scan_local_pii_leaks(hass, config_dir=tmp_path)
    cats = {h.category for h in pii_hits}
    assert {"iban", "tailnet_host", "cgnat_ip", "phone_e164", "gps_5dec"} <= cats
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_LOCAL_PII) is not None

    # 2) YAML hygiene scanner
    (tmp_path / "configuration.yaml").write_text(
        "name: !secret home_name\n"
        "bad: [REDACTED_SECRET]\n"
        "input_boolean:\n"
        "  flag:\n"
        "    initial: true\n",
        encoding="utf-8",
    )
    hygiene = await async_scan_yaml_hygiene(hass, config_dir=tmp_path)
    assert {h.category for h in hygiene} == {"redacted_corruption", "input_initial_wipe"}
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_YAML_HYGIENE) is not None

    # 3) Host health scanner
    mem_file = tmp_path / "meminfo"
    mem_file.write_text(
        "MemTotal: 1000 kB\nMemAvailable: 40 kB\nSwapTotal: 1000 kB\nSwapFree: 50 kB\n",
        encoding="utf-8",
    )
    parsed = parse_meminfo(mem_file.read_text(encoding="utf-8"))
    assert parsed.swap_used_pct == pytest.approx(95.0)
    assert parsed.mem_available_pct == pytest.approx(4.0)

    sup = SimpleNamespace(
        supervisor=SimpleNamespace(info=AsyncMock(return_value={"state": "freeze"})),
        jobs=SimpleNamespace(info=AsyncMock(return_value={"jobs": []})),
    )
    t0 = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
    await async_scan_host_health(
        hass,
        meminfo_path=mem_file,
        now=t0,
        is_hassio_fn=lambda _h: True,
        get_supervisor_fn=lambda _h: sup,
    )
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_HOST_MEMORY) is not None
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_SUPERVISOR_FREEZE) is None

    await async_scan_host_health(
        hass,
        meminfo_path=mem_file,
        now=t0 + timedelta(minutes=25),
        is_hassio_fn=lambda _h: True,
        get_supervisor_fn=lambda _h: sup,
    )
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_SUPERVISOR_FREEZE) is not None

    # 4) Entity health scanner + 1-click duplicate cleanup repair flow
    ent_reg = er.async_get(hass)
    ent_reg.async_get_or_create("update", "demo", "base_uid", suggested_object_id="demo_update")
    ent_reg.async_get_or_create("update", "demo", "dup_uid", suggested_object_id="demo_update")
    hass.states.async_set("update.demo_update", "unavailable", {"restored": True})
    hass.states.async_set("update.demo_update_2", "off", {})

    cache_dir = tmp_path / ".faserf_update"
    cache_dir.mkdir()
    (cache_dir / "ha_sentinel-cache.json").write_text(
        json.dumps({"repos": {"FaserF/ha-sentinel": {"last_error": "HTTP 502"}}}),
        encoding="utf-8",
    )
    res_ent = await async_scan_entity_health(hass, config_dir=tmp_path)
    assert len(res_ent["duplicate_updates"]) == 1
    assert len(res_ent["self_update_failures"]) == 1
    dup_issue = ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_DUPLICATE_UPDATES)
    assert dup_issue is not None and dup_issue.is_fixable is True
    assert ir.async_get(hass).async_get_issue(DOMAIN, ISSUE_ID_SELF_UPDATE_FAILURE) is not None

    flow = await async_create_fix_flow(hass, ISSUE_ID_DUPLICATE_UPDATES, dup_issue.data)
    flow.hass = hass
    fix_res = await flow.async_step_init({})
    assert fix_res["type"] == "create_entry"
    assert "update.demo_update" in ent_reg.entities
    assert "update.demo_update_2" not in ent_reg.entities
    assert ent_reg.entities["update.demo_update"].unique_id == "dup_uid"
