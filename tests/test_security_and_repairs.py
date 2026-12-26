"""Unit tests for GHSA/OSV version filtering, snoozing, smart classifier, redaction FPs, and interactive repairs."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from custom_components.ha_sentinel.classifier import (
    CATEGORY_AUTH_RATELIMIT,
    CATEGORY_LOCAL_INSTANCE,
    CATEGORY_NETWORK,
    CATEGORY_UPSTREAM_DEPENDENCY,
    classify_log_event,
)
from custom_components.ha_sentinel.config_filter import (
    ConfigSecretLeakError,
    collect_sanitized_config_files,
)
from custom_components.ha_sentinel.const import (
    CONF_SECURITY_INCLUDE_MAINTENANCE,
    DOMAIN,
)
from custom_components.ha_sentinel.models import LogEvent, SecurityFinding
from custom_components.ha_sentinel.redactor import PrivacyRedactor
from custom_components.ha_sentinel.redactor_rules import (
    harvested_literal_matches,
    is_non_sensitive_key,
)
from custom_components.ha_sentinel.repairs import async_create_fix_flow
from custom_components.ha_sentinel.repairs_summary import (
    BulkOptInRepairFlow,
    SecurityAdvisorySummaryRepairFlow,
    async_sync_opt_in_summary_repair,
    async_sync_security_summary_repair,
)
from custom_components.ha_sentinel.security_analyzer import DynamicSecurityAnalyzer
from custom_components.ha_sentinel.security_version import (
    build_security_recommendation,
    is_version_affected_by_ghsa,
    resolve_installed_pypi_version,
)
from custom_components.ha_sentinel.state_store import ReporterStateStore


def _log_ev(target_key: str, message: str, exc: str = "") -> LogEvent:
    return LogEvent(
        target_key=target_key,
        kind="integration",
        logger_name="test",
        severity="ERROR",
        levelno=logging.ERROR,
        message=message,
        exception_type=exc,
    )


def test_ghsa_version_filtering_oidc_and_hamcp() -> None:
    """Patched versions must not trigger false-positive GHSA findings."""
    oidc_adv = {
        "ghsa_id": "GHSA-vvh4-2v33-4jp4",
        "severity": "high",
        "vulnerabilities": [
            {
                "package": {"name": "hass-oidc-server"},
                "vulnerable_version_range": "< 1.6.0",
                "patched_versions": "1.6.0",
            }
        ],
    }
    affected, fixed = is_version_affected_by_ghsa("1.10.0", oidc_adv)
    assert affected is False
    assert fixed == "1.6.0"

    affected_old, fixed_old = is_version_affected_by_ghsa("1.5.9", oidc_adv)
    assert affected_old is True
    assert fixed_old == "1.6.0"

    hamcp_adv = {
        "ghsa_id": "GHSA-prrg-fp57-vcx4",
        "severity": "medium",
        "vulnerabilities": [
            {
                "package": {"name": "ha-mcp"},
                "vulnerable_version_range": "<= 8.7.0",
                "patched_versions": "9.0.0",
            }
        ],
    }
    assert is_version_affected_by_ghsa("9.0.0", hamcp_adv) == (False, "9.0.0")
    assert is_version_affected_by_ghsa("8.7.0", hamcp_adv) == (True, "9.0.0")

    # Unknown version / empty vulnerabilities fails safe to affected=True
    assert is_version_affected_by_ghsa("1.0.0", {"ghsa_id": "GHSA-empty"}) == (
        True,
        "",
    )
    assert is_version_affected_by_ghsa("not-a-version", oidc_adv) == (True, "1.6.0")


def test_resolve_installed_pypi_version_and_recommendations() -> None:
    """Unpinned deps resolve via importlib.metadata or return None; recs include version."""
    assert resolve_installed_pypi_version("aiohttp", "3.9.1") == "3.9.1"
    # pytest is installed in the test environment
    pytest_ver = resolve_installed_pypi_version("pytest", None)
    assert pytest_ver is not None and len(pytest_ver) > 0
    assert (
        resolve_installed_pypi_version("definitely_nonexistent_pkg_xyz_99", None)
        is None
    )

    finding = SecurityFinding(
        finding_id="f1",
        domain="oidc_provider",
        integration_name="OIDC Provider",
        repo="ganhammar/hass-oidc-server",
        source="ghsa",
        severity="high",
        title="GHSA-vvh4-2v33-4jp4",
        summary="Test",
        installed_version="1.5.0",
        fixed_version="1.6.0",
    )
    rec = build_security_recommendation(finding)
    assert "1.6.0" in rec
    assert "OIDC Provider" in rec


async def test_security_analyzer_skips_patched_ghsa_and_outdated_by_default(
    hass: HomeAssistant,
) -> None:
    """Patched GHSAs and outdated/stale maintenance noise are filtered by default."""

    class _FakeResp:
        def __init__(self, status: int, payload: object) -> None:
            self.status = status
            self._payload = payload
            self.headers: dict[str, str] = {}

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def json(self):
            return self._payload

    session = MagicMock()
    session.get = MagicMock(
        return_value=_FakeResp(
            200,
            [
                {
                    "ghsa_id": "GHSA-vvh4-2v33-4jp4",
                    "severity": "high",
                    "summary": "Patched advisory",
                    "html_url": "https://github.com/advisories/GHSA-vvh4-2v33-4jp4",
                    "vulnerabilities": [
                        {
                            "vulnerable_version_range": "< 1.6.0",
                            "patched_versions": "1.6.0",
                        }
                    ],
                }
            ],
        )
    )
    github = MagicMock()
    github.async_get_repo_info = AsyncMock(
        return_value={
            "archived": False,
            "pushed_at": "2020-01-01T00:00:00Z",
            "html_url": "https://github.com/ganhammar/hass-oidc-server",
        }
    )
    github.async_get_latest_release = AsyncMock(return_value="v2.0.0")

    comps = {
        "oidc_provider": SimpleNamespace(
            manifest={
                "domain": "oidc_provider",
                "name": "OIDC Provider",
                "version": "1.10.0",
                "documentation": "https://github.com/ganhammar/hass-oidc-server",
                "codeowners": ["@ganhammar"],
                "iot_class": "local_push",
                "requirements": ["nonexistent_unpinned_dep_abc"],
            }
        )
    }

    analyzer = DynamicSecurityAnalyzer(session, github, {})
    with patch(
        "custom_components.ha_sentinel.security_analyzer.async_get_custom_components",
        AsyncMock(return_value=comps),
    ):
        findings = await analyzer.async_scan_all(hass, force=True)

    assert findings == []
    assert session.post.called is False

    # Opt-in maintenance flag re-enables stale + outdated findings
    analyzer_maint = DynamicSecurityAnalyzer(
        session, github, {CONF_SECURITY_INCLUDE_MAINTENANCE: True}
    )
    with patch(
        "custom_components.ha_sentinel.security_analyzer.async_get_custom_components",
        AsyncMock(return_value=comps),
    ):
        maint_findings = await analyzer_maint.async_scan_all(hass, force=True)
    assert any("outdated" in f.title.lower() for f in maint_findings)
    assert any("unmaintained" in f.title.lower() for f in maint_findings)


async def test_security_summary_repair_snooze_and_rescan(
    hass: HomeAssistant,
) -> None:
    """Security summary repair is fixable, shows recommendations, and supports snooze."""
    finding = SecurityFinding(
        finding_id="abc123",
        domain="demo",
        integration_name="Demo",
        repo="org/demo",
        source="ghsa",
        severity="high",
        title="GHSA-demo-1",
        summary="Test vuln",
        advisory_url="https://github.com/advisories/GHSA-demo-1",
        installed_version="1.0.0",
        fixed_version="1.2.0",
        recommendation="Update Demo to >= 1.2.0.",
    )
    async_sync_security_summary_repair(hass, [finding])
    issue_reg = ir.async_get(hass)
    issue = issue_reg.async_get_issue(DOMAIN, "security_advisory_summary")
    assert issue is not None
    assert issue.is_fixable is True
    assert issue.learn_more_url == "https://github.com/advisories/GHSA-demo-1"
    assert "Update Demo to >= 1.2.0." in (issue.translation_placeholders or {}).get(
        "details", ""
    )

    store = ReporterStateStore(hass, {})
    coord = SimpleNamespace(
        store=store,
        security_analyzer=SimpleNamespace(findings=[finding]),
        stats=SimpleNamespace(security_critical_count=1),
        async_run_security_scan=AsyncMock(return_value=[]),
        async_set_updated_data=MagicMock(),
        _build_snapshot=lambda: {},
    )
    entry = SimpleNamespace(runtime_data=coord)
    flow = await async_create_fix_flow(
        hass, "security_advisory_summary", dict(issue.data or {})
    )
    assert isinstance(flow, SecurityAdvisorySummaryRepairFlow)
    flow.hass = hass

    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        form = await flow.async_step_init()
        assert form["type"] == "form"
        result = await flow.async_step_init({"action": "snooze"})
        assert result["type"] == "create_entry"

    assert store.is_security_finding_snoozed("abc123") is True
    assert issue_reg.async_get_issue(DOMAIN, "security_advisory_summary") is None

    # Re-sync with snoozed_ids keeps repair cleared
    async_sync_security_summary_repair(
        hass, [finding], snoozed_ids=set(store.snoozed_security_findings.keys())
    )
    assert issue_reg.async_get_issue(DOMAIN, "security_advisory_summary") is None


async def test_bulk_opt_in_multiselect_and_draft_learn_flows(
    hass: HomeAssistant,
) -> None:
    """BulkOptInRepairFlow supports per-target multi-select; draft flow supports dismiss_and_learn."""
    t1 = SimpleNamespace(
        target_key="integration:alpha", name="Alpha", full_repo="FaserF/ha-alpha"
    )
    t2 = SimpleNamespace(
        target_key="integration:beta", name="Beta", full_repo="FaserF/ha-beta"
    )
    async_sync_opt_in_summary_repair(hass, [t1, t2])
    issue_reg = ir.async_get(hass)
    issue = issue_reg.async_get_issue(DOMAIN, "opt_in_summary")
    assert issue is not None

    store = ReporterStateStore(hass, {})
    coord = SimpleNamespace(
        store=store,
        async_refresh_discovery=AsyncMock(),
        async_set_updated_data=MagicMock(),
        async_dismiss_draft=AsyncMock(),
        async_approve_draft=AsyncMock(),
        _build_snapshot=lambda: {},
    )
    entry = SimpleNamespace(runtime_data=coord)

    flow = await async_create_fix_flow(hass, "opt_in_summary", dict(issue.data or {}))
    assert isinstance(flow, BulkOptInRepairFlow)
    flow.hass = hass
    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        form = await flow.async_step_init()
        assert form["type"] == "form"
        res = await flow.async_step_init(
            {
                "selected_targets": ["integration:alpha"],
                "diagnostic_reporting": True,
                "analytics_enabled": True,
            }
        )
        assert res["type"] == "create_entry"

    assert store.opt_in_decisions["integration:alpha"]["auto_reporting"] is True
    assert store.opt_in_decisions["integration:alpha"]["analytics_enabled"] is True
    assert store.opt_in_decisions["integration:beta"]["auto_reporting"] is False

    # Pending draft flow: dismiss_and_learn
    draft_flow = await async_create_fix_flow(
        hass,
        "draft_1",
        {"kind": "draft", "draft_id": "d1", "repo": "FaserF/demo", "title": "Noise"},
    )
    draft_flow.hass = hass
    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        await draft_flow.async_step_init({"action": "dismiss_and_learn"})
    coord.async_dismiss_draft.assert_awaited_once_with("d1", learn_rule=True)


async def test_leak_guard_and_config_pull_repair_flows(hass: HomeAssistant) -> None:
    """Leak guard and config pull repairs expose interactive actions."""
    coord = SimpleNamespace(
        config_backup=SimpleNamespace(
            async_backup_config=AsyncMock(),
            async_pull_config=AsyncMock(),
        ),
        async_set_updated_data=MagicMock(),
        _build_snapshot=lambda: {},
    )
    entry = SimpleNamespace(runtime_data=coord)

    lg_flow = await async_create_fix_flow(
        hass,
        "config_backup_leak_blocked",
        {
            "kind": "config_backup_leak_blocked",
            "target": "config_backup",
            "files": "automations.yaml (harvested_secret_survived:secrets.yaml:foo)",
            "reasons": "automations.yaml",
        },
    )
    lg_flow.hass = hass
    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        await lg_flow.async_step_init({"action": "retry_backup"})
    coord.config_backup.async_backup_config.assert_awaited_once_with(
        reason="repair_retry"
    )

    pull_flow = await async_create_fix_flow(
        hass,
        "config_pull_available",
        {
            "kind": "config_pull_available",
            "repo": "FaserF/demo-config",
            "branch": "main",
            "sha": "abc1234",
            "full_sha": "abc1234567890",
        },
    )
    pull_flow.hass = hass
    with patch.object(hass.config_entries, "async_entries", return_value=[entry]):
        await pull_flow.async_step_init({"action": "pull_now"})
    coord.config_backup.async_pull_config.assert_awaited_once_with(
        commit_sha="abc1234567890"
    )


def test_smart_classifier_auth_precedence_local_db_and_upstream_hints() -> None:
    """Classifier separates auth errors, DB pool exhaustion, pip errors, and upstream glitches."""
    res_auth = classify_log_event(
        _log_ev(
            "integration:mcphub",
            "Error fetching mcphub data: Authentication error updating MCPHub: Invalid Bearer API key",
        )
    )
    assert res_auth.category == CATEGORY_AUTH_RATELIMIT
    assert res_auth.should_report_github is False

    res_db = classify_log_event(
        _log_ev(
            "addon:605cee21_shielddns",
            "Error fetching all clients: Error 1040: Too many connections",
        )
    )
    assert res_db.category == CATEGORY_LOCAL_INSTANCE
    assert "max_connections" in res_db.local_action_hint
    assert res_db.should_report_github is False

    res_pip = classify_log_event(
        _log_ev(
            "addon:605cee21_ha_test_instance",
            "Unable to install package demo==1.2.3",
        )
    )
    assert res_pip.category == CATEGORY_LOCAL_INSTANCE
    assert "pip" in res_pip.local_action_hint.lower()
    assert res_pip.should_report_github is False

    res_upstream = classify_log_event(
        _log_ev(
            "addon:605cee21_dbf",
            "missing index entry for https://iris.noncd.db.de/iris-tts/timetable/fchg/8004658",
        )
    )
    assert res_upstream.category == CATEGORY_UPSTREAM_DEPENDENCY
    assert res_upstream.should_report_github is False

    res_dns = classify_log_event(
        _log_ev(
            "integration:kadermanager",
            "Cannot connect to host example.org:443 [Timeout while contacting DNS servers]",
        )
    )
    assert res_dns.category == CATEGORY_NETWORK
    assert "dns" in res_dns.local_action_hint.lower()

    res_502 = classify_log_event(
        _log_ev("integration:hermes_agent", "HTTP 502 Bad Gateway checking health")
    )
    assert res_502.category == CATEGORY_NETWORK
    assert "502" in res_502.local_action_hint


def test_redactor_schema_keys_entity_ids_and_fake_secrets_file(
    tmp_path: Path,
) -> None:
    """Non-sensitive schema keys, HA entity IDs, and secrets.fake.yaml placeholders do not false-block."""
    assert is_non_sensitive_key("user_id") is True
    assert is_non_sensitive_key("server_type") is True
    assert is_non_sensitive_key("auth_mode") is True

    # Harvested secrets embedded in entity IDs are caught (no entity prefix exemption); YAML keys stay exempt
    assert harvested_literal_matches("alice1", "entity_id: person.alice1\n") is True
    assert (
        harvested_literal_matches("alice1", "  alice1:\n    enabled: true\n") is False
    )
    assert harvested_literal_matches("alice1", "password: alice1\n") is True

    redactor = PrivacyRedactor({})
    redactor._harvested_sources = {"my_fake_user": "secrets.yaml:demo_user"}
    redactor.register_harvested_literals(["my_fake_user"])

    ok, reasons = redactor.verify_no_leaks("automations.yaml", "user: my_fake_user")
    assert ok is False
    assert "harvested_secret_survived:secrets.yaml:demo_user" in reasons

    # secrets.fake.yaml allows placeholder collisions, still blocks real token patterns
    (tmp_path / "secrets.fake.yaml").write_text(
        "demo_user: my_fake_user\n", encoding="utf-8"
    )
    res = collect_sanitized_config_files(
        tmp_path,
        use_gitignore=False,
        extra_include=["secrets.fake.yaml"],
        redactor=redactor,
        secret_action="block",
    )
    assert "secrets.fake.yaml" in res.files

    real_tok = "ghp_" + "a1b2c3d4e5" * 4
    (tmp_path / "secrets.fake.yaml").write_text(
        f"demo_token: {real_tok}\n", encoding="utf-8"
    )
    try:
        collect_sanitized_config_files(
            tmp_path,
            use_gitignore=False,
            extra_include=["secrets.fake.yaml"],
            redactor=redactor,
            secret_action="block",
        )
        raise AssertionError("Expected ConfigSecretLeakError for real token")
    except ConfigSecretLeakError as err:
        assert any("pattern_survived:github_token" in f for f in err.findings)
