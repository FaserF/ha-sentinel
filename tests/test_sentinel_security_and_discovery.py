"""Tests for HA Sentinel security analyzer, integration discovery, and subentries."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from homeassistant import config_entries
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.ha_sentinel.const import DOMAIN, SUBENTRY_TYPE_REPOSITORY
from custom_components.ha_sentinel.security_analyzer import (
    DynamicSecurityAnalyzer,
    check_manifest_hygiene,
    parse_pypi_requirement,
)


async def test_dynamic_security_analyzer_osv_ghsa_and_hygiene(
    hass: HomeAssistant,
) -> None:
    """Dynamic security analyzer queries OSV.dev, GHSA, releases, and manifest hygiene."""
    assert parse_pypi_requirement("aiohttp==3.9.1") == ("aiohttp", "3.9.1")
    assert parse_pypi_requirement("git+https://github.com/a/b.git") is None

    hygiene = check_manifest_hygiene(
        "bad_comp", {"name": "Bad", "iot_class": "invalid_class"}, None
    )
    assert any("version" in f.title.lower() for f in hygiene)
    assert any("iot_class" in f.title.lower() for f in hygiene)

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
    session.post = MagicMock(
        return_value=_FakeResp(
            200, {"results": [{"vulns": [{"id": "GHSA-test-1234"}]}]}
        )
    )
    session.get = MagicMock(
        side_effect=[
            _FakeResp(
                200,
                [
                    {
                        "ghsa_id": "GHSA-repo-9999",
                        "severity": "critical",
                        "summary": "Critical advisory",
                        "html_url": "https://github.com/advisories/GHSA-repo-9999",
                    }
                ],
            ),
            _FakeResp(
                200,
                {
                    "summary": "Sample OSV vulnerability",
                    "database_specific": {"severity": "HIGH"},
                },
            ),
        ]
    )
    github = MagicMock()
    github.async_get_repo_info = AsyncMock(
        return_value={"archived": True, "html_url": "https://github.com/Foo/bar"}
    )
    github.async_get_latest_release = AsyncMock(return_value="v2.0.0")

    custom_comps = {
        "demo": SimpleNamespace(
            manifest={
                "domain": "demo",
                "name": "Demo",
                "version": "1.0.0",
                "documentation": "https://github.com/Foo/bar",
                "codeowners": ["@Foo"],
                "iot_class": "cloud_polling",
                "requirements": ["urllib3==1.26.5"],
            }
        )
    }
    analyzer = DynamicSecurityAnalyzer(session, github, {})
    with patch(
        "custom_components.ha_sentinel.security_analyzer.async_get_custom_components",
        AsyncMock(return_value=custom_comps),
    ):
        findings = await analyzer.async_scan_all(hass, force=True)

    sources = {f.source for f in findings}
    assert "osv" in sources
    assert "ghsa" in sources
    assert "release" in sources


async def test_integration_discovery_and_untested_warning_gate(
    hass: HomeAssistant,
) -> None:
    """Universal SOURCE_INTEGRATION_DISCOVERY enforces untested-repo confirmation."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN,
        context={"source": config_entries.SOURCE_INTEGRATION_DISCOVERY},
        data={
            "domain": "third_party_demo",
            "name": "Third Party Demo",
            "repository": "Stranger/ha-third-party",
        },
    )
    assert result["type"] == FlowResultType.FORM
    assert result["step_id"] == "discovery_opt_in"

    result2 = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            "auto_reporting": True,
            "diagnostic_reporting": True,
            "untested_repo_confirmed": False,
        },
    )
    assert result2["type"] == FlowResultType.FORM
    assert result2["errors"] == {"base": "untested_repo_confirmation_required"}


async def test_supported_subentry_types_registered(hass: HomeAssistant) -> None:
    """HA 2026.12 native ConfigSubentryFlow is registered for repository subentries."""
    from custom_components.ha_sentinel.config_flow import HaSentinelConfigFlow

    entry = MockConfigEntry(domain=DOMAIN, data={})
    sub_types = HaSentinelConfigFlow.async_get_supported_subentry_types(entry)
    assert SUBENTRY_TYPE_REPOSITORY in sub_types
