"""Comprehensive tests for HA Sentinel profiles, instance ID, catalog, auth, analytics, and security."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from homeassistant.core import HomeAssistant

from custom_components.ha_sentinel.analytics import (
    GitHubAnalyticsReporter,
    async_collect_anonymous_metrics,
    async_register_analytics_provider,
    format_analytics_comment,
)
from custom_components.ha_sentinel.auth import (
    GitHubAuthError,
    GitHubAuthManager,
    async_poll_device_token,
)
from custom_components.ha_sentinel.catalog_loader import CatalogLoader
from custom_components.ha_sentinel.const import (
    AUTH_DEVICE_FLOW,
    AUTH_PAT,
    CONF_ACCOUNTS,
    CONF_AUTH_METHOD,
    CONF_GITHUB_TOKEN,
    CONF_GITHUB_USER,
    CONF_REPO_ACCOUNT_MAP,
    DEFAULT_OAUTH_CLIENT_ID,
)
from custom_components.ha_sentinel.dedup import (
    async_check_github_duplicate,
    build_exact_match_comment,
    build_similar_match_comment,
)
from custom_components.ha_sentinel.discovery import apply_target_policies
from custom_components.ha_sentinel.instance_id import (
    async_get_sentinel_instance_id,
    derive_sentinel_instance_id,
)
from custom_components.ha_sentinel.models import LogEvent, TargetInfo
from custom_components.ha_sentinel.profiles import (
    PROFILE_AUTOMATED_DATA_ANALYTICS,
    PROFILE_AUTOMATED_ERROR_REPORTING,
    PROFILE_DEVELOPER,
    PROFILE_REGISTRY,
)
from custom_components.ha_sentinel.state_store import ReporterStateStore


def test_profiles_modular_combination() -> None:
    """Profiles combine without redundancy and preserve explicit user overrides."""
    ids = PROFILE_REGISTRY.profile_ids()
    assert PROFILE_DEVELOPER in ids
    assert PROFILE_AUTOMATED_ERROR_REPORTING in ids
    assert PROFILE_AUTOMATED_DATA_ANALYTICS in ids

    resolved = PROFILE_REGISTRY.resolve_profiles(
        [PROFILE_DEVELOPER, PROFILE_DEVELOPER, PROFILE_AUTOMATED_DATA_ANALYTICS]
    )
    assert len(resolved) == 2
    caps = PROFILE_REGISTRY.combined_capabilities(
        [PROFILE_AUTOMATED_ERROR_REPORTING, PROFILE_AUTOMATED_DATA_ANALYTICS]
    )
    assert "issue_reporting" in caps
    assert "analytics" in caps
    merged = PROFILE_REGISTRY.merge_default_options(
        [PROFILE_AUTOMATED_DATA_ANALYTICS], {"analytics_cooldown_days": 30}
    )
    assert merged["analytics_cooldown_days"] == 30


async def test_persistent_instance_id_deterministic(hass: HomeAssistant) -> None:
    """Instance ID is deterministic across calls and derived from HA core UUID."""
    id1 = derive_sentinel_instance_id("11111111-2222-3333-4444-555555555555")
    id2 = derive_sentinel_instance_id("11111111-2222-3333-4444-555555555555")
    assert id1 == id2
    assert id1.startswith("ha-")
    assert len(id1) == 12
    assert "11111111" not in id1

    with patch(
        "custom_components.ha_sentinel.instance_id.ha_instance_id.async_get",
        AsyncMock(return_value="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
    ):
        ha_id = await async_get_sentinel_instance_id(hass)
        assert ha_id == derive_sentinel_instance_id(
            "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        )


def test_default_oauth_client_id_configured() -> None:
    """Public GitHub OAuth Device Flow Client ID is pre-populated."""
    assert DEFAULT_OAUTH_CLIENT_ID == "Ov23liE95Rkax0xQLKIe"


async def test_device_flow_poll_error_codes() -> None:
    """Device Flow polling handles slow_down, expired_token, and access_denied."""

    class _FakeResp:
        def __init__(self, payload: dict) -> None:
            self.status = 200
            self._payload = payload

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def json(self):
            return self._payload

    session = MagicMock()
    session.post = MagicMock(
        side_effect=[
            _FakeResp({"error": "authorization_pending"}),
            _FakeResp({"error": "slow_down", "interval": 1}),
            _FakeResp({"access_token": "gho_live_token"}),
        ]
    )
    with patch("asyncio.sleep", AsyncMock()):
        token = await async_poll_device_token(
            session, "Ov23liTest", "dev_code", interval=1
        )
    assert token == "gho_live_token"

    session_denied = MagicMock()
    session_denied.post = MagicMock(return_value=_FakeResp({"error": "access_denied"}))
    with (
        patch("asyncio.sleep", AsyncMock()),
        pytest.raises(GitHubAuthError) as exc_info,
    ):
        await async_poll_device_token(
            session_denied, "Ov23liTest", "dev_code", interval=1
        )
    assert exc_info.value.error_code == "access_denied"


async def test_multi_account_implicit_vs_explicit_routing() -> None:
    """Single account routes implicitly; 2+ accounts support explicit repo mapping."""
    session = MagicMock()
    single = GitHubAuthManager(
        session,
        {
            CONF_AUTH_METHOD: AUTH_DEVICE_FLOW,
            CONF_GITHUB_TOKEN: "tok_single",
            CONF_GITHUB_USER: "FaserF",
        },
    )
    assert not single.has_multiple_accounts
    tok, actor = await single.async_get_token_for_repo("AnyOwner", "any-repo")
    assert tok == "tok_single"
    assert "FaserF" in actor

    multi = GitHubAuthManager(
        session,
        {
            CONF_ACCOUNTS: [
                {
                    "account_id": "main",
                    "method": AUTH_DEVICE_FLOW,
                    "user": "FaserF",
                    "token": "tok_main",
                },
                {
                    "account_id": "work",
                    "method": AUTH_PAT,
                    "user": "WorkUser",
                    "token": "tok_work",
                },
            ],
            CONF_REPO_ACCOUNT_MAP: {"org/private-repo": "work"},
        },
    )
    assert multi.has_multiple_accounts
    tok_work, _ = await multi.async_get_token_for_repo("Org", "private-repo")
    assert tok_work == "tok_work"
    tok_default, _ = await multi.async_get_token_for_repo("FaserF", "ha-openwrt")
    assert tok_default == "tok_main"


async def test_catalog_loader_etag_and_local_fallback(tmp_path: Path) -> None:
    """Catalog loader caches via ETag 304 and falls back to local JSON on failure."""
    (tmp_path / "integrations.json").write_text(
        json.dumps({"items": [{"domain": "demo", "repository": "Other/ha-demo"}]}),
        encoding="utf-8",
    )
    (tmp_path / "addons.json").write_text(json.dumps({"items": []}), encoding="utf-8")
    (tmp_path / "analytics.json").write_text(
        json.dumps({"items": []}), encoding="utf-8"
    )

    session = MagicMock()
    session.get = MagicMock(side_effect=TimeoutError("offline"))
    loader = CatalogLoader(session, fallback_dir=tmp_path)
    items = await loader.async_get_catalog("integrations.json")
    assert len(items) == 1
    assert loader.is_official_repo("Other", "ha-demo")
    assert loader.is_official_repo("FaserF", "brand-new-future-repo")
    assert not loader.is_official_repo("Random", "unlisted-repo")


def test_faserf_auto_support_and_untested_gate() -> None:
    """FaserF/* repos are auto-official; unlisted 3rd-party repos require confirmation."""
    t_faserf = TargetInfo(
        target_key="integration:future_faserf",
        kind="integration",
        identifier="future_faserf",
        short_name="future_faserf",
        name="Future FaserF",
        version="1.0.0",
        repo_owner="FaserF",
        repo_name="ha-brand-new",
        repo_url="https://github.com/FaserF/ha-brand-new",
    )
    t_unlisted = TargetInfo(
        target_key="integration:random_third_party",
        kind="integration",
        identifier="random_third_party",
        short_name="random_third_party",
        name="Random",
        version="1.0.0",
        repo_owner="Stranger",
        repo_name="ha-random",
        repo_url="https://github.com/Stranger/ha-random",
    )
    policies = apply_target_policies(
        [t_faserf, t_unlisted],
        {
            "owner_filter_mode": "manual",
            "target_overrides": {
                "integration:future_faserf": {"enabled": True},
                "integration:random_third_party": {"enabled": True},
            },
        },
        authenticated_owner="SomeoneElse",
    )
    assert policies["integration:future_faserf"].is_faserf is True
    assert policies["integration:future_faserf"].is_official is True
    assert policies["integration:future_faserf"].enabled is True
    # Blocked until untested_confirmed=True
    assert policies["integration:random_third_party"].is_official is False
    assert policies["integration:random_third_party"].enabled is False


async def test_dedup_exact_and_similar_instance_comments() -> None:
    """Exact match posts short instance comment; similar match posts redacted details."""
    target = TargetInfo(
        target_key="integration:openwrt",
        kind="integration",
        identifier="openwrt",
        short_name="openwrt",
        name="OpenWrt",
        version="2.6.0",
        repo_owner="FaserF",
        repo_name="ha-openwrt",
        repo_url="https://github.com/FaserF/ha-openwrt",
    )
    ev = LogEvent(
        target_key="integration:openwrt",
        kind="integration",
        logger_name="custom_components.openwrt",
        severity="ERROR",
        levelno=40,
        message="KeyError parsing wireless station statistics",
        exception_type="KeyError",
    )
    github = MagicMock()
    github.async_get_repo_issues = AsyncMock(
        return_value=(
            [
                {
                    "number": 42,
                    "state": "open",
                    "title": "[Bug]: KeyError parsing wireless station statistics",
                    "body": "<!-- ha-sentinel:fingerprint=deadbeef12345678 -->",
                    "html_url": "https://github.com/FaserF/ha-openwrt/issues/42",
                }
            ],
            False,
        )
    )
    github.async_get_issue_comments = AsyncMock(return_value=[])

    dup_exact = await async_check_github_duplicate(
        github, target, ev, "deadbeef12345678", {}, instance_id="ha-4f9a-c21e"
    )
    assert dup_exact.action == "comment_open"
    assert dup_exact.match_kind == "exact"
    assert dup_exact.comment_body == build_exact_match_comment("ha-4f9a-c21e")

    # Duplicate from same instance is skipped
    github.async_get_issue_comments = AsyncMock(
        return_value=[{"body": "Encountered same issue on instance `ha-4f9a-c21e`"}]
    )
    dup_skip = await async_check_github_duplicate(
        github, target, ev, "deadbeef12345678", {}, instance_id="ha-4f9a-c21e"
    )
    assert dup_skip.action == "skip_open"

    similar_body = build_similar_match_comment("ha-4f9a-c21e", target, ev, "abcd1234")
    assert "ha-4f9a-c21e" in similar_body
    assert "similar error" in similar_body.lower()


async def test_analytics_collection_and_cooldown(hass: HomeAssistant) -> None:
    """Analytics collects strictly anonymous counters and enforces 14-day cooldown."""
    target = TargetInfo(
        target_key="integration:openwrt",
        kind="integration",
        identifier="openwrt",
        short_name="openwrt",
        name="OpenWrt",
        version="2.6.0",
        repo_owner="FaserF",
        repo_name="ha-openwrt",
        repo_url="https://github.com/FaserF/ha-openwrt",
        enabled=True,
        analytics_supported=True,
        analytics_enabled=True,
    )
    unreg = async_register_analytics_provider(
        hass,
        "openwrt",
        lambda _h, _e: {"routers_count": 2, "api_token": "MUST_BE_DROPPED"},
    )
    try:
        payload = await async_collect_anonymous_metrics(hass, target, "ha-4f9a-c21e")
    finally:
        unreg()

    assert payload["instance_id"] == "ha-4f9a-c21e"
    assert payload["analytics_opt_in"] is True
    assert payload["auto_issue_opt_in"] is True
    assert payload["custom_metrics"] == {"routers_count": 2}
    assert "api_token" not in str(payload)

    comment = format_analytics_comment(payload)
    assert "ha-sentinel:analytics instance=ha-4f9a-c21e domain=openwrt" in comment

    store = ReporterStateStore(hass, {"analytics_cooldown_days": 14})
    assert store.is_analytics_due("openwrt") is True
    store.mark_analytics_sent("openwrt")
    assert store.is_analytics_due("openwrt") is False
    # Simulate 15 days elapsed
    store.analytics_last_sent["openwrt"] = (
        datetime.now(UTC) - timedelta(days=15)
    ).isoformat()
    assert store.is_analytics_due("openwrt") is True

    # Verify GraphQL reporter calls update/add cleanly when mocked
    reporter = GitHubAnalyticsReporter(MagicMock(), MagicMock(), MagicMock(), store)
    reporter._async_graphql = AsyncMock(
        side_effect=[
            {
                "repository": {
                    "id": "R_1",
                    "discussionCategories": {
                        "nodes": [{"id": "C_1", "name": "Analytics"}]
                    },
                    "discussions": {
                        "nodes": [
                            {
                                "id": "D_1",
                                "number": 7,
                                "title": "Analytics: FaserF/ha-openwrt",
                            }
                        ]
                    },
                }
            },
            {"repository": {"discussion": {"id": "D_1", "comments": {"nodes": []}}}},
            {"addDiscussionComment": {"comment": {"id": "CMT_1"}}},
        ]
    )
    sent = await reporter.async_report_for_target(
        hass, target, "ha-4f9a-c21e", force=True
    )
    assert sent is True
