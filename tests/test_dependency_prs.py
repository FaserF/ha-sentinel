"""Tests for opt-in GitHub dependency PR tracking and update entities."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.ha_sentinel.const import (
    CONF_DEP_PRS_ENABLED,
    CONF_DEP_PRS_MERGE_METHOD,
    CONF_DEP_PRS_POLL_HOURS,
    CONF_DEP_PRS_REPOS,
    DEP_PR_MANAGED_SOURCE,
)
from custom_components.ha_sentinel.dependency_pr_entity import (
    HaSentinelDependencyPRUpdateEntity,
    async_setup_dependency_pr_entities,
)
from custom_components.ha_sentinel.dependency_prs import (
    DependencyPR,
    DependencyPRManager,
    compute_ci_status,
    extract_version_change,
    is_dependency_pr,
    normalize_repos,
)
from custom_components.ha_sentinel.github_types import NOT_MODIFIED
from custom_components.ha_sentinel.update_flow import (
    apply_dependency_prs_options,
    build_dependency_prs_schema,
)
from custom_components.ha_sentinel.update_policy import (
    classify_update_entity,
    evaluate_candidate,
)


def _make_coord(config: dict | None = None) -> MagicMock:
    coord = MagicMock()
    coord.config = dict(config or {})
    coord.auth = MagicMock()
    coord.auth.async_get_token_for_repo = AsyncMock(return_value=("tok", "user"))
    coord.github = MagicMock()
    coord.github.async_request_json = AsyncMock()
    return coord


def _make_pr(**overrides) -> DependencyPR:
    data = {
        "repo": "FaserF/ha-sentinel",
        "number": 42,
        "title": "Bump aiohttp from 3.10.0 to 3.11.0",
        "url": "https://github.com/FaserF/ha-sentinel/pull/42",
        "author": "dependabot[bot]",
        "head_ref": "dependabot/pip/aiohttp-3.11.0",
        "head_sha": "abc123",
        "base_ref": "main",
        "labels": ["dependencies"],
        "draft": False,
        "mergeable": True,
        "mergeable_state": "clean",
        "ci_status": "success",
        "installed_version": "3.10.0",
        "latest_version": "3.11.0",
        "body": "Bumps aiohttp.",
    }
    data.update(overrides)
    return DependencyPR(**data)


def test_is_dependency_pr_detection() -> None:
    assert is_dependency_pr({"user": {"login": "renovate[bot]"}, "head": {"ref": "main"}})
    assert is_dependency_pr({"user": {"login": "Dependabot[Bot]"}, "head": {"ref": "main"}})
    assert is_dependency_pr({"user": {"login": "dev"}, "head": {"ref": "renovate/foo"}})
    assert is_dependency_pr({"user": {"login": "dev"}, "head": {"ref": "dependabot/pip/bar"}})
    assert is_dependency_pr({"user": {"login": "dev"}, "labels": [{"name": "dependencies"}]})
    assert not is_dependency_pr({"user": {"login": "alice"}, "head": {"ref": "feat/new-ui"}, "labels": [{"name": "enhancement"}]})


def test_extract_version_change() -> None:
    assert extract_version_change("Bump aiohttp from 3.10.0 to 3.11.0", 12) == ("3.10.0", "3.11.0")
    assert extract_version_change("Update dependency ruff to v0.9.0", 15) == ("open", "v0.9.0")
    assert extract_version_change("Lock file maintenance", 7) == ("open", "#7")


def test_normalize_repos() -> None:
    assert normalize_repos("FaserF/ha-sentinel\nhttps://github.com/FaserF/ha-openwrt/\nfaserf/ha-sentinel\nbad") == [
        "FaserF/ha-sentinel",
        "FaserF/ha-openwrt",
    ]


def test_compute_ci_status() -> None:
    assert compute_ci_status(None) == "unknown"
    assert compute_ci_status({"check_runs": []}) == "unknown"
    assert compute_ci_status({"check_runs": [{"status": "completed", "conclusion": "success"}, {"status": "completed", "conclusion": "skipped"}]}) == "success"
    assert compute_ci_status({"check_runs": [{"status": "in_progress", "conclusion": None}]}) == "pending"
    assert compute_ci_status({"check_runs": [{"status": "completed", "conclusion": "failure"}]}) == "failure"


@pytest.mark.asyncio
async def test_refresh_fetches_and_uses_etag_cache() -> None:
    hass = MagicMock()
    coord = _make_coord({
        CONF_DEP_PRS_ENABLED: True,
        CONF_DEP_PRS_REPOS: ["FaserF/ha-sentinel"],
        CONF_DEP_PRS_POLL_HOURS: 24,
        CONF_DEP_PRS_MERGE_METHOD: "squash",
    })
    mgr = DependencyPRManager(hass, coord)

    pr_item = {
        "number": 42,
        "title": "Bump aiohttp from 3.10.0 to 3.11.0",
        "html_url": "https://github.com/FaserF/ha-sentinel/pull/42",
        "user": {"login": "dependabot[bot]"},
        "head": {"ref": "dependabot/pip/aiohttp-3.11.0", "sha": "abc123"},
        "base": {"ref": "main"},
        "labels": [{"name": "dependencies"}],
        "draft": False,
        "mergeable": True,
        "mergeable_state": "clean",
    }

    coord.github.async_request_json.side_effect = [
        ([pr_item], '"etag-1"'),
        pr_item,
        {"check_runs": [{"status": "completed", "conclusion": "success"}]},
    ]
    snap = await mgr.async_refresh(force=False)
    assert len(snap["prs"]) == 1
    assert snap["prs"][0]["can_merge"] is True
    assert snap["prs"][0]["ci_status"] == "success"

    # Second call returns 304 NOT_MODIFIED -> keeps cached PR without refetching details
    coord.github.async_request_json.side_effect = [(NOT_MODIFIED, '"etag-1"')]
    snap2 = await mgr.async_refresh(force=False)
    assert len(snap2["prs"]) == 1
    assert snap2["prs"][0]["number"] == 42


@pytest.mark.asyncio
async def test_merge_pr_gates_on_clean_ci_and_mergeability() -> None:
    hass = MagicMock()
    coord = _make_coord({
        CONF_DEP_PRS_ENABLED: True,
        CONF_DEP_PRS_REPOS: ["FaserF/ha-sentinel"],
        CONF_DEP_PRS_MERGE_METHOD: "squash",
    })
    mgr = DependencyPRManager(hass, coord)
    pr = _make_pr()
    mgr._repo_prs["faserf/ha-sentinel"] = [pr]
    mgr._rebuild_pr_map()

    # Refuses failing CI
    coord.github.async_request_json.side_effect = [
        {"state": "open", "draft": False, "mergeable": True, "mergeable_state": "clean", "head": {"sha": "abc123"}},
        {"check_runs": [{"status": "completed", "conclusion": "failure"}]},
    ]
    with pytest.raises(RuntimeError, match="CI status"):
        await mgr.async_merge_pr("FaserF/ha-sentinel", 42)

    # Refuses draft
    coord.github.async_request_json.side_effect = [
        {"state": "open", "draft": True, "mergeable": True, "mergeable_state": "clean", "head": {"sha": "abc123"}},
    ]
    with pytest.raises(RuntimeError, match="draft"):
        await mgr.async_merge_pr("FaserF/ha-sentinel", 42)

    # Merges when clean and CI passes
    coord.github.async_request_json.side_effect = [
        {"state": "open", "draft": False, "mergeable": True, "mergeable_state": "clean", "head": {"sha": "abc123"}},
        {"check_runs": [{"status": "completed", "conclusion": "success"}]},
        {"merged": True, "sha": "def456"},
    ]
    res = await mgr.async_merge_pr("FaserF/ha-sentinel", 42)
    assert res["merged"] is True
    assert mgr.open_prs == {}


def test_update_policy_excludes_dependency_pr_from_auto_install() -> None:
    state = SimpleNamespace(
        entity_id="update.ha_sentinel_dep_pr_42",
        state="on",
        attributes={
            "friendly_name": "ha-sentinel PR #42",
            "managed_source": DEP_PR_MANAGED_SOURCE,
            "dependency_pr": True,
            "installed_version": "3.10.0",
            "latest_version": "3.11.0",
            "supported_features": 17,
        },
    )
    cand = classify_update_entity(state, None)
    assert cand is not None
    assert cand.category == "dependency_pr"
    now = datetime.now(UTC)
    dec = evaluate_candidate(
        cand,
        {"update_manager_preset": "full_autonomous"},
        {},
        now_utc=now,
        now_local=now.astimezone(),
    )
    assert dec.action == "notify_only"
    assert dec.eligible_now is False


def test_entity_features_and_attributes() -> None:
    coord = _make_coord({CONF_DEP_PRS_MERGE_METHOD: "squash"})
    entry = SimpleNamespace(entry_id="e1")
    clean_ent = HaSentinelDependencyPRUpdateEntity(coord, entry, _make_pr())
    assert clean_ent.supported_features & 1  # INSTALL
    assert clean_ent.extra_state_attributes["managed_source"] == DEP_PR_MANAGED_SOURCE
    assert clean_ent.extra_state_attributes["can_merge"] is True

    blocked_ent = HaSentinelDependencyPRUpdateEntity(coord, entry, _make_pr(ci_status="failure"))
    assert not (blocked_ent.supported_features & 1)  # read-only when CI failing
    assert blocked_ent.extra_state_attributes["can_merge"] is False


@pytest.mark.asyncio
async def test_dynamic_entity_setup_adds_and_removes() -> None:
    hass = MagicMock()
    hass.async_create_task = MagicMock(side_effect=lambda coro: coro.close())
    coord = _make_coord({CONF_DEP_PRS_ENABLED: True, CONF_DEP_PRS_REPOS: ["FaserF/ha-sentinel"]})
    mgr = DependencyPRManager(hass, coord)
    coord.dependency_prs = mgr
    entry = SimpleNamespace(entry_id="entry1", runtime_data=coord, async_on_unload=MagicMock())
    added: list = []

    def _add(entities):
        added.extend(entities)

    from unittest.mock import patch

    fake_reg = MagicMock()
    fake_reg.async_get = MagicMock()
    with (
        patch("custom_components.ha_sentinel.dependency_pr_entity.er.async_get", return_value=fake_reg),
        patch("custom_components.ha_sentinel.dependency_pr_entity.er.async_entries_for_config_entry", return_value=[]),
    ):
        await async_setup_dependency_pr_entities(hass, entry, _add)
        pr = _make_pr()
        mgr._repo_prs["faserf/ha-sentinel"] = [pr]
        mgr._rebuild_pr_map()
        mgr._notify_sync()
        assert len(added) == 1

        added[0].entity_id = "update.dep_pr_42"
        mgr._repo_prs["faserf/ha-sentinel"] = []
        mgr._rebuild_pr_map()
        mgr._notify_sync()
        fake_reg.async_remove.assert_called_with("update.dep_pr_42")


def test_options_flow_schema_and_apply() -> None:
    schema = build_dependency_prs_schema({})
    defaults = schema({})
    assert defaults[CONF_DEP_PRS_ENABLED] is False
    assert defaults[CONF_DEP_PRS_POLL_HOURS] == 24
    assert defaults[CONF_DEP_PRS_MERGE_METHOD] == "squash"

    updated = apply_dependency_prs_options(
        {},
        {
            CONF_DEP_PRS_ENABLED: True,
            CONF_DEP_PRS_REPOS: "FaserF/ha-sentinel\nFaserF/ha-openwrt",
            CONF_DEP_PRS_POLL_HOURS: 12,
            CONF_DEP_PRS_MERGE_METHOD: "rebase",
        },
        lambda raw: [x.strip() for x in str(raw).splitlines() if x.strip()],
    )
    assert updated[CONF_DEP_PRS_ENABLED] is True
    assert updated[CONF_DEP_PRS_REPOS] == ["FaserF/ha-sentinel", "FaserF/ha-openwrt"]
    assert updated[CONF_DEP_PRS_POLL_HOURS] == 12
    assert updated[CONF_DEP_PRS_MERGE_METHOD] == "rebase"
