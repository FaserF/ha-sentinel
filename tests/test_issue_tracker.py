"""Unit tests for official_and_self auto-discovery and built-in GitHub Issue Tracker."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from custom_components.ha_sentinel.const import (
    CONF_DRY_RUN,
    CONF_OWNER_FILTER_MODE,
    OWNER_FILTER_OFFICIAL_AND_SELF,
    TARGET_INTEGRATION,
)
from custom_components.ha_sentinel.discovery import apply_target_policies
from custom_components.ha_sentinel.issue_tracker import (
    async_attach_reaction_comment,
    async_list_target_issues,
    async_search_similar_open_issues,
)
from custom_components.ha_sentinel.models import ReporterStats, TargetInfo, TrackedIssue
from custom_components.ha_sentinel.redactor import PrivacyRedactor


def _make_target(
    domain: str,
    owner: str,
    repo: str,
    *,
    is_faserf: bool = False,
    entry_issues_opt_in: bool | None = None,
    entry_analytics_opt_in: bool | None = None,
) -> TargetInfo:
    return TargetInfo(
        target_key=f"{TARGET_INTEGRATION}:{domain}",
        kind=TARGET_INTEGRATION,
        identifier=domain,
        short_name=domain,
        name=domain.title(),
        version="1.2.3",
        repo_owner=owner,
        repo_name=repo,
        repo_url=f"https://github.com/{owner}/{repo}",
        is_faserf=is_faserf,
        is_official=is_faserf,
        entry_issues_opt_in=entry_issues_opt_in,
        entry_analytics_opt_in=entry_analytics_opt_in,
    )


def test_official_and_self_policy_and_entry_options_precedence() -> None:
    targets = [
        _make_target("openwrt", "FaserF", "ha-openwrt", is_faserf=True),
        _make_target(
            "optout_int",
            "FaserF",
            "ha-optout",
            is_faserf=True,
            entry_issues_opt_in=False,
        ),
        _make_target("other_user_repo", "SomeoneElse", "ha-other", is_faserf=False),
        _make_target("my_fork", "Alice", "ha-alice", is_faserf=False),
    ]
    res = apply_target_policies(
        targets,
        {CONF_OWNER_FILTER_MODE: OWNER_FILTER_OFFICIAL_AND_SELF},
        "Alice",
    )
    assert res["integration:openwrt"].enabled is True
    assert res["integration:optout_int"].enabled is False
    assert res["integration:my_fork"].enabled is True
    assert res["integration:other_user_repo"].enabled is False


@pytest.mark.asyncio
async def test_issue_tracker_list_and_similar_matching() -> None:
    target = _make_target("openwrt", "FaserF", "ha-openwrt", is_faserf=True)
    tracked = TrackedIssue(
        repo="FaserF/ha-openwrt",
        issue_number=42,
        issue_url="https://github.com/FaserF/ha-openwrt/issues/42",
        title="Timeout during ubus refresh",
        target_key=target.target_key,
        instance_id="inst-1",
        created_at="2026-12-22T00:00:00+00:00",
    )
    raw_issues = [
        {
            "number": 42,
            "title": "Timeout during ubus refresh",
            "state": "open",
            "html_url": "https://github.com/FaserF/ha-openwrt/issues/42",
            "comments": 3,
            "labels": [{"name": "bug", "color": "d73a4a"}],
            "updated_at": "2026-12-22T12:00:00Z",
            "user": {"login": "tester"},
        },
        {
            "number": 43,
            "title": "Unrelated styling tweak",
            "state": "open",
            "html_url": "https://github.com/FaserF/ha-openwrt/issues/43",
            "comments": 0,
            "labels": [],
            "updated_at": "2026-12-22T11:00:00Z",
            "user": {"login": "tester"},
        },
    ]
    github = SimpleNamespace(
        async_get_repo_issues=AsyncMock(return_value=(raw_issues, False)),
    )
    store = SimpleNamespace(
        tracked_issues={"FaserF/ha-openwrt#42": tracked},
    )
    coord: Any = SimpleNamespace(
        targets={target.target_key: target},
        github=github,
        store=store,
    )

    listed = await async_list_target_issues(coord, target_key=target.target_key)
    assert len(listed) == 2
    assert listed[0]["is_tracked_by_instance"] is True

    similar = await async_search_similar_open_issues(
        coord, target_key=target.target_key, query="ubus refresh timeout"
    )
    assert len(similar) == 1
    assert similar[0]["number"] == 42


@pytest.mark.asyncio
async def test_attach_reaction_comment_redacts_and_tracks() -> None:
    target = _make_target("openwrt", "FaserF", "ha-openwrt", is_faserf=True)
    redactor = PrivacyRedactor({})
    tracked: dict[str, TrackedIssue] = {}

    def _track(item: TrackedIssue) -> None:
        tracked[f"{item.repo}#{item.issue_number}"] = item

    github = SimpleNamespace(
        async_create_comment=AsyncMock(
            return_value={
                "html_url": "https://github.com/FaserF/ha-openwrt/issues/42#issuecomment-1"
            }
        ),
    )
    store = SimpleNamespace(
        tracked_issues=tracked,
        track_issue=_track,
        async_save=AsyncMock(),
    )
    coord: Any = SimpleNamespace(
        targets={target.target_key: target},
        github=github,
        store=store,
        stats=ReporterStats(),
        redactor=redactor,
        instance_id="inst-abc",
        config={CONF_DRY_RUN: False},
        get_recent_logs=lambda _k: ["ERROR token=ghp_123456789012345678901234567890"],
    )
    hass: Any = SimpleNamespace(data={})

    preview = await async_attach_reaction_comment(
        hass,
        coord,
        target_key=target.target_key,
        issue_number=42,
        note="Happens on reload",
        include_diagnostics=False,
        preview_only=True,
    )
    assert preview["preview_only"] is True
    assert preview["leak_guard_passed"] is True
    assert "Happens on reload" in preview["body"]

    posted = await async_attach_reaction_comment(
        hass,
        coord,
        target_key=target.target_key,
        issue_number=42,
        note="Confirmed here too",
        include_diagnostics=True,
        preview_only=False,
    )
    assert posted["ok"] is True
    assert posted["comment_url"].endswith("#issuecomment-1")
    assert coord.stats.comments_posted == 1
    assert "FaserF/ha-openwrt#42" in tracked
    github.async_create_comment.assert_awaited_once()
