"""Unit tests for HA Sentinel Scrum webhook event router (Hermes parity + RBAC)."""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

from custom_components.ha_sentinel.github_webhook_scrum import (
    is_bot_or_loop,
    is_privileged_author,
    parse_slash_command,
    process_github_scrum_event,
)


def _mock_hass() -> MagicMock:
    hass = MagicMock()
    hass.services.has_service = MagicMock(return_value=True)
    hass.services.async_call = AsyncMock()
    return hass


def test_bot_filter_and_rbac() -> None:
    assert is_bot_or_loop({"sender": {"login": "faserf-hermes-agent[bot]", "type": "Bot"}}) is True
    assert is_bot_or_loop({"sender": {"login": "FaserF", "type": "User"}}) is False
    assert is_bot_or_loop({"sender": {"login": "FaserF"}, "issue": {"title": "Dependency Dashboard"}}) is True
    assert is_privileged_author("OWNER") is True
    assert is_privileged_author("COLLABORATOR") is True
    assert is_privileged_author("CONTRIBUTOR") is False
    assert parse_slash_command("/paseo fix ruff") == "/paseo"
    assert parse_slash_command("/swarm-review please") == "/swarm-review"
    assert parse_slash_command("looks good") is None


def test_scrum_webhook_events_and_hermes_parity() -> None:
    hass = _mock_hass()
    cfg = {"agy_scrum_enabled": True}

    r1 = asyncio.run(process_github_scrum_event(hass, cfg, "issues", {
        "action": "opened", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo", "default_branch": "main"},
        "issue": {"number": 10, "title": "Bug", "body": "Fix it", "labels": [{"name": "status:ai-ready"}]},
    }))
    assert r1["status"] == "planned"

    r2 = asyncio.run(process_github_scrum_event(hass, cfg, "pull_request", {
        "action": "review_requested", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo", "default_branch": "main"},
        "pull_request": {"number": 11, "title": "PR 11", "head": {"ref": "feat/x"}, "html_url": "https://github.com/FaserF/demo/pull/11"},
    }))
    assert r2["skill_preset"] == "/swarm-review"

    r3 = asyncio.run(process_github_scrum_event(hass, cfg, "pull_request_review_comment", {
        "action": "created", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo"},
        "pull_request": {"number": 11, "title": "PR 11", "head": {"ref": "feat/x"}},
        "comment": {"body": "Please fix ruff lint formatting here"},
    }))
    assert r3["executor"] == "paseo"

    r4_denied = asyncio.run(process_github_scrum_event(hass, cfg, "issue_comment", {
        "action": "created", "sender": {"login": "stranger", "type": "User"},
        "repository": {"full_name": "FaserF/demo"}, "issue": {"number": 10, "title": "Bug"},
        "comment": {"body": "/autofix", "author_association": "NONE"},
    }))
    assert r4_denied["rejected"] == "rbac_denied"

    r4_ok = asyncio.run(process_github_scrum_event(hass, cfg, "issue_comment", {
        "action": "created", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo"}, "issue": {"number": 10, "title": "Bug"},
        "comment": {"body": "/agy investigate deeply", "author_association": "OWNER"},
    }))
    assert r4_ok["executor"] == "agy"

    r5 = asyncio.run(process_github_scrum_event(hass, cfg, "workflow_run", {
        "action": "completed", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo", "default_branch": "main"},
        "workflow_run": {"id": 999, "name": "CI", "conclusion": "failure", "head_branch": "main"},
    }))
    assert r5["executor"] == "paseo"

    r6 = asyncio.run(process_github_scrum_event(hass, cfg, "projects_v2_item", {
        "action": "edited", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo"},
        "projects_v2_item": {"content_node_id": "I_1"},
        "changes": {"field_value": {"to": {"name": "In Review"}}},
    }))
    assert r6["status"] == "in_review"

    r7 = asyncio.run(process_github_scrum_event(hass, cfg, "push", {
        "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo", "default_branch": "main"},
        "ref": "refs/heads/feat/x", "after": "abcdef1234567890",
        "head_commit": {"message": "feat: progress"},
    }))
    assert r7["sha"] == "abcdef1"

    r8 = asyncio.run(process_github_scrum_event(hass, cfg, "release", {
        "action": "published", "sender": {"login": "FaserF", "type": "User"},
        "repository": {"full_name": "FaserF/demo", "default_branch": "main"},
        "release": {"tag_name": "v1.2.3", "prerelease": False, "html_url": "https://github.com/FaserF/demo/releases/tag/v1.2.3"},
    }))
    assert r8["version"] == "1.2.3"
    assert r8["channel"] == "stable"
