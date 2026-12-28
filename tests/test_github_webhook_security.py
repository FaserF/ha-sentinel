"""Unit tests for GitHub Security Alert webhook routing to AGY Scrum Board."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.ha_sentinel.github_webhook_scrum import (
    SCRUM_WEBHOOK_EVENTS,
    process_github_scrum_event,
)


def _mock_hass() -> MagicMock:
    hass = MagicMock()
    hass.services.has_service = MagicMock(side_effect=lambda d, s: (d, s) == ("agy_headless", "intake_sentinel_scrum_task"))
    hass.services.async_call = AsyncMock()
    return hass


def test_security_events_registered() -> None:
    for ev in ("dependabot_alert", "code_scanning_alert", "secret_scanning_alert"):
        assert ev in SCRUM_WEBHOOK_EVENTS


@pytest.mark.asyncio
async def test_dependabot_high_ready_and_bot_sender_allowed() -> None:
    hass = _mock_hass()
    payload = {
        "action": "created",
        "sender": {"login": "dependabot[bot]", "type": "Bot"},
        "repository": {"full_name": "FaserF/demo"},
        "alert": {
            "number": 42,
            "html_url": "https://github.com/FaserF/demo/security/dependabot/42",
            "dependency": {"package": {"name": "parse5", "ecosystem": "npm"}, "manifest_path": "web/package-lock.json"},
            "security_advisory": {"severity": "high", "summary": "DoS in parse5", "ghsa_id": "GHSA-test"},
            "security_vulnerability": {
                "vulnerable_version_range": "< 8.1.1",
                "first_patched_version": {"identifier": "8.1.1"},
            },
        },
    }
    res = await process_github_scrum_event(hass, {"agy_scrum_enabled": True}, "dependabot_alert", payload)
    assert res["ok"] is True
    assert res["status"] == "planned"
    assert res["priority"] == "P1"
    assert res["auto_plan"] is True
    _dom, svc, call_payload = hass.services.async_call.call_args.args[:3]
    assert svc == "intake_sentinel_scrum_task"
    assert call_payload["dedup_key"] == "gh-alert:FaserF/demo:dependabot:42"
    assert call_payload["issue_url"] == "https://github.com/FaserF/demo/security/dependabot/42"
    assert "issue_number" not in call_payload
    assert call_payload["comment_visibility"] == "internal"


@pytest.mark.asyncio
async def test_dependabot_medium_backlog_and_dismissed_done() -> None:
    hass = _mock_hass()
    med_payload = {
        "action": "created",
        "repository": {"full_name": "FaserF/demo"},
        "alert": {
            "number": 12,
            "html_url": "https://github.com/FaserF/demo/security/dependabot/12",
            "dependency": {"package": {"name": "pillow", "ecosystem": "pip"}, "manifest_path": "requirements.txt"},
            "security_advisory": {"severity": "moderate", "summary": "ImageMath issue"},
            "security_vulnerability": {"vulnerable_version_range": "<= 13.0.0", "first_patched_version": None},
        },
    }
    res = await process_github_scrum_event(hass, {"agy_scrum_enabled": True}, "dependabot_alert", med_payload)
    assert res["status"] == "backlog"
    assert res["priority"] == "P2"
    assert res["auto_plan"] is False

    close_payload = {
        **med_payload,
        "action": "dismissed",
        "alert": {**med_payload["alert"], "dismissed_reason": "not_used", "dismissed_comment": "Unused API"},
    }
    res2 = await process_github_scrum_event(hass, {"agy_scrum_enabled": True}, "dependabot_alert", close_payload)
    assert res2["status"] == "done"
    call_payload = hass.services.async_call.call_args.args[2]
    assert "not_used" in call_payload["comment_body"]
    assert "Unused API" in call_payload["comment_body"]
    assert hass.bus.async_fire.called
    assert hass.bus.async_fire.call_args.args[0] == "ha_sentinel_security_alert"


@pytest.mark.asyncio
async def test_code_scanning_high_vs_medium_and_fixed() -> None:
    hass = _mock_hass()
    base_alert = {
        "number": 7,
        "html_url": "https://github.com/FaserF/demo/security/code-scanning/7",
        "tool": {"name": "CodeQL"},
        "rule": {"id": "py/path-injection", "security_severity_level": "high", "description": "Path injection"},
        "most_recent_instance": {"location": {"path": "app.py", "start_line": 10}, "message": {"text": "Tainted path"}},
    }
    res_hi = await process_github_scrum_event(
        hass,
        {"agy_scrum_enabled": True},
        "code_scanning_alert",
        {"action": "created", "sender": {"login": "github-code-scanning[bot]", "type": "Bot"}, "repository": {"full_name": "FaserF/demo"}, "alert": base_alert},
    )
    assert res_hi["status"] == "planned"
    assert res_hi["priority"] == "P1"

    med_alert = {**base_alert, "rule": {**base_alert["rule"], "security_severity_level": "medium"}}
    res_med = await process_github_scrum_event(
        hass,
        {"agy_scrum_enabled": True},
        "code_scanning_alert",
        {"action": "created", "repository": {"full_name": "FaserF/demo"}, "alert": med_alert},
    )
    assert res_med["status"] == "backlog"
    assert res_med["auto_plan"] is False

    res_fix = await process_github_scrum_event(
        hass,
        {"agy_scrum_enabled": True},
        "code_scanning_alert",
        {"action": "fixed", "repository": {"full_name": "FaserF/demo"}, "alert": base_alert},
    )
    assert res_fix["status"] == "done"


@pytest.mark.asyncio
async def test_secret_scanning_never_forwards_raw_secret() -> None:
    hass = _mock_hass()
    raw_secret = "ghp_" + ("TEST" * 9)
    payload = {
        "action": "created",
        "repository": {"full_name": "FaserF/demo"},
        "alert": {
            "number": 3,
            "html_url": "https://github.com/FaserF/demo/security/secret-scanning/3",
            "secret_type": "github_personal_access_token",
            "secret_type_display_name": "GitHub Personal Access Token",
            "secret": raw_secret,
        },
    }
    res = await process_github_scrum_event(hass, {"agy_scrum_enabled": True}, "secret_scanning_alert", payload)
    assert res["status"] == "planned"
    assert res["priority"] == "P0"
    call_payload = hass.services.async_call.call_args.args[2]
    assert raw_secret not in str(call_payload)

    res_done = await process_github_scrum_event(
        hass,
        {"agy_scrum_enabled": True},
        "secret_scanning_alert",
        {**payload, "action": "resolved", "alert": {**payload["alert"], "resolution": "revoked"}},
    )
    assert res_done["status"] == "done"
    assert raw_secret not in str(hass.services.async_call.call_args.args[2])
