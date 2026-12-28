"""Tests for GitGuardian webhook verification, routing, zero-secret guard, and API poller."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.ha_sentinel.const import (
    CONF_GITGUARDIAN_API_KEY,
    CONF_GITGUARDIAN_POLL_ENABLED,
    CONF_GITGUARDIAN_WEBHOOK_SECRET,
    SECURITY_ALERT_BUS_EVENT,
    SENTINEL_WEBHOOK_MANAGER_KEY,
)
from custom_components.ha_sentinel.gitguardian_webhook import (
    GitGuardianSecurityPoller,
    is_gitguardian_request,
    process_gitguardian_event,
    verify_gitguardian_signature,
)
from custom_components.ha_sentinel.github_webhook import HaSentinelGitHubWebhookManager


def _sign(secret: str, ts: str, body: bytes) -> str:
    digest = hmac.new(f"{ts}{secret}".encode(), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _mock_hass() -> MagicMock:
    hass = MagicMock()
    hass.data = {}
    hass.bus = MagicMock()
    hass.bus.async_fire = MagicMock()
    hass.services.has_service = MagicMock(
        side_effect=lambda d, s: (d, s) == ("agy_headless", "intake_sentinel_scrum_task")
    )
    hass.services.async_call = AsyncMock()
    return hass


def test_verify_gitguardian_signature_valid_invalid_and_replay() -> None:
    secret = "gg-test-secret"
    now = 1_800_000_000.0
    ts = datetime.fromtimestamp(now, tz=UTC).isoformat().replace("+00:00", "Z")
    body = b'{"action":"incident_triggered","incident":{"id":99}}'
    sig = _sign(secret, ts, body)
    assert verify_gitguardian_signature(secret, ts, body, sig, now=now) is True
    assert verify_gitguardian_signature(secret, ts, body, "sha256=deadbeef", now=now) is False
    assert verify_gitguardian_signature(secret, ts, body, sig, now=now + 600) is False
    assert verify_gitguardian_signature(secret, "bad-ts", body, sig, now=now) is False
    assert is_gitguardian_request({"Gitguardian-Signature": sig}) is True
    assert is_gitguardian_request({"X-GitGuardian-Signature": sig}) is True
    assert is_gitguardian_request({"X-Hub-Signature-256": sig}) is False


@pytest.mark.asyncio
async def test_process_gitguardian_event_triggered_and_resolved_no_secret_leak() -> None:
    hass = _mock_hass()
    mgr = MagicMock()
    mgr.security_alerts = {}
    hass.data[SENTINEL_WEBHOOK_MANAGER_KEY] = mgr
    raw_secret_val = "DO_NOT_LEAK_TOKEN_XYZ_123456"
    payload = {
        "action": "incident_triggered",
        "incident": {
            "id": 12345,
            "severity": "high",
            "validity": "valid",
            "status": "triggered",
            "gitguardian_url": "https://dashboard.gitguardian.com/workspace/1/incidents/12345",
            "detector": {"name": "telegram_bot_token", "display_name": "Telegram Bot Token"},
            "match": raw_secret_val,
        },
        "occurrence": {
            "url": "https://github.com/FaserF/demo/blob/main/app.py",
            "file_path": "app.py",
            "line_number": 42,
            "commit_sha": "abcdef1234567890",
            "match": raw_secret_val,
            "pre_line_context": raw_secret_val,
        },
    }
    with (
        patch("custom_components.ha_sentinel.github_webhook_security.persistent_notification.async_create") as pn_create,
        patch("custom_components.ha_sentinel.github_webhook_security.persistent_notification.async_dismiss") as pn_dismiss,
    ):
        res = await process_gitguardian_event(hass, {}, payload)
        assert res["ok"] is True
        assert res["severity"] == "critical"
        assert res["priority"] == "P0"
        assert res["status"] == "planned"
        assert res["auto_plan"] is True
        call_payload = hass.services.async_call.call_args.args[2]
        assert call_payload["dedup_key"] == "gg-alert:12345"
        assert call_payload["repo_full_name"] == "FaserF/demo"
        assert raw_secret_val not in json.dumps(call_payload)
        assert pn_create.called
        assert hass.bus.async_fire.call_args.args[0] == SECURITY_ALERT_BUS_EVENT
        assert "gitguardian:secret:FaserF/demo:12345" in mgr.security_alerts

        res_close = await process_gitguardian_event(
            hass,
            {},
            {"action": "incident_resolved", "incident": {"id": 12345, "detector": {"name": "telegram_bot_token"}}},
        )
        assert res_close["status"] == "done"
        assert pn_dismiss.called


@pytest.mark.asyncio
async def test_webhook_manager_routes_gitguardian_post() -> None:
    hass = _mock_hass()
    coord = MagicMock()
    coord.config = {
        "github_webhook_mode": "direct",
        "github_webhook_id": "wh-1",
        "github_webhook_secret": "gh-sec",
        CONF_GITGUARDIAN_WEBHOOK_SECRET: "gg-sec",
    }
    mgr = HaSentinelGitHubWebhookManager(hass, coord)
    body = json.dumps(
        {"action": "incident_triggered", "incident": {"id": 55, "severity": "high", "validity": "valid"}}
    ).encode("utf-8")
    ts = str(int(datetime.now(tz=UTC).timestamp()))
    req = MagicMock()
    req.read = AsyncMock(return_value=body)
    req.headers = {
        "Gitguardian-Signature": _sign("gg-sec", ts, body),
        "Timestamp": ts,
    }
    resp = await mgr.async_handle_webhook(hass, "wh-1", req)
    assert resp.status == 200
    assert mgr.security_delivery_count == 1
    assert mgr.delivery_count == 1
    # Duplicate ignored
    resp_dup = await mgr.async_handle_webhook(hass, "wh-1", req)
    assert resp_dup.status == 200
    assert mgr.dedup_hits == 1
    # Cancel scheduled background task cleanly
    for t in list(mgr._bg_tasks):
        t.cancel()


@pytest.mark.asyncio
async def test_gitguardian_poller_opens_and_reconciles_closed() -> None:
    hass = _mock_hass()
    session = MagicMock()
    cfg = {
        CONF_GITGUARDIAN_POLL_ENABLED: True,
        CONF_GITGUARDIAN_API_KEY: "gg-api-dummy",
    }
    poller = GitGuardianSecurityPoller(hass, session, cfg)

    resp1 = AsyncMock()
    resp1.status = 200
    resp1.headers = {}
    resp1.json = AsyncMock(return_value=[{"id": 77, "status": "triggered", "severity": "high", "validity": "no_checker"}])
    cm1 = AsyncMock()
    cm1.__aenter__ = AsyncMock(return_value=resp1)
    cm1.__aexit__ = AsyncMock(return_value=False)

    resp2 = AsyncMock()
    resp2.status = 200
    resp2.headers = {}
    resp2.json = AsyncMock(return_value=[])
    cm2 = AsyncMock()
    cm2.__aenter__ = AsyncMock(return_value=resp2)
    cm2.__aexit__ = AsyncMock(return_value=False)

    session.get = MagicMock(side_effect=[cm1, cm2])
    r1 = await poller.async_poll_if_due(force=True)
    assert r1 == {"ok": True, "backend": "rest", "open": 1, "newly_forwarded": 1, "reconciled_closed": 0}
    r2 = await poller.async_poll_if_due(force=True)
    assert r2 == {"ok": True, "backend": "rest", "open": 0, "newly_forwarded": 0, "reconciled_closed": 1}


@pytest.mark.asyncio
async def test_gitguardian_infisical_and_mcphub_fallback() -> None:
    from custom_components.ha_sentinel.gitguardian_webhook import (
        async_resolve_gitguardian_webhook_secret,
    )

    hass = MagicMock()
    hass.data = {}
    hass.bus = MagicMock()
    hass.services.has_service = MagicMock(
        side_effect=lambda d, s: (d, s)
        in {
            ("infisical", "get_secret"),
            ("mcphub", "call_tool"),
            ("agy_headless", "intake_sentinel_scrum_task"),
        }
    )

    async def fake_call(domain, service, data=None, blocking=False, return_response=False):
        if (domain, service) == ("infisical", "get_secret"):
            if data["key"] == "GITGUARDIAN_WEBHOOK_SECRET":
                return {"value": "inf-gg-hmac-secret"}
            return {"value": ""}
        if (domain, service) == ("mcphub", "call_tool"):
            return {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            {
                                "incidents": [
                                    {"id": 314, "status": "triggered", "severity": "high", "validity": "valid"}
                                ],
                                "next_cursor": None,
                            }
                        ),
                    }
                ]
            }
        return None

    hass.services.async_call = AsyncMock(side_effect=fake_call)
    secret = await async_resolve_gitguardian_webhook_secret(hass, {}, fallback="gh-fallback")
    assert secret == "inf-gg-hmac-secret"

    poller = GitGuardianSecurityPoller(hass, MagicMock(), {CONF_GITGUARDIAN_POLL_ENABLED: True})
    assert poller.enabled is True
    res = await poller.async_poll_if_due(force=True)
    assert res == {"ok": True, "backend": "mcphub", "open": 1, "newly_forwarded": 1, "reconciled_closed": 0}
