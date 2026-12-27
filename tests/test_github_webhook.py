"""Unit tests for HA Sentinel GitHub Webhook SSoT (Direct+Fan-Out & Relay/Slave)."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.ha_sentinel.const import (
    CONF_GITHUB_PROXY_TOKEN,
    CONF_GITHUB_WEBHOOK_FANOUT_TARGETS,
    CONF_GITHUB_WEBHOOK_ID,
    CONF_GITHUB_WEBHOOK_MODE,
    CONF_GITHUB_WEBHOOK_ONLY,
    CONF_GITHUB_WEBHOOK_SECRET,
    SENTINEL_GITHUB_PROVIDER_KEY,
    WEBHOOK_EVENT_NAME,
)
from custom_components.ha_sentinel.github_proxy import (
    GitHubProxyResult,
    HaSentinelGitHubProvider,
)
from custom_components.ha_sentinel.github_webhook import (
    HaSentinelGitHubWebhookManager,
    compute_hub_signature,
    map_webhook_to_update_entities,
    normalize_github_webhook,
    verify_hub_signature,
)


def _fake_request(body: bytes, headers: dict[str, str]) -> SimpleNamespace:
    async def _read() -> bytes:
        return body

    return SimpleNamespace(read=_read, headers=headers)


def _fake_hass(states: list[SimpleNamespace] | None = None) -> SimpleNamespace:
    bus = MagicMock()
    bus.async_fire = MagicMock()
    services = MagicMock()
    services.async_call = AsyncMock()
    states_obj = SimpleNamespace(async_all=lambda domain="": states or [])
    return SimpleNamespace(bus=bus, services=services, states=states_obj, data={})


def test_hmac_signature_verify() -> None:
    body = b'{"action":"published"}'
    sig = compute_hub_signature("topsecret", body)
    assert verify_hub_signature("topsecret", body, sig) is True
    assert verify_hub_signature("wrong", body, sig) is False
    assert verify_hub_signature("topsecret", body, "bad") is False


def test_normalize_and_dynamic_entity_mapping() -> None:
    payload = {
        "action": "published",
        "repository": {"full_name": "FaserF/ha-sentinel"},
        "release": {
            "tag_name": "v1.3.0",
            "name": "v1.3.0",
            "prerelease": False,
            "draft": False,
            "html_url": "https://github.com/FaserF/ha-sentinel/releases/tag/v1.3.0",
            "body": "Webhook support",
            "assets": [{"name": "ha_sentinel.zip", "size": 42, "digest": "sha256:x"}],
        },
    }
    norm = normalize_github_webhook("release", payload, delivery_id="d1", relay_source="prod")
    assert norm["repo"] == "faserf/ha-sentinel"
    assert norm["tag_name"] == "v1.3.0"
    assert norm["source"] == "webhook"

    states = [
        SimpleNamespace(
            entity_id="update.ha_sentinel",
            attributes={"release_url": "https://github.com/FaserF/ha-sentinel/releases/tag/v1.2.1"},
        ),
        SimpleNamespace(
            entity_id="update.unrelated_device",
            attributes={"release_url": "https://example.com/other"},
        ),
    ]
    hass = _fake_hass(states)
    assert map_webhook_to_update_entities(hass, norm) == ["update.ha_sentinel"]


@pytest.mark.asyncio
async def test_webhook_direct_dedup_bus_and_fanout() -> None:
    states = [
        SimpleNamespace(
            entity_id="update.ha_sentinel",
            attributes={"release_url": "https://github.com/FaserF/ha-sentinel/releases"},
        )
    ]
    hass = _fake_hass(states)
    provider = MagicMock()
    provider.invalidate_repo = MagicMock(return_value=1)
    hass.data[SENTINEL_GITHUB_PROVIDER_KEY] = provider

    posted: list[tuple[str, dict[str, str]]] = []

    class _FakeResp:
        status = 200

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

    class _FakeSession:
        def post(self, url, data=None, headers=None, timeout=None):
            posted.append((url, dict(headers or {})))
            return _FakeResp()

    coord = SimpleNamespace(
        config={
            CONF_GITHUB_WEBHOOK_MODE: "direct",
            CONF_GITHUB_WEBHOOK_ID: "wh-123",
            CONF_GITHUB_WEBHOOK_SECRET: "sec-main",
            CONF_GITHUB_WEBHOOK_ONLY: False,
            CONF_GITHUB_WEBHOOK_FANOUT_TARGETS: [
                {
                    "name": "oracle-hermes",
                    "url": "https://example.invalid/webhook",
                    "secret": "sec-oracle",
                    "events": ["release"],
                    "repos": ["faserf/*"],
                    "enabled": True,
                },
                {
                    "name": "skip-repo",
                    "url": "https://example.invalid/skip",
                    "events": ["release"],
                    "repos": ["other/*"],
                    "enabled": True,
                },
            ],
        },
        auth=SimpleNamespace(_session=_FakeSession()),
    )
    mgr = HaSentinelGitHubWebhookManager(hass, coord)

    body = json.dumps(
        {
            "action": "published",
            "repository": {"full_name": "FaserF/ha-sentinel"},
            "release": {"tag_name": "v1.3.0"},
        }
    ).encode()

    # Invalid signature -> 401
    bad_req = _fake_request(body, {"X-Hub-Signature-256": "sha256=bad", "X-GitHub-Event": "release"})
    bad_resp = await mgr.async_handle_webhook(hass, "wh-123", bad_req)
    assert bad_resp.status == 401

    # Valid signature -> 200, bus event, cache invalidated, 1 fanout scheduled
    good_req = _fake_request(
        body,
        {
            "X-Hub-Signature-256": compute_hub_signature("sec-main", body),
            "X-GitHub-Event": "release",
            "X-GitHub-Delivery": "del-1",
        },
    )
    good_resp = await mgr.async_handle_webhook(hass, "wh-123", good_req)
    assert good_resp.status == 200
    data = json.loads(good_resp.text)
    assert data["mapped_entities"] == 1
    assert data["fanout_scheduled"] == 1
    provider.invalidate_repo.assert_called_once_with("faserf/ha-sentinel")
    hass.bus.async_fire.assert_called_once()
    assert hass.bus.async_fire.call_args.args[0] == WEBHOOK_EVENT_NAME

    await asyncio.sleep(0.05)
    assert len(posted) == 1
    assert posted[0][0] == "https://example.invalid/webhook"
    assert posted[0][1]["X-Hub-Signature-256"] == compute_hub_signature("sec-oracle", body)

    # Duplicate delivery -> ignored
    dup_resp = await mgr.async_handle_webhook(hass, "wh-123", good_req)
    assert json.loads(dup_resp.text)["duplicate"] is True
    assert mgr.dedup_hits == 1


@pytest.mark.asyncio
async def test_webhook_relay_slave_never_fans_out() -> None:
    hass = _fake_hass([])
    coord = SimpleNamespace(
        config={
            CONF_GITHUB_WEBHOOK_MODE: "relay",
            CONF_GITHUB_WEBHOOK_ID: "wh-dev",
            CONF_GITHUB_WEBHOOK_SECRET: "sec-dev",
            CONF_GITHUB_WEBHOOK_ONLY: True,
            CONF_GITHUB_WEBHOOK_FANOUT_TARGETS: [
                {"name": "should-not-fire", "url": "https://example.invalid/x", "enabled": True}
            ],
        },
        auth=SimpleNamespace(_session=MagicMock()),
    )
    mgr = HaSentinelGitHubWebhookManager(hass, coord)
    body = json.dumps({"repository": {"full_name": "FaserF/ha-sentinel"}}).encode()
    req = _fake_request(
        body,
        {
            "X-Hub-Signature-256": compute_hub_signature("sec-dev", body),
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": "del-ping",
        },
    )
    resp = await mgr.async_handle_webhook(hass, "wh-dev", req)
    payload = json.loads(resp.text)
    assert payload["ok"] is True
    assert payload["mode"] == "relay"
    assert payload["fanout_scheduled"] == 0
    assert mgr.health_snapshot()["webhook_only"] is True


def test_github_proxy_bearer_and_invalidation() -> None:
    coord = SimpleNamespace(config={CONF_GITHUB_PROXY_TOKEN: "addon-secret-123"})
    provider = HaSentinelGitHubProvider(coord)
    assert provider.verify_addon_bearer("Bearer addon-secret-123") is True
    assert provider.verify_addon_bearer("Bearer wrong") is False
    assert provider.verify_addon_bearer(None) is False

    provider._response_cache["/repos/FaserF/ha-sentinel/releases/latest"] = (
        999999999.0,
        GitHubProxyResult(200, b"{}", "application/json", {}, "ha_sentinel"),
    )
    assert provider.invalidate_repo("FaserF/ha-sentinel") == 1
    assert provider._response_cache == {}
