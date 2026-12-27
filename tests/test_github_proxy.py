"""Tests for HA Sentinel read-only GitHub API proxy."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from custom_components.ha_sentinel.const import (
    AUTH_PAT,
    CONF_SHARE_GITHUB_API,
    SENTINEL_GITHUB_PROVIDER_KEY,
)
from custom_components.ha_sentinel.github_proxy import (
    HaSentinelGitHubProvider,
    HaSentinelGitHubProxyView,
    is_allowed_github_proxy_path,
    ws_github_proxy,
)
from custom_components.ha_sentinel.models import GitHubAccount


class _FakeResp:
    def __init__(
        self,
        status: int,
        body: bytes = b"[]",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self._body = body
        self.headers = headers or {"Content-Type": "application/json"}

    async def read(self) -> bytes:
        return self._body

    async def __aenter__(self) -> _FakeResp:
        return self

    async def __aexit__(self, *args: object) -> bool:
        return False


def _make_coordinator(
    *,
    share_enabled: bool = True,
    token: str = "test-token-value",
    resp: _FakeResp | None = None,
) -> tuple[SimpleNamespace, MagicMock]:
    session = MagicMock()
    session.get = MagicMock(
        return_value=resp or _FakeResp(200, b'[{"tag_name":"v1.0.0"}]')
    )
    accts = (
        {"primary": GitHubAccount("primary", AUTH_PAT, "tester", token=token)}
        if token
        else {}
    )
    auth = SimpleNamespace(
        _session=session,
        accounts=accts,
        async_get_token_for_repo=AsyncMock(return_value=(token, "pat:tester"))
        if token
        else AsyncMock(return_value=("", "none")),
        async_get_any_read_token=AsyncMock(return_value=token or None),
    )
    coord = SimpleNamespace(
        config={CONF_SHARE_GITHUB_API: share_enabled},
        auth=auth,
    )
    return coord, session


@pytest.mark.parametrize(
    "path",
    [
        "/repos/FaserF/ha-sentinel/releases",
        "/repos/FaserF/ha-sentinel/releases?per_page=30",
        "/repos/FaserF/ha-sentinel/releases/latest",
        "/repos/FaserF/ha-sentinel/releases/tags/v1.2.3",
        "/repos/FaserF/ha-sentinel/commits",
        "/repos/FaserF/ha-sentinel/commits/main",
        "/repos/FaserF/ha-sentinel/issues?state=open&per_page=8",
        "/repos/FaserF/ha-sentinel/tags",
        "/repos/FaserF/ha-sentinel/contents/README.md",
        "/repos/FaserF/ha-sentinel/tarball/main",
        "/rate_limit",
    ],
)
def test_allowlist_permits_read_only_paths(path: str) -> None:
    """Allowlisted read-only endpoints pass validation."""
    assert is_allowed_github_proxy_path(path) is True


@pytest.mark.parametrize(
    "path",
    [
        "",
        "repos/FaserF/ha-sentinel/releases",
        "//evil.example/repos/a/b/releases",
        "https://api.github.com/repos/a/b/releases",
        "/user",
        "/repos/FaserF/ha-sentinel/issues/1/comments",
        "/repos/FaserF/ha-sentinel/../secret/releases",
        "/repos/FaserF/ha-sentinel/releases#frag",
        "/repos/FaserF/ha-sentinel/releases\r\nX-Inject: 1",
        "/repos/FaserF/ha-sentinel/pulls",
    ],
)
def test_allowlist_blocks_disallowed_and_traversal_paths(path: str) -> None:
    """Disallowed endpoints, SSRF, and path traversal are rejected."""
    assert is_allowed_github_proxy_path(path) is False


@pytest.mark.asyncio
async def test_provider_respects_disabled_toggle() -> None:
    """Proxy returns 403 when share_github_api is disabled."""
    coord, session = _make_coordinator(share_enabled=False)
    provider = HaSentinelGitHubProvider(coord)  # type: ignore[arg-type]
    assert provider.is_sharing_enabled() is False
    res = await provider.async_request("/repos/FaserF/ha-sentinel/releases")
    assert res.status == 403
    assert res.headers["X-Sentinel-Auth"] == "disabled"
    session.get.assert_not_called()


@pytest.mark.asyncio
async def test_provider_unauthenticated_returns_503() -> None:
    """Proxy returns 503 with X-Sentinel-Auth: none when unauthenticated."""
    coord, session = _make_coordinator(token="")
    provider = HaSentinelGitHubProvider(coord)  # type: ignore[arg-type]
    assert provider.is_authenticated() is False
    res = await provider.async_request("/repos/FaserF/ha-sentinel/releases")
    assert res.status == 503
    assert res.headers["X-Sentinel-Auth"] == "none"
    session.get.assert_not_called()


@pytest.mark.asyncio
async def test_provider_forwards_etag_and_never_leaks_token() -> None:
    """Proxy forwards If-None-Match, preserves ETag/rate headers, and hides token."""
    fake_resp = _FakeResp(
        200,
        b'[{"tag_name":"v2.0.0"}]',
        headers={
            "Content-Type": "application/json",
            "ETag": '"abc123"',
            "X-RateLimit-Limit": "5000",
            "X-RateLimit-Remaining": "4999",
        },
    )
    coord, session = _make_coordinator(resp=fake_resp)
    provider = HaSentinelGitHubProvider(coord)  # type: ignore[arg-type]
    res = await provider.async_request(
        "/repos/FaserF/ha-sentinel/releases?per_page=1",
        headers={"If-None-Match": '"old-etag"'},
    )
    assert res.status == 200
    assert res.auth_source == "ha_sentinel"
    assert res.headers["ETag"] == '"abc123"'
    assert res.headers["X-RateLimit-Remaining"] == "4999"
    assert res.headers["X-Sentinel-Auth"] == "ha_sentinel"
    assert "Authorization" not in res.headers
    assert b"test-token-value" not in res.body
    _, kwargs = session.get.call_args
    assert kwargs["headers"]["If-None-Match"] == '"old-etag"'
    assert kwargs["headers"]["Authorization"] == "Bearer test-token-value"


@pytest.mark.asyncio
async def test_provider_304_not_modified() -> None:
    """Proxy passes through 304 Not Modified without body."""
    coord, _ = _make_coordinator(resp=_FakeResp(304, b"", headers={"ETag": '"abc123"'}))
    provider = HaSentinelGitHubProvider(coord)  # type: ignore[arg-type]
    res = await provider.async_request(
        "/repos/FaserF/ha-sentinel/releases",
        headers={"If-None-Match": '"abc123"'},
    )
    assert res.status == 304
    assert res.body == b""
    assert res.headers["ETag"] == '"abc123"'


@pytest.mark.asyncio
async def test_http_view_and_ws_handler() -> None:
    """HTTP view and WS command delegate cleanly to provider."""
    coord, _ = _make_coordinator(
        resp=_FakeResp(
            200,
            b'[{"number":1,"title":"Bug"}]',
            headers={"ETag": '"e1"', "X-RateLimit-Remaining": "4990"},
        )
    )
    provider = HaSentinelGitHubProvider(coord)  # type: ignore[arg-type]
    hass = SimpleNamespace(data={SENTINEL_GITHUB_PROVIDER_KEY: provider})

    unauth_req = SimpleNamespace(
        app={"hass": hass},
        query={"path": "/repos/FaserF/ha-sentinel/issues?state=open&per_page=8"},
        headers={},
        get=lambda k, d=None: d,
    )
    view = HaSentinelGitHubProxyView()
    unauth_resp = await view.get(unauth_req)  # type: ignore[arg-type]
    assert unauth_resp.status == 401

    req = SimpleNamespace(
        app={"hass": hass},
        query={"path": "/repos/FaserF/ha-sentinel/issues?state=open&per_page=8"},
        headers={"If-None-Match": '"prev"'},
        get=lambda k, d=None: object() if k == "hass_user" else d,
    )
    http_resp = await view.get(req)  # type: ignore[arg-type]
    assert http_resp.status == 200
    assert http_resp.headers["X-Sentinel-Auth"] == "ha_sentinel"

    conn = MagicMock()
    await ws_github_proxy.__wrapped__(  # type: ignore[attr-defined]
        hass,
        conn,
        {
            "id": 7,
            "type": "ha_sentinel/github_proxy",
            "path": "/repos/FaserF/ha-sentinel/issues?state=open&per_page=8",
        },
    )
    conn.send_result.assert_called_once()
    msg_id, payload = conn.send_result.call_args[0]
    assert msg_id == 7
    assert payload["status"] == 200
    assert payload["auth_source"] == "ha_sentinel"
    assert payload["data"] == [{"number": 1, "title": "Bug"}]
    assert payload["rate_limit_remaining"] == "4990"
