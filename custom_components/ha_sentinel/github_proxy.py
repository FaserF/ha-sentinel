"""Read-only GitHub API proxy shared with FaserF integrations and add-ons."""

from __future__ import annotations

import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import aiohttp
import voluptuous as vol
from aiohttp import web
from homeassistant.components import websocket_api
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .auth import GitHubAuthError
from .const import (
    AUTH_GITHUB_APP,
    CONF_GITHUB_PROXY_TOKEN,
    CONF_SHARE_GITHUB_API,
    DEFAULT_SHARE_GITHUB_API,
    GITHUB_API_BASE,
    GITHUB_PROXY_API_PATH,
    LOGGER,
    SENTINEL_GITHUB_PROVIDER_KEY,
)

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

_ALLOWED_PATH_RES: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"^/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/"
        r"(?:releases(?:/latest|/tags/[A-Za-z0-9_.+-]+)?"
        r"|commits(?:/[A-Za-z0-9_./+-]+)?"
        r"|issues"
        r"|tags"
        r"|contents/[A-Za-z0-9_./+-]+"
        r"|tarball/[A-Za-z0-9_./+-]+)$"
    ),
    re.compile(r"^/rate_limit$"),
)

_REPO_EXTRACT_RE = re.compile(r"^/repos/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/|$)")

_SAFE_RESPONSE_HEADERS: tuple[str, ...] = (
    "etag",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "x-ratelimit-used",
    "retry-after",
    "content-type",
)

_SAFE_RESPONSE_HEADER_NAMES: dict[str, str] = {
    "etag": "ETag",
    "x-ratelimit-limit": "X-RateLimit-Limit",
    "x-ratelimit-remaining": "X-RateLimit-Remaining",
    "x-ratelimit-reset": "X-RateLimit-Reset",
    "x-ratelimit-used": "X-RateLimit-Used",
    "retry-after": "Retry-After",
    "content-type": "Content-Type",
}


def is_allowed_github_proxy_path(path: str) -> bool:
    """Return True if path is a safe, allowlisted read-only GitHub API path."""
    if not path or not path.startswith("/"):
        return False
    if any(ch in path for ch in (" ", "\t", "\r", "\n", "\\", "\x00")):
        return False
    if path.startswith("//"):
        return False
    parts = urlsplit(path)
    if parts.scheme or parts.netloc or parts.fragment:
        return False
    clean_path = parts.path
    if ".." in clean_path.split("/") or "//" in clean_path:
        return False
    return any(regex.match(clean_path) for regex in _ALLOWED_PATH_RES)


@dataclass(slots=True)
class GitHubProxyResult:
    """Sanitized response from HA Sentinel's read-only GitHub proxy."""

    status: int
    body: bytes
    content_type: str
    headers: dict[str, str]
    auth_source: str


_CACHE_TTL_SECONDS = 300.0


class HaSentinelGitHubProvider:
    """In-process & HTTP-backed read-only GitHub API proxy without exposing tokens."""

    def __init__(self, coordinator: HaSentinelCoordinator) -> None:
        """Initialize provider bound to an active HA Sentinel coordinator."""
        self._coordinator = coordinator
        self._response_cache: dict[str, tuple[float, GitHubProxyResult]] = {}

    def invalidate_repo(self, repo: str) -> int:
        """Drop cached proxy responses belonging to owner/repo after a webhook."""
        needle = f"/repos/{repo.strip().lower()}/"
        keys = [k for k in self._response_cache if needle in k.lower()]
        for key in keys:
            self._response_cache.pop(key, None)
        return len(keys)

    def verify_addon_bearer(self, auth_header: str | None) -> bool:
        """Verify optional Bearer token configured for Supervisor add-ons."""
        configured = str(
            self._coordinator.config.get(CONF_GITHUB_PROXY_TOKEN) or ""
        ).strip()
        if not configured or not auth_header:
            return False
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        return hmac.compare_digest(configured, parts[1].strip())

    @property
    def coordinator(self) -> HaSentinelCoordinator:
        """Return backing coordinator."""
        return self._coordinator

    def is_sharing_enabled(self) -> bool:
        """Return True if GitHub API proxy sharing is enabled in options."""
        return bool(
            self._coordinator.config.get(
                CONF_SHARE_GITHUB_API, DEFAULT_SHARE_GITHUB_API
            )
        )

    def is_authenticated(self, repo: str | None = None) -> bool:
        """Return True if at least one GitHub credential appears configured."""
        del repo  # Read-only proxy falls back across configured accounts.
        auth = self._coordinator.auth
        for acct in auth.accounts.values():
            if acct.method == AUTH_GITHUB_APP and acct.app_id and acct.private_key:
                return True
            if acct.token.strip():
                return True
        return False

    async def _resolve_token(self, path: str, repo: str | None) -> str | None:
        auth = self._coordinator.auth
        owner_repo = repo
        if not owner_repo:
            match = _REPO_EXTRACT_RE.match(urlsplit(path).path)
            if match:
                owner_repo = f"{match.group(1)}/{match.group(2)}"
        if owner_repo and "/" in owner_repo:
            owner, name = owner_repo.split("/", 1)
            try:
                token, _ = await auth.async_get_token_for_repo(owner, name)
                if token:
                    return token
            except GitHubAuthError as err:
                LOGGER.debug(
                    "Sentinel proxy repo token lookup failed for %s: %s",
                    owner_repo,
                    err,
                )
        return await auth.async_get_any_read_token()

    async def async_request(
        self,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        repo: str | None = None,
        timeout: float = 15.0,
    ) -> GitHubProxyResult:
        """Execute an allowlisted read-only GET request to api.github.com."""
        if not is_allowed_github_proxy_path(path):
            return GitHubProxyResult(
                status=403,
                body=b'{"error":"path_not_allowed"}',
                content_type="application/json",
                headers={"X-Sentinel-Auth": "denied"},
                auth_source="denied",
            )
        if not self.is_sharing_enabled():
            return GitHubProxyResult(
                status=403,
                body=b'{"error":"proxy_disabled"}',
                content_type="application/json",
                headers={"X-Sentinel-Auth": "disabled"},
                auth_source="disabled",
            )

        now = time.monotonic()
        cached_entry = self._response_cache.get(path)
        if cached_entry and (now - cached_entry[0]) <= _CACHE_TTL_SECONDS:
            cached_res = cached_entry[1]
            hit_hdrs = {**cached_res.headers, "X-Sentinel-Cache": "HIT"}
            return GitHubProxyResult(
                status=cached_res.status,
                body=cached_res.body,
                content_type=cached_res.content_type,
                headers=hit_hdrs,
                auth_source=cached_res.auth_source,
            )

        token = await self._resolve_token(path, repo)
        if not token:
            return GitHubProxyResult(
                status=503,
                body=b'{"error":"sentinel_unauthenticated"}',
                content_type="application/json",
                headers={"X-Sentinel-Auth": "none"},
                auth_source="none",
            )

        req_headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ha-sentinel-proxy",
            "Authorization": f"Bearer {token}",
        }
        if headers:
            for key, val in headers.items():
                lower = key.lower()
                if lower == "if-none-match" and val:
                    req_headers["If-None-Match"] = val
                elif lower == "accept" and val:
                    req_headers["Accept"] = val

        url = f"{GITHUB_API_BASE}{path}"
        session = self._coordinator.auth._session
        async with session.get(
            url,
            headers=req_headers,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as resp:
            body = b"" if resp.status == 304 else await resp.read()
            resp_hdrs_lower: dict[str, str] = {
                str(k).lower(): str(v) for k, v in resp.headers.items()
            }
            out_headers: dict[str, str] = {"X-Sentinel-Auth": "ha_sentinel"}
            for key in _SAFE_RESPONSE_HEADERS:
                hdr_val = resp_hdrs_lower.get(key)
                if hdr_val is not None:
                    out_headers[_SAFE_RESPONSE_HEADER_NAMES[key]] = hdr_val
            content_type = resp_hdrs_lower.get("content-type", "application/json")
            out_headers["X-Sentinel-Cache"] = "MISS"
            result = GitHubProxyResult(
                status=resp.status,
                body=body,
                content_type=content_type,
                headers=out_headers,
                auth_source="ha_sentinel",
            )
            if resp.status == 200 and body:
                self._response_cache[path] = (time.monotonic(), result)
            return result


class HaSentinelGitHubProxyView(HomeAssistantView):
    """Authenticated HA Core HTTP endpoint for Supervisor add-ons."""

    url = GITHUB_PROXY_API_PATH
    name = "api:ha_sentinel:github_proxy"
    requires_auth = False

    async def get(self, request: web.Request) -> web.StreamResponse:
        """Proxy an allowlisted read-only GET request through HA Sentinel."""
        hass: HomeAssistant = request.app["hass"]
        provider: HaSentinelGitHubProvider | None = hass.data.get(
            SENTINEL_GITHUB_PROVIDER_KEY
        )
        if provider is None:
            return web.Response(
                status=503,
                body=b'{"error":"sentinel_unavailable"}',
                content_type="application/json",
                headers={"X-Sentinel-Auth": "none"},
            )
        ha_authed = bool(request.get("hass_user"))
        if not ha_authed and not provider.verify_addon_bearer(
            request.headers.get("Authorization")
        ):
            return web.Response(
                status=401,
                body=b'{"error":"unauthorized"}',
                content_type="application/json",
                headers={"X-Sentinel-Auth": "denied"},
            )
        path = str(request.query.get("path") or "")
        fwd_headers: dict[str, str] = {}
        if if_none_match := request.headers.get("If-None-Match"):
            fwd_headers["If-None-Match"] = if_none_match
        if accept := request.headers.get("Accept"):
            fwd_headers["Accept"] = accept
        res = await provider.async_request(path, headers=fwd_headers)
        if res.status == 304:
            return web.Response(status=304, headers=res.headers)
        return web.Response(
            status=res.status,
            body=res.body,
            headers=res.headers,
        )


def async_register_github_proxy_ws(hass: HomeAssistant) -> None:
    """Register ha_sentinel/github_proxy WebSocket command."""
    websocket_api.async_register_command(hass, ws_github_proxy)


_WS_GITHUB_PROXY_SCHEMA: dict[Any, Any] = {
    vol.Required("type"): "ha_sentinel/github_proxy",
    vol.Required("path"): str,
    vol.Optional("etag"): str,
}


@websocket_api.websocket_command(_WS_GITHUB_PROXY_SCHEMA)
@websocket_api.async_response
async def ws_github_proxy(
    hass: HomeAssistant,
    connection: websocket_api.ActiveConnection,
    msg: dict[str, Any],
) -> None:
    """Proxy an allowlisted read-only GitHub GET request for HA panels."""
    provider: HaSentinelGitHubProvider | None = hass.data.get(
        SENTINEL_GITHUB_PROVIDER_KEY
    )
    if provider is None:
        connection.send_result(
            msg["id"],
            {
                "status": 503,
                "data": None,
                "etag": None,
                "auth_source": "none",
                "rate_limit_remaining": None,
            },
        )
        return
    headers: dict[str, str] = {}
    if etag := msg.get("etag"):
        headers["If-None-Match"] = str(etag)
    try:
        res = await provider.async_request(str(msg["path"]), headers=headers)
    except aiohttp.ClientError as err:
        connection.send_error(msg["id"], "proxy_error", str(err))
        return
    data: Any = None
    if res.status == 200 and res.body:
        try:
            data = json.loads(res.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            data = None
    connection.send_result(
        msg["id"],
        {
            "status": res.status,
            "data": data,
            "etag": res.headers.get("ETag"),
            "auth_source": res.auth_source,
            "rate_limit_remaining": res.headers.get("X-RateLimit-Remaining"),
        },
    )
