"""Extracted methods (part 2) for GitHubClient."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import aiohttp

from .auth import (
    GitHubAuthError,
    GitHubReauthRequiredError,
    RepoNotAuthorizedError,
)
from .const import GITHUB_API_BASE, LOGGER
from .github_types import (
    NOT_MODIFIED as _NOT_MODIFIED,
)
from .github_types import (
    ETagEntry as _ETagEntry,
)
from .github_types import (
    GitHubAPIError,
    GitHubNetworkError,
    GitHubRateLimitError,
)


class _GitHubClientPart2Mixin:
    """Mixin part 2 for GitHubClient."""

    if TYPE_CHECKING:
        _auth: Any
        _limits: Any
        _release_cache: Any
        _repo_cache: Any
        _session: Any

    @property
    def rate_limit_remaining(self) -> int | None:
        """Return remaining GitHub Core API requests."""
        return self._limits.core_remaining

    @rate_limit_remaining.setter
    def rate_limit_remaining(self, value: int | None) -> None:
        self._limits.core_remaining = value

    @property
    def rate_limit_reset(self) -> int | None:
        """Return GitHub Core API rate limit reset epoch."""
        return self._limits.core_reset

    @rate_limit_reset.setter
    def rate_limit_reset(self, value: int | None) -> None:
        self._limits.core_reset = value

    async def async_refresh_rate_limit(self) -> int | None:
        """Fetch /rate_limit to populate core_remaining when not yet known."""
        try:
            token, _ = await self._auth.async_get_token_for_repo(
                "FaserF", "ha-sentinel"
            )
            data = await self._request_json("GET", "/rate_limit", token=token)
            if isinstance(data, dict):
                core = (data.get("resources") or {}).get("core") or {}
                if isinstance(core, dict) and core.get("remaining") is not None:
                    self._limits.core_remaining = int(core["remaining"])
                if isinstance(core, dict) and core.get("reset") is not None:
                    self._limits.core_reset = int(core["reset"])
        except Exception as err:
            LOGGER.debug("Rate limit pre-fetch skipped: %s", err)
        return self._limits.core_remaining

    @property
    def is_circuit_open(self) -> bool:
        return self._limits.is_circuit_open

    def _update_rate_limit(self, headers: Mapping[Any, str]) -> None:
        self._limits.update_from_headers(headers)

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
        if_none_match: str | None = None,
        return_headers: bool = False,
    ) -> Any:
        """Execute a GitHub REST API call and return parsed JSON (or tuple with ETag)."""
        resource = "search" if path.startswith("/search/") else "core"
        self._limits.check_proactive_limits(resource)

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ha-sentinel",
        }
        if token:
            headers["Authorization"] = f"token {token}"
        if if_none_match:
            headers["If-None-Match"] = if_none_match

        url = path if path.startswith("http") else f"{GITHUB_API_BASE}{path}"
        try:
            async with self._session.request(
                method,
                url,
                headers=headers,
                params=params,
                json=json_body,
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                self._limits.update_from_headers(resp.headers)
                if resp.status == 304:
                    self._limits.record_success()
                    return (
                        (_NOT_MODIFIED, resp.headers.get("ETag"))
                        if return_headers
                        else None
                    )
                if allow_404 and resp.status == 404:
                    self._limits.record_success()
                    return (None, None) if return_headers else None
                if resp.status == 401:
                    raise GitHubReauthRequiredError(
                        "GitHub API returned 401 Unauthorized"
                    )
                if resp.status == 429 or (
                    resp.status == 403
                    and (
                        resp.headers.get("Retry-After") is not None
                        or (resource == "search" and self._limits.search_remaining == 0)
                        or (resource == "core" and self._limits.core_remaining == 0)
                    )
                ):
                    retry_raw = resp.headers.get("Retry-After")
                    retry_after = (
                        int(retry_raw) if retry_raw and retry_raw.isdigit() else None
                    )
                    rst_ts = (
                        self._limits.search_reset
                        if resource == "search"
                        else self._limits.core_reset
                    )
                    reset_at = (
                        datetime.fromtimestamp(rst_ts, tz=UTC)
                        if rst_ts
                        else (
                            datetime.now(UTC) + timedelta(seconds=retry_after)
                            if retry_after
                            else datetime.now(UTC) + timedelta(minutes=5)
                        )
                    )
                    raise GitHubRateLimitError(
                        f"GitHub API rate limit exhausted ({resp.status})",
                        reset_at=reset_at,
                        retry_after=retry_after,
                        resource=resource,
                        is_secondary=(resp.status == 429 or retry_after is not None),
                    )
                if resp.status >= 500:
                    self._limits.record_failure()
                    text = await resp.text()
                    raise GitHubNetworkError(
                        f"GitHub API {method} {path} server error ({resp.status}): {text[:200]}"
                    )
                if resp.status >= 400:
                    text = await resp.text()
                    raise GitHubAPIError(
                        f"GitHub API {method} {path} failed ({resp.status}): {text[:240]}"
                    )
                self._limits.record_success()
                payload = {} if resp.status == 204 else await resp.json()
                if return_headers:
                    return payload, resp.headers.get("ETag")
                return payload
        except (aiohttp.ClientError, TimeoutError) as err:
            self._limits.record_failure()
            raise GitHubNetworkError(f"GitHub network error on {path}: {err}") from err

    async def _async_read_json(
        self,
        path: str,
        *,
        owner: str | None = None,
        repo: str | None = None,
        params: dict[str, Any] | None = None,
        allow_404: bool = False,
        if_none_match: str | None = None,
        return_headers: bool = False,
    ) -> Any:
        """Execute a read request using repo token, primary token, or public fallback."""
        token: str | None = None
        if owner and repo:
            try:
                token, _ = await self._auth.async_get_token_for_repo(owner, repo)
            except RepoNotAuthorizedError:
                token = await self._auth.async_get_any_read_token()
        else:
            token = await self._auth.async_get_any_read_token()

        try:
            return await self._request_json(
                "GET",
                path,
                token=token,
                params=params,
                allow_404=allow_404,
                if_none_match=if_none_match,
                return_headers=return_headers,
            )
        except GitHubReauthRequiredError:
            if token and self._auth.primary_method == "github_app":
                self._auth.invalidate_app_token()
                retry_token = await self._auth.async_get_any_read_token()
                return await self._request_json(
                    "GET",
                    path,
                    token=retry_token,
                    params=params,
                    allow_404=allow_404,
                    if_none_match=if_none_match,
                    return_headers=return_headers,
                )
            raise

    async def async_get_repo_info(self, owner: str, repo: str) -> dict[str, Any] | None:
        """Fetch repository metadata (has_issues, archived, default_branch) cached 24h."""
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._repo_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(hours=24):
            return cached.data

        try:
            data, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}",
                owner=owner,
                repo=repo,
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("Failed repo metadata fetch for %s: %s", key, err)
            return cached.data if cached else None

        if data is _NOT_MODIFIED and cached is not None:
            cached.fetched_at = now
            return cached.data
        if not isinstance(data, dict):
            return None
        info = {
            "full_name": data.get("full_name", f"{owner}/{repo}"),
            "has_issues": bool(data.get("has_issues", True)),
            "archived": bool(data.get("archived", False)),
            "disabled": bool(data.get("disabled", False)),
            "default_branch": str(data.get("default_branch", "main")),
            "html_url": str(data.get("html_url", f"https://github.com/{owner}/{repo}")),
            "pushed_at": str(data.get("pushed_at") or ""),
        }
        self._repo_cache[key] = _ETagEntry(fetched_at=now, data=info, etag=etag)
        canonical_key = str(info["full_name"]).lower()
        if canonical_key and canonical_key != key:
            self._repo_cache[canonical_key] = _ETagEntry(
                fetched_at=now, data=info, etag=etag
            )
        return info

    async def async_get_latest_release(self, owner: str, repo: str) -> str | None:
        """Fetch latest release tag name (cached 6h with ETag & stale fallback)."""
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._release_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(hours=6):
            return cached.data

        tag: str | None = None
        etag: str | None = None
        try:
            data, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}/releases/latest",
                owner=owner,
                repo=repo,
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
            if data is _NOT_MODIFIED and cached is not None:
                cached.fetched_at = now
                return cached.data
            if isinstance(data, dict) and data.get("tag_name"):
                tag = str(data["tag_name"])
            else:
                tags = await self._async_read_json(
                    f"/repos/{owner}/{repo}/tags",
                    owner=owner,
                    repo=repo,
                    params={"per_page": 1},
                    allow_404=True,
                )
                if isinstance(tags, list) and tags:
                    tag = str(tags[0].get("name", "")) or None
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("Could not fetch latest release for %s: %s", key, err)
            return cached.data if cached else None

        self._release_cache[key] = _ETagEntry(fetched_at=now, data=tag, etag=etag)
        return tag
