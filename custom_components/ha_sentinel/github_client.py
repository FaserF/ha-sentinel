"""Async GitHub REST API client backed by centralized GitHubHttpClient."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import aiohttp

from .auth import (
    GitHubAuthManager,
)
from .github_client_base import (
    GitHubHttpClient,
    GitHubResponseCache,
    GitHubTokenCache,
)
from .github_client_part1 import _GitHubClientPart1Mixin
from .github_client_part2 import _GitHubClientPart2Mixin
from .github_types import (
    ETagEntry as _ETagEntry,
)
from .github_types import (
    RateLimitTracker,
)


class GitHubClient(_GitHubClientPart1Mixin, _GitHubClientPart2Mixin):
    """Async GitHub client injected with HA ClientSession and auth manager."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        auth: GitHubAuthManager,
    ) -> None:
        """Initialize GitHub API client."""
        self._session = session
        self._auth = auth
        self._limits = RateLimitTracker()
        self._response_cache = GitHubResponseCache(max_entries=512)
        self._token_cache = GitHubTokenCache()
        self._http = GitHubHttpClient(
            session,
            user_agent="ha-sentinel",
            cache=self._response_cache,
            token_cache=self._token_cache,
        )
        self._repo_cache: dict[str, _ETagEntry] = {}
        self._release_cache: dict[str, _ETagEntry] = {}
        self._template_cache: dict[str, _ETagEntry] = {}
        self._forms_cache: dict[str, _ETagEntry] = {}
        self._issues_cache: dict[str, _ETagEntry] = {}
        self._comments_cache: dict[str, _ETagEntry] = {}
        self._search_cache: dict[str, tuple[datetime, list[dict[str, Any]]]] = {}

    @property
    def http(self) -> GitHubHttpClient:
        """Return shared centralized GitHubHttpClient instance."""
        return self._http

    @property
    def token_cache(self) -> GitHubTokenCache:
        """Return shared SHA-256 keyed token validation cache."""
        return self._token_cache

    async def async_request_json(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        allow_404: bool = False,
        if_none_match: str | None = None,
        cache_ttl: float = 0.0,
        immutable_cache: bool | None = None,
        stale_on_rate_limit: bool = True,
        return_headers: bool = False,
        timeout_seconds: float | None = 30.0,
    ) -> Any:
        """Execute a GitHub API request via the centralized rate-limited/cached client."""
        tracker = self._http.tracker_for(token)
        try:
            return await self._http.request_json(
                method,
                path,
                token=token,
                params=params,
                json_body=json_body,
                allow_404=allow_404,
                if_none_match=if_none_match,
                cache_ttl=cache_ttl,
                immutable_cache=immutable_cache,
                stale_on_rate_limit=stale_on_rate_limit,
                return_headers=return_headers,
                timeout_seconds=timeout_seconds,
            )
        finally:
            if tracker.core_remaining is not None:
                self._limits.core_remaining = tracker.core_remaining
            if tracker.core_reset is not None:
                self._limits.core_reset = tracker.core_reset
