"""Async GitHub REST API client with ETag caching, rate-limit tracking, and circuit breaker."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import aiohttp

from .auth import (
    GitHubAuthManager,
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
        self._repo_cache: dict[str, _ETagEntry] = {}
        self._release_cache: dict[str, _ETagEntry] = {}
        self._template_cache: dict[str, _ETagEntry] = {}
        self._forms_cache: dict[str, _ETagEntry] = {}
        self._issues_cache: dict[str, _ETagEntry] = {}
        self._comments_cache: dict[str, _ETagEntry] = {}
        self._search_cache: dict[str, tuple[datetime, list[dict[str, Any]]]] = {}


















