"""Typed exceptions and ETag cache entries re-exported from centralized github_client_cache."""

from __future__ import annotations

from .github_client_cache import (
    CIRCUIT_COOLDOWN,
    CIRCUIT_THRESHOLD,
    CORE_MIN_RESERVE,
    NOT_MODIFIED,
    SEARCH_MIN_RESERVE,
    ETagEntry,
    GitHubAPIError,
    GitHubNetworkError,
    GitHubRateLimitError,
    RateLimitTracker,
)

__all__ = [
    "CIRCUIT_COOLDOWN",
    "CIRCUIT_THRESHOLD",
    "CORE_MIN_RESERVE",
    "NOT_MODIFIED",
    "SEARCH_MIN_RESERVE",
    "ETagEntry",
    "GitHubAPIError",
    "GitHubNetworkError",
    "GitHubRateLimitError",
    "RateLimitTracker",
]
