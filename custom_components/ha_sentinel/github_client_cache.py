"""Shared types, rate-limit tracking, and ETag/immutable caching for GitHub API clients."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2022-11-28"
CORE_MIN_RESERVE = 20
SEARCH_MIN_RESERVE = 2
GRAPHQL_MIN_RESERVE = 20
CIRCUIT_THRESHOLD = 3
CIRCUIT_COOLDOWN = timedelta(minutes=5)
DEFAULT_TOKEN_CACHE_TTL = 6 * 3600
DEFAULT_CACHE_MAX_ENTRIES = 512
DEFAULT_NEGATIVE_404_TTL = 300
IMMUTABLE_GIT_RE = re.compile(
    r"^/repos/[^/]+/[^/]+/git/(commits|trees|blobs)/[0-9a-f]{40}(?:\?.*)?$",
    re.IGNORECASE,
)
_RATE_LIMIT_TEXT_MARKERS = (
    "api rate limit exceeded",
    "secondary rate limit",
    "abuse detection mechanism",
)
NOT_MODIFIED = object()


class GitHubAPIError(Exception):
    """Raised when a GitHub API request fails."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class GitHubAuthError(GitHubAPIError):
    """Raised on authentication/authorization failures."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        error_code: str = "auth_error",
    ) -> None:
        super().__init__(message, status=status)
        self.error_code = error_code


class GitHubReauthRequiredError(GitHubAuthError):
    """Raised when a token is expired, revoked, or missing required scopes."""


class GitHubNetworkError(GitHubAPIError):
    """Raised on transient transport, timeout, or 5xx GitHub errors."""


class GitHubRateLimitError(GitHubAPIError):
    """Raised when GitHub primary or secondary rate limit is reached."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = 403,
        reset_at: datetime | None = None,
        retry_after: int | None = None,
        resource: str = "core",
        is_secondary: bool = False,
    ) -> None:
        super().__init__(message, status=status)
        self.reset_at = reset_at
        self.retry_after = retry_after
        self.resource = resource
        self.is_secondary = is_secondary


@dataclass
class ETagEntry:
    """Cached response payload with ETag, timestamp, and optional immutability."""

    fetched_at: datetime
    data: Any
    etag: str | None = None
    immutable: bool = False
    is_not_found: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "fetched_at": self.fetched_at.isoformat(),
            "data": self.data,
            "etag": self.etag,
            "immutable": self.immutable,
            "is_not_found": self.is_not_found,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> ETagEntry | None:
        ts_raw = raw.get("fetched_at")
        if not isinstance(ts_raw, str):
            return None
        try:
            fetched_at = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            if fetched_at.tzinfo is None:
                fetched_at = fetched_at.replace(tzinfo=UTC)
        except ValueError:
            return None
        etag_raw = raw.get("etag")
        return cls(
            fetched_at=fetched_at,
            data=raw.get("data"),
            etag=str(etag_raw) if etag_raw else None,
            immutable=bool(raw.get("immutable", False)),
            is_not_found=bool(raw.get("is_not_found", False)),
        )


def hash_token(token: str | None) -> str:
    """Return a short SHA-256 fingerprint for safe cache keying (never stores raw token)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16] if token else "anon"


def redact_token(text: str, token: str | None) -> str:
    """Redact raw token material from error messages and log snippets."""
    return text.replace(token, "<REDACTED>") if token and token in text else text


def is_immutable_git_path(path: str) -> bool:
    """Return True for content-addressed Git Data API paths that never mutate."""
    normalized = path.removeprefix(GITHUB_API_BASE)
    if not normalized.startswith("/"):
        normalized = f"/{normalized}"
    return bool(IMMUTABLE_GIT_RE.match(normalized))


def parse_retry_after(
    header_value: str | None, *, now: datetime | None = None
) -> int | None:
    """Parse Retry-After header accepting numeric seconds or RFC 7231 HTTP-date."""
    if not header_value:
        return None
    val = header_value.strip()
    if val.isdigit():
        return max(0, int(val))
    try:
        target = parsedate_to_datetime(val)
        if target.tzinfo is None:
            target = target.replace(tzinfo=UTC)
        ref = now or datetime.now(UTC)
        return max(0, int((target - ref).total_seconds()))
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def classify_resource(path: str) -> str:
    """Map a GitHub API path to its rate-limit resource bucket."""
    normalized = path.removeprefix(GITHUB_API_BASE)
    if normalized.startswith(("/search/", "search/")):
        return "search"
    if normalized.startswith(("/graphql", "graphql")):
        return "graphql"
    return "core"


def is_rate_limit_response(
    status: int,
    headers: Mapping[Any, str],
    body_text: str,
    resource: str,
    remaining: int | None,
) -> tuple[bool, bool]:
    """Return (is_rate_limit, is_secondary) for an HTTP response."""
    if status == 429:
        return True, True
    if status != 403:
        return False, False
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    if lower_headers.get("retry-after"):
        return True, True
    if remaining == 0:
        return True, False
    lower_body = body_text.lower()
    if any(marker in lower_body for marker in _RATE_LIMIT_TEXT_MARKERS):
        return True, ("secondary" in lower_body or "abuse" in lower_body)
    if (
        resource == "search"
        and _safe_int(lower_headers.get("x-ratelimit-remaining")) == 0
    ):
        return True, False
    return False, False


def build_github_headers(
    token: str | None = None,
    *,
    if_none_match: str | None = None,
    user_agent: str = "faserf-github-client/1.0",
) -> dict[str, str]:
    """Build standard GitHub REST API headers."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": user_agent,
    }
    if token:
        headers["Authorization"] = f"token {token}"
    if if_none_match:
        headers["If-None-Match"] = if_none_match
    return headers


class RateLimitTracker:
    """Tracks per-resource GitHub rate limits and transient failure circuit breaker."""

    def __init__(self) -> None:
        self.core_remaining: int | None = None
        self.core_reset: int | None = None
        self.search_remaining: int | None = None
        self.search_reset: int | None = None
        self.graphql_remaining: int | None = None
        self.graphql_reset: int | None = None
        self.consecutive_failures = 0
        self.circuit_open_until: datetime | None = None
        self._resource_cooldown_until: dict[str, datetime] = {}

    @property
    def is_circuit_open(self) -> bool:
        """Return True when transient failure circuit breaker is active."""
        if self.circuit_open_until is None:
            return False
        if datetime.now(UTC) >= self.circuit_open_until:
            self.circuit_open_until = None
            self.consecutive_failures = 0
            return False
        return True

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.circuit_open_until = None

    def record_failure(self) -> None:
        self.consecutive_failures += 1
        if self.consecutive_failures >= CIRCUIT_THRESHOLD:
            self.circuit_open_until = datetime.now(UTC) + CIRCUIT_COOLDOWN

    def record_rate_limit(self, resource: str, reset_at: datetime) -> None:
        current = self._resource_cooldown_until.get(resource)
        if current is None or reset_at > current:
            self._resource_cooldown_until[resource] = reset_at

    def get_remaining(self, resource: str) -> int | None:
        return {
            "search": self.search_remaining,
            "graphql": self.graphql_remaining,
        }.get(resource, self.core_remaining)

    def get_reset(self, resource: str) -> int | None:
        return {
            "search": self.search_reset,
            "graphql": self.graphql_reset,
        }.get(resource, self.core_reset)

    def update_from_headers(self, headers: Mapping[Any, str]) -> None:
        lower = {str(k).lower(): str(v) for k, v in headers.items()}
        resource = lower.get("x-ratelimit-resource", "core").strip().lower()
        rem = _safe_int(lower.get("x-ratelimit-remaining"))
        rst = _safe_int(lower.get("x-ratelimit-reset"))
        if resource == "search":
            if rem is not None:
                self.search_remaining = rem
            if rst is not None:
                self.search_reset = rst
        elif resource == "graphql":
            if rem is not None:
                self.graphql_remaining = rem
            if rst is not None:
                self.graphql_reset = rst
        else:
            if rem is not None:
                self.core_remaining = rem
            if rst is not None:
                self.core_reset = rst

    def check_proactive_limits(self, resource: str) -> None:
        if self.is_circuit_open:
            raise GitHubNetworkError(
                "GitHub API circuit breaker open after repeated failures"
            )
        now = datetime.now(UTC)
        cooldown = self._resource_cooldown_until.get(resource)
        if cooldown is not None:
            if now < cooldown:
                raise GitHubRateLimitError(
                    f"GitHub {resource} API rate-limit cooldown active",
                    reset_at=cooldown,
                    resource=resource,
                )
            self._resource_cooldown_until.pop(resource, None)
        reserve = {"search": SEARCH_MIN_RESERVE, "graphql": GRAPHQL_MIN_RESERVE}.get(
            resource, CORE_MIN_RESERVE
        )
        rem = self.get_remaining(resource)
        rst = self.get_reset(resource)
        if rem is not None and rem < reserve and rst is not None:
            rst_dt = datetime.fromtimestamp(rst, tz=UTC)
            if now < rst_dt:
                raise GitHubRateLimitError(
                    f"GitHub {resource} API quota reserve reached ({rem} remaining)",
                    reset_at=rst_dt,
                    resource=resource,
                )


class GitHubResponseCache:
    """Bounded LRU cache supporting ETags, immutable Git objects, and atomic disk persistence."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_CACHE_MAX_ENTRIES,
        disk_path: str | Path | None = None,
    ) -> None:
        self._max_entries = max(16, max_entries)
        self._disk_path = Path(disk_path) if disk_path is not None else None
        self._entries: OrderedDict[str, ETagEntry] = OrderedDict()
        self._load()

    def _load(self) -> None:
        if self._disk_path is None or not self._disk_path.is_file():
            return
        try:
            raw = json.loads(self._disk_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        entries_raw = raw.get("entries") if isinstance(raw, dict) else None
        if not isinstance(entries_raw, dict):
            return
        for key, item in entries_raw.items():
            if isinstance(item, dict):
                entry = ETagEntry.from_dict(item)
                if entry is not None:
                    self._entries[str(key)] = entry
        self._trim()

    def save(self) -> None:
        if self._disk_path is None:
            return
        payload = {
            "schema_version": 1,
            "entries": {k: v.to_dict() for k, v in self._entries.items()},
        }
        try:
            self._disk_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._disk_path.with_name(f"{self._disk_path.name}.{os.getpid()}.tmp")
            tmp.write_text(
                json.dumps(payload, separators=(",", ":"), ensure_ascii=False),
                encoding="utf-8",
            )
            os.replace(tmp, self._disk_path)
        except OSError:
            return

    def _trim(self) -> None:
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def get(self, key: str) -> ETagEntry | None:
        entry = self._entries.get(key)
        if entry is not None:
            self._entries.move_to_end(key)
        return entry

    def set(self, key: str, entry: ETagEntry, *, persist: bool = False) -> None:
        self._entries[key] = entry
        self._entries.move_to_end(key)
        self._trim()
        if persist:
            self.save()


class GitHubTokenCache:
    """In-memory TTL cache for token metadata/scopes keyed by SHA-256 hash."""

    def __init__(self, ttl_seconds: int = DEFAULT_TOKEN_CACHE_TTL) -> None:
        self._ttl = timedelta(seconds=max(60, ttl_seconds))
        self._entries: dict[str, tuple[datetime, dict[str, Any]]] = {}

    def get(self, token: str) -> dict[str, Any] | None:
        fp = hash_token(token)
        hit = self._entries.get(fp)
        if hit is None:
            return None
        ts, data = hit
        if datetime.now(UTC) - ts >= self._ttl:
            self._entries.pop(fp, None)
            return None
        return dict(data)

    def set(self, token: str, data: dict[str, Any]) -> None:
        self._entries[hash_token(token)] = (datetime.now(UTC), dict(data))

    def invalidate(self, token: str) -> None:
        self._entries.pop(hash_token(token), None)
