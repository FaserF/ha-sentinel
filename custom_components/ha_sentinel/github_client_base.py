"""Centralized async GitHub REST client with coalescing, ETag/immutable cache, and retries."""

from __future__ import annotations

import asyncio
import json
import random
from datetime import UTC, datetime, timedelta
from typing import Any

from .github_client_cache import (
    CIRCUIT_COOLDOWN,
    CIRCUIT_THRESHOLD,
    CORE_MIN_RESERVE,
    DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_NEGATIVE_404_TTL,
    DEFAULT_TOKEN_CACHE_TTL,
    GITHUB_API_BASE,
    GITHUB_API_VERSION,
    GRAPHQL_MIN_RESERVE,
    NOT_MODIFIED,
    SEARCH_MIN_RESERVE,
    ETagEntry,
    GitHubAPIError,
    GitHubAuthError,
    GitHubNetworkError,
    GitHubRateLimitError,
    GitHubReauthRequiredError,
    GitHubResponseCache,
    GitHubTokenCache,
    RateLimitTracker,
    build_github_headers,
    classify_resource,
    hash_token,
    is_immutable_git_path,
    is_rate_limit_response,
    parse_retry_after,
    redact_token,
)

__all__ = [
    "CIRCUIT_COOLDOWN",
    "CIRCUIT_THRESHOLD",
    "CORE_MIN_RESERVE",
    "DEFAULT_CACHE_MAX_ENTRIES",
    "DEFAULT_NEGATIVE_404_TTL",
    "DEFAULT_TOKEN_CACHE_TTL",
    "GITHUB_API_BASE",
    "GITHUB_API_VERSION",
    "GRAPHQL_MIN_RESERVE",
    "NOT_MODIFIED",
    "SEARCH_MIN_RESERVE",
    "ETagEntry",
    "GitHubAPIError",
    "GitHubAuthError",
    "GitHubHttpClient",
    "GitHubNetworkError",
    "GitHubRateLimitError",
    "GitHubReauthRequiredError",
    "GitHubResponseCache",
    "GitHubTokenCache",
    "RateLimitTracker",
    "build_github_headers",
    "classify_resource",
    "hash_token",
    "is_immutable_git_path",
    "is_rate_limit_response",
    "parse_retry_after",
    "redact_token",
]


class GitHubHttpClient:
    """Shared async GitHub REST client with coalescing, ETag/immutable cache, and retries."""

    def __init__(
        self,
        session: Any,
        *,
        user_agent: str = "faserf-github-client/1.0",
        cache: GitHubResponseCache | None = None,
        token_cache: GitHubTokenCache | None = None,
        max_retries: int = 2,
        timeout_seconds: float = 20.0,
    ) -> None:
        self._session = session
        self._user_agent = user_agent
        self._cache = cache or GitHubResponseCache()
        self._token_cache = token_cache or GitHubTokenCache()
        self._limits_by_token: dict[str, RateLimitTracker] = {}
        self._in_flight: dict[str, asyncio.Future[tuple[Any, str | None]]] = {}
        self._max_retries = max(0, max_retries)
        self._timeout_seconds = timeout_seconds

    def tracker_for(self, token: str | None) -> RateLimitTracker:
        fp = hash_token(token)
        tracker = self._limits_by_token.get(fp)
        if tracker is None:
            tracker = RateLimitTracker()
            self._limits_by_token[fp] = tracker
        return tracker

    @property
    def cache(self) -> GitHubResponseCache:
        return self._cache

    @property
    def token_cache(self) -> GitHubTokenCache:
        return self._token_cache

    async def validate_token_cached(
        self,
        token: str,
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Validate a GitHub token via GET /user with SHA-256 keyed TTL caching."""
        if not force:
            cached = self._token_cache.get(token)
            if cached is not None:
                return cached
        import aiohttp

        tracker = self.tracker_for(token)
        tracker.check_proactive_limits("core")
        headers = build_github_headers(token, user_agent=self._user_agent)
        try:
            async with self._session.request(
                "GET",
                f"{GITHUB_API_BASE}/user",
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=self._timeout_seconds),
            ) as resp:
                tracker.update_from_headers(resp.headers)
                if resp.status == 401:
                    self._token_cache.invalidate(token)
                    raise GitHubReauthRequiredError(
                        "GitHub token is invalid or expired", status=401
                    )
                if resp.status in (403, 429):
                    body = await resp.text(encoding="utf-8", errors="replace")
                    is_rl, is_sec = is_rate_limit_response(
                        resp.status,
                        resp.headers,
                        body,
                        "core",
                        tracker.get_remaining("core"),
                    )
                    if is_rl:
                        retry_after = parse_retry_after(resp.headers.get("Retry-After"))
                        rst_ts = tracker.get_reset("core")
                        reset_at = (
                            datetime.fromtimestamp(rst_ts, tz=UTC)
                            if (rst_ts and not is_sec)
                            else datetime.now(UTC)
                            + timedelta(seconds=retry_after or 300)
                        )
                        tracker.record_rate_limit("core", reset_at)
                        raise GitHubRateLimitError(
                            f"GitHub token validation rate limited ({resp.status})",
                            status=resp.status,
                            reset_at=reset_at,
                            retry_after=retry_after,
                            is_secondary=is_sec,
                        )
                if resp.status >= 400:
                    raise GitHubAuthError(
                        f"GitHub token validation failed ({resp.status})",
                        status=resp.status,
                    )
                data = await resp.json(content_type=None)
                raw_scopes = str(resp.headers.get("X-OAuth-Scopes") or "")
                scopes = [s.strip() for s in raw_scopes.split(",") if s.strip()]
                info = {
                    "login": str(data.get("login") or "")
                    if isinstance(data, dict)
                    else "",
                    "scopes": scopes,
                }
                self._token_cache.set(token, info)
                return info
        except (aiohttp.ClientError, TimeoutError) as err:
            tracker.record_failure()
            raise GitHubNetworkError(
                redact_token(f"GitHub token validation network error: {err}", token)
            ) from err

    async def request_json(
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
        timeout_seconds: float | None = None,
    ) -> Any:
        """Execute a GitHub API request with caching, coalescing, and backoff."""
        verb = method.upper()
        is_get = verb == "GET" and params is None and json_body is None
        use_immutable = (
            is_get and is_immutable_git_path(path)
            if immutable_cache is None
            else (is_get and immutable_cache)
        )
        cache_key = f"{hash_token(token)}:{verb}:{path}" if is_get else ""
        cached = self._cache.get(cache_key) if cache_key else None
        now = datetime.now(UTC)

        if cached is not None:
            if use_immutable and cached.immutable and not cached.is_not_found:
                return (cached.data, cached.etag) if return_headers else cached.data
            if cached.is_not_found and allow_404:
                if (now - cached.fetched_at).total_seconds() < DEFAULT_NEGATIVE_404_TTL:
                    return (None, None) if return_headers else None
            elif (
                cache_ttl > 0 and (now - cached.fetched_at).total_seconds() < cache_ttl
            ):
                return (cached.data, cached.etag) if return_headers else cached.data

        effective_etag = if_none_match or (
            cached.etag if cached is not None and not cached.is_not_found else None
        )
        if cache_key and cache_key in self._in_flight:
            result = await asyncio.shield(self._in_flight[cache_key])
            return result if return_headers else result[0]

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[tuple[Any, str | None]] | None = None
        if cache_key:
            fut = loop.create_future()
            self._in_flight[cache_key] = fut

        try:
            payload, etag = await self._execute_with_retries(
                verb,
                path,
                token=token,
                params=params,
                json_body=json_body,
                allow_404=allow_404,
                if_none_match=effective_etag,
                timeout_seconds=timeout_seconds or self._timeout_seconds,
            )
            if payload is NOT_MODIFIED:
                if cached is not None:
                    cached.fetched_at = datetime.now(UTC)
                    if etag:
                        cached.etag = etag
                    self._cache.set(cache_key, cached)
                    out: tuple[Any, str | None] = (
                        (NOT_MODIFIED, etag or cached.etag)
                        if if_none_match is not None and return_headers
                        else (cached.data, etag or cached.etag)
                    )
                else:
                    out = (NOT_MODIFIED, etag)
            elif payload is None and allow_404:
                if cache_key:
                    self._cache.set(
                        cache_key,
                        ETagEntry(
                            fetched_at=datetime.now(UTC), data=None, is_not_found=True
                        ),
                    )
                out = (None, None)
            else:
                if cache_key and (use_immutable or cache_ttl > 0 or etag):
                    self._cache.set(
                        cache_key,
                        ETagEntry(
                            fetched_at=datetime.now(UTC),
                            data=payload,
                            etag=etag,
                            immutable=use_immutable,
                        ),
                        persist=use_immutable,
                    )
                out = (payload, etag)
            if fut is not None and not fut.done():
                fut.set_result(out)
            return out if return_headers else out[0]
        except GitHubRateLimitError:
            if (
                stale_on_rate_limit
                and cached is not None
                and not cached.is_not_found
                and cached.data is not None
            ):
                out = (cached.data, cached.etag)
                if fut is not None and not fut.done():
                    fut.set_result(out)
                return out if return_headers else out[0]
            if fut is not None and not fut.done():
                fut.cancel()
            raise
        except Exception as err:
            if fut is not None and not fut.done():
                fut.set_exception(err)
                fut.exception()
            raise
        finally:
            if cache_key and self._in_flight.get(cache_key) is fut:
                self._in_flight.pop(cache_key, None)

    async def _execute_with_retries(
        self,
        method: str,
        path: str,
        *,
        token: str | None,
        params: dict[str, Any] | None,
        json_body: dict[str, Any] | None,
        allow_404: bool,
        if_none_match: str | None,
        timeout_seconds: float,
    ) -> tuple[Any, str | None]:
        import aiohttp

        tracker = self.tracker_for(token)
        resource = classify_resource(path)
        url = path if path.startswith("http") else f"{GITHUB_API_BASE}{path}"
        headers = build_github_headers(
            token, if_none_match=if_none_match, user_agent=self._user_agent
        )
        attempts = self._max_retries + 1 if method in ("GET", "HEAD") else 1

        for attempt in range(attempts):
            tracker.check_proactive_limits(resource)
            try:
                async with self._session.request(
                    method,
                    url,
                    headers=headers,
                    params=params,
                    json=json_body,
                    timeout=aiohttp.ClientTimeout(total=timeout_seconds),
                ) as resp:
                    tracker.update_from_headers(resp.headers)
                    etag = resp.headers.get("ETag")
                    if resp.status == 304:
                        tracker.record_success()
                        return NOT_MODIFIED, etag
                    if allow_404 and resp.status == 404:
                        tracker.record_success()
                        return None, None
                    if resp.status == 401:
                        if token:
                            self._token_cache.invalidate(token)
                        raise GitHubReauthRequiredError(
                            "GitHub API returned 401 Unauthorized", status=401
                        )
                    if resp.status in (403, 429):
                        body_text = await resp.text(encoding="utf-8", errors="replace")
                        is_rl, is_sec = is_rate_limit_response(
                            resp.status,
                            resp.headers,
                            body_text,
                            resource,
                            tracker.get_remaining(resource),
                        )
                        if is_rl:
                            retry_after = parse_retry_after(
                                resp.headers.get("Retry-After")
                            )
                            rst_ts = tracker.get_reset(resource)
                            reset_at = (
                                datetime.fromtimestamp(rst_ts, tz=UTC)
                                if (rst_ts and not is_sec)
                                else datetime.now(UTC)
                                + timedelta(seconds=retry_after or 300)
                            )
                            tracker.record_rate_limit(resource, reset_at)
                            raise GitHubRateLimitError(
                                f"GitHub API {method} {path} rate limited ({resp.status})",
                                status=resp.status,
                                reset_at=reset_at,
                                retry_after=retry_after,
                                resource=resource,
                                is_secondary=is_sec,
                            )
                        raise GitHubAPIError(
                            f"GitHub API {method} {path} forbidden (403): "
                            f"{redact_token(body_text[:240], token)}",
                            status=403,
                        )
                    if resp.status >= 500:
                        tracker.record_failure()
                        body_text = await resp.text(encoding="utf-8", errors="replace")
                        if attempt + 1 < attempts:
                            await asyncio.sleep(
                                (0.5 * (2**attempt)) + random.uniform(0.0, 0.25)
                            )
                            continue
                        raise GitHubNetworkError(
                            f"GitHub API {method} {path} server error ({resp.status}): "
                            f"{redact_token(body_text[:200], token)}",
                            status=resp.status,
                        )
                    if resp.status >= 400:
                        body_text = await resp.text(encoding="utf-8", errors="replace")
                        raise GitHubAPIError(
                            f"GitHub API {method} {path} failed ({resp.status}): "
                            f"{redact_token(body_text[:240], token)}",
                            status=resp.status,
                        )
                    tracker.record_success()
                    if resp.status == 204:
                        return {}, etag
                    try:
                        return await resp.json(content_type=None), etag
                    except (ValueError, json.JSONDecodeError) as err:
                        raise GitHubAPIError(
                            f"GitHub API {method} {path} returned invalid JSON",
                            status=resp.status,
                        ) from err
            except (aiohttp.ClientError, TimeoutError) as err:
                tracker.record_failure()
                if attempt + 1 < attempts:
                    await asyncio.sleep(
                        (0.5 * (2**attempt)) + random.uniform(0.0, 0.25)
                    )
                    continue
                raise GitHubNetworkError(
                    redact_token(f"GitHub network error on {path}: {err}", token)
                ) from err
        raise GitHubNetworkError(f"GitHub request exhausted retries on {path}")
