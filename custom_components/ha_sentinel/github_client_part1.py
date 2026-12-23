"""Extracted methods (part 1) for GitHubClient."""

from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from .auth import (
    GitHubAuthError,
    GitHubReauthRequiredError,
)
from .const import LOGGER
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


class _GitHubClientPart1Mixin:
    """Mixin part 1 for GitHubClient."""

    if TYPE_CHECKING:
        _async_read_json: Any
        _auth: Any
        _comments_cache: Any
        _forms_cache: Any
        _issues_cache: Any
        _request_json: Any
        _search_cache: Any
        _template_cache: Any

    async def async_fetch_bug_templates(
        self, owner: str, repo: str
    ) -> list[dict[str, str]]:
        """Fetch raw issue templates from .github/ISSUE_TEMPLATE/ (cached 24h)."""
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._template_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(hours=24):
            return cached.data

        templates: list[dict[str, str]] = []
        try:
            listing, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}/contents/.github/ISSUE_TEMPLATE",
                owner=owner,
                repo=repo,
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("Failed listing issue templates for %s: %s", key, err)
            return cached.data if cached else []

        if listing is _NOT_MODIFIED and cached is not None:
            cached.fetched_at = now
            return cached.data

        if not isinstance(listing, list):
            self._template_cache[key] = _ETagEntry(
                fetched_at=now, data=templates, etag=etag
            )
            return templates

        candidates = [
            item
            for item in listing
            if isinstance(item, dict)
            and item.get("type") == "file"
            and str(item.get("name", "")).lower().endswith((".yml", ".yaml", ".md"))
            and str(item.get("name", "")).lower() != "config.yml"
        ]
        # Prefer bug report templates first
        candidates.sort(
            key=lambda item: (
                0 if "bug" in str(item.get("name", "")).lower() else 1,
                0
                if str(item.get("name", "")).lower().endswith((".yml", ".yaml"))
                else 1,
                str(item.get("name", "")).lower(),
            )
        )

        for item in candidates[:4]:
            path = str(item.get("path", ""))
            name = str(item.get("name", ""))
            if not path:
                continue
            try:
                file_obj = await self._async_read_json(
                    f"/repos/{owner}/{repo}/contents/{path}",
                    owner=owner,
                    repo=repo,
                    allow_404=True,
                )
            except (GitHubAuthError, GitHubAPIError):
                continue
            if isinstance(file_obj, dict) and file_obj.get("content"):
                try:
                    raw = base64.b64decode(str(file_obj["content"])).decode(
                        "utf-8", errors="replace"
                    )
                    templates.append({"name": name, "path": path, "content": raw})
                except ValueError as err:
                    LOGGER.debug("Invalid base64 in template %s/%s: %s", key, path, err)

        self._template_cache[key] = _ETagEntry(
            fetched_at=now, data=templates, etag=etag
        )
        return templates

    async def async_fetch_issue_forms(
        self, owner: str, repo: str
    ) -> list[dict[str, str]]:
        """Fetch modern YAML Issue Forms (.yml/.yaml) from .github/ISSUE_TEMPLATE/ (cached 24h)."""
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._forms_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(hours=24):
            return cached.data

        forms: list[dict[str, str]] = []
        try:
            listing, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}/contents/.github/ISSUE_TEMPLATE",
                owner=owner,
                repo=repo,
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("Failed listing issue forms for %s: %s", key, err)
            return cached.data if cached else []

        if listing is _NOT_MODIFIED and cached is not None:
            cached.fetched_at = now
            return cached.data

        if not isinstance(listing, list):
            self._forms_cache[key] = _ETagEntry(fetched_at=now, data=forms, etag=etag)
            return forms

        candidates = [
            item
            for item in listing
            if isinstance(item, dict)
            and item.get("type") == "file"
            and str(item.get("name", "")).lower().endswith((".yml", ".yaml"))
            and str(item.get("name", "")).lower() != "config.yml"
        ]
        candidates.sort(
            key=lambda item: (
                0 if "bug" in str(item.get("name", "")).lower() else 1,
                str(item.get("name", "")).lower(),
            )
        )

        for item in candidates[:10]:
            path = str(item.get("path", ""))
            name = str(item.get("name", ""))
            if not path:
                continue
            try:
                file_obj = await self._async_read_json(
                    f"/repos/{owner}/{repo}/contents/{path}",
                    owner=owner,
                    repo=repo,
                    allow_404=True,
                )
            except (GitHubAuthError, GitHubAPIError):
                continue
            if isinstance(file_obj, dict) and file_obj.get("content"):
                try:
                    raw = base64.b64decode(str(file_obj["content"])).decode(
                        "utf-8", errors="replace"
                    )
                    forms.append({"name": name, "path": path, "content": raw})
                except ValueError as err:
                    LOGGER.debug("Invalid base64 in form %s/%s: %s", key, path, err)

        self._forms_cache[key] = _ETagEntry(fetched_at=now, data=forms, etag=etag)
        return forms

    async def async_get_repo_issues(
        self, owner: str, repo: str, per_page: int = 100
    ) -> tuple[list[dict[str, Any]], bool]:
        """Fetch open + recently closed issues via ETag-cached REST list (0 Search quota).

        Returns (issues_without_prs, may_have_more).
        """
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._issues_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(minutes=15):
            return cached.data

        try:
            raw, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}/issues",
                owner=owner,
                repo=repo,
                params={
                    "state": "all",
                    "sort": "updated",
                    "direction": "desc",
                    "per_page": per_page,
                },
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
        except (GitHubRateLimitError, GitHubNetworkError):
            if cached is not None:
                return cached.data
            raise
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("Failed listing issues for %s: %s", key, err)
            return cached.data if cached else ([], False)

        if raw is _NOT_MODIFIED and cached is not None:
            cached.fetched_at = now
            return cached.data

        if not isinstance(raw, list):
            return [], False
        issues = [
            item
            for item in raw
            if isinstance(item, dict) and "pull_request" not in item
        ]
        result = (issues, len(raw) >= per_page)
        self._issues_cache[key] = _ETagEntry(fetched_at=now, data=result, etag=etag)
        return result

    async def async_search_issues(
        self,
        owner: str,
        repo: str,
        query: str,
        per_page: int = 15,
    ) -> list[dict[str, Any]]:
        """Search issues in a repository using GitHub Search API (10m cached)."""
        full_q = f"repo:{owner}/{repo} is:issue {query}".strip()
        cache_key = f"{full_q}|{per_page}"
        now = datetime.now(UTC)
        cached = self._search_cache.get(cache_key)
        if cached and (now - cached[0]) < timedelta(minutes=10):
            return cached[1]

        try:
            data = await self._async_read_json(
                "/search/issues",
                owner=owner,
                repo=repo,
                params={
                    "q": full_q,
                    "per_page": per_page,
                    "sort": "updated",
                    "order": "desc",
                },
            )
        except (GitHubRateLimitError, GitHubNetworkError):
            if cached is not None:
                return cached[1]
            raise
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug("GitHub issue search failed for %s/%s: %s", owner, repo, err)
            return []

        items = (
            [item for item in data["items"] if isinstance(item, dict)]
            if isinstance(data, dict) and isinstance(data.get("items"), list)
            else []
        )
        self._search_cache[cache_key] = (now, items)
        return items

    async def async_get_issue_comments(
        self,
        owner: str,
        repo: str,
        issue_number: int,
    ) -> list[dict[str, Any]]:
        """Fetch comments on an existing issue (10m ETag cached, up to 50)."""
        key = f"{owner}/{repo}#{issue_number}".lower()
        now = datetime.now(UTC)
        cached = self._comments_cache.get(key)
        if cached and (now - cached.fetched_at) < timedelta(minutes=10):
            return cached.data

        try:
            data, etag = await self._async_read_json(
                f"/repos/{owner}/{repo}/issues/{issue_number}/comments",
                owner=owner,
                repo=repo,
                params={"per_page": 50},
                allow_404=True,
                if_none_match=cached.etag if cached else None,
                return_headers=True,
            )
        except (GitHubAuthError, GitHubAPIError) as err:
            LOGGER.debug(
                "Could not fetch comments for %s/%s#%s: %s",
                owner,
                repo,
                issue_number,
                err,
            )
            return cached.data if cached else []

        if data is _NOT_MODIFIED and cached is not None:
            cached.fetched_at = now
            return cached.data

        comments = (
            [c for c in data if isinstance(c, dict)] if isinstance(data, list) else []
        )
        self._comments_cache[key] = _ETagEntry(fetched_at=now, data=comments, etag=etag)
        return comments

    async def async_create_issue(
        self,
        owner: str,
        repo: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
        *,
        account_id: str | None = None,
    ) -> dict[str, Any]:
        """Create a GitHub issue, retrying without labels if permission denies them."""
        token, actor = await self._auth.async_get_token_for_repo(
            owner, repo, account_id=account_id
        )
        payload: dict[str, Any] = {"title": title, "body": body}
        if labels:
            payload["labels"] = labels

        try:
            result = await self._request_json(
                "POST", f"/repos/{owner}/{repo}/issues", token=token, json_body=payload
            )
        except GitHubReauthRequiredError:
            if self._auth.primary_method != "github_app":
                raise
            self._auth.invalidate_app_token()
            token, actor = await self._auth.async_get_token_for_repo(owner, repo)
            result = await self._request_json(
                "POST", f"/repos/{owner}/{repo}/issues", token=token, json_body=payload
            )
        except GitHubAPIError as err:
            if not (labels and ("(403)" in str(err) or "(422)" in str(err))):
                raise
            LOGGER.debug("Retrying issue creation on %s/%s without labels", owner, repo)
            payload.pop("labels", None)
            result = await self._request_json(
                "POST", f"/repos/{owner}/{repo}/issues", token=token, json_body=payload
            )

        if not isinstance(result, dict):
            raise GitHubAPIError("Unexpected non-object response when creating issue")
        result["actor"] = actor
        return result

    async def async_create_comment(
        self,
        owner: str,
        repo: str,
        issue_number: int,
        body: str,
        *,
        account_id: str | None = None,
    ) -> dict[str, Any]:
        """Post a comment on an existing GitHub issue."""
        token, _ = await self._auth.async_get_token_for_repo(
            owner, repo, account_id=account_id
        )
        result = await self._request_json(
            "POST",
            f"/repos/{owner}/{repo}/issues/{issue_number}/comments",
            token=token,
            json_body={"body": body},
        )
        return result if isinstance(result, dict) else {}
