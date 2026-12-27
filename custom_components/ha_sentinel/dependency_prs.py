"""Opt-in GitHub Dependency PR tracker, CI gate, and merge helper for HA Sentinel."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.event import async_track_time_interval

from .const import (
    CONF_DEP_PRS_ENABLED,
    CONF_DEP_PRS_MERGE_METHOD,
    CONF_DEP_PRS_POLL_HOURS,
    CONF_DEP_PRS_REPOS,
    DEFAULT_DEP_PRS_ENABLED,
    DEFAULT_DEP_PRS_MERGE_METHOD,
    DEFAULT_DEP_PRS_POLL_HOURS,
    DEP_PR_MANAGED_SOURCE,
    DEP_PRS_MERGE_METHODS,
    LOGGER,
)
from .github_types import NOT_MODIFIED

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

DEPENDENCY_BOT_LOGINS = frozenset(
    {
        "renovate[bot]",
        "dependabot[bot]",
        "dependabot-preview[bot]",
        "app/renovate",
        "app/dependabot",
        "faserf-renovate[bot]",
    }
)
DEPENDENCY_BRANCH_PREFIXES = ("renovate/", "dependabot/")
DEPENDENCY_LABELS = frozenset({"dependencies", "renovate", "dependabot", "dep-bump"})

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_BUMP_RE = re.compile(
    r"\bbump\s+.+?\s+from\s+([^\s]+)\s+to\s+([^\s]+)",
    re.IGNORECASE,
)
_UPDATE_TO_RE = re.compile(
    r"\bupdate\s+.+?\s+to\s+([^\s]+)",
    re.IGNORECASE,
)
_CLEAN_MERGE_STATES = frozenset({"clean", "has_hooks"})
_PASSING_CONCLUSIONS = frozenset({"success", "neutral", "skipped"})
_FAILING_CONCLUSIONS = frozenset(
    {"failure", "cancelled", "timed_out", "action_required", "startup_failure"}
)


@dataclass
class DependencyPR:
    """Normalized open dependency pull request exposed as an update.* entity."""

    repo: str
    number: int
    title: str
    url: str
    author: str
    head_ref: str
    head_sha: str
    base_ref: str
    labels: list[str] = field(default_factory=list)
    draft: bool = False
    mergeable: bool | None = None
    mergeable_state: str = "unknown"
    ci_status: str = "unknown"  # success | pending | failure | unknown
    installed_version: str = "open"
    latest_version: str = ""
    body: str = ""
    created_at: str = ""
    updated_at: str = ""

    @property
    def key(self) -> str:
        """Stable key identifying this PR across refreshes."""
        return f"{self.repo.lower()}#{self.number}"

    @property
    def slug(self) -> str:
        """Filesystem/entity-safe unique suffix for this PR."""
        clean = re.sub(r"[^a-z0-9]+", "_", self.repo.lower()).strip("_")
        return f"dep_pr_{clean}_{self.number}"

    @property
    def can_merge(self) -> bool:
        """True only when non-draft, cleanly mergeable, and CI checks pass."""
        if self.draft:
            return False
        if self.mergeable is not True:
            return False
        if self.mergeable_state.lower() not in _CLEAN_MERGE_STATES:
            return False
        return self.ci_status == "success"

    def to_dict(self) -> dict[str, Any]:
        """Serialize for WebSocket API and panel UI."""
        data = asdict(self)
        data["key"] = self.key
        data["slug"] = self.slug
        data["can_merge"] = self.can_merge
        data["managed_source"] = DEP_PR_MANAGED_SOURCE
        return data


def normalize_repos(raw: Any) -> list[str]:
    """Validate and deduplicate owner/repo strings."""
    items = raw if isinstance(raw, list) else re.split(r"[,\n]+", str(raw or ""))
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        repo = str(item or "").strip().strip("/")
        if repo.startswith("https://github.com/"):
            repo = repo.removeprefix("https://github.com/").strip("/")
        if _REPO_RE.match(repo) and repo.lower() not in seen:
            seen.add(repo.lower())
            out.append(repo)
    return out


def is_dependency_pr(pr_data: dict[str, Any]) -> bool:
    """Return True if a GitHub PR dict matches Renovate/Dependabot heuristics."""
    user = pr_data.get("user") or {}
    login = str(user.get("login") or "").strip().lower()
    if login in DEPENDENCY_BOT_LOGINS:
        return True
    head = pr_data.get("head") or {}
    head_ref = str(head.get("ref") or "").strip().lower()
    if head_ref.startswith(DEPENDENCY_BRANCH_PREFIXES):
        return True
    labels = {
        str(lbl.get("name") or "").strip().lower()
        for lbl in (pr_data.get("labels") or [])
        if isinstance(lbl, dict)
    }
    return bool(labels & DEPENDENCY_LABELS)


def extract_version_change(title: str, number: int) -> tuple[str, str]:
    """Parse (installed_version, latest_version) from common bot PR titles."""
    text = str(title or "").strip()
    m = _BUMP_RE.search(text)
    if m:
        return m.group(1).strip("`'\""), m.group(2).strip("`'\"")
    m = _UPDATE_TO_RE.search(text)
    if m:
        return "open", m.group(1).strip("`'\"")
    return "open", f"#{number}"


def compute_ci_status(check_runs_payload: Any) -> str:
    """Aggregate GitHub check-runs payload into success | pending | failure | unknown."""
    runs = (
        check_runs_payload.get("check_runs")
        if isinstance(check_runs_payload, dict)
        else None
    )
    if not isinstance(runs, list) or not runs:
        return "unknown"
    has_pending = False
    for run in runs:
        if not isinstance(run, dict):
            continue
        status = str(run.get("status") or "").lower()
        conclusion = str(run.get("conclusion") or "").lower()
        if status != "completed":
            has_pending = True
            continue
        if conclusion in _FAILING_CONCLUSIONS:
            return "failure"
        if conclusion and conclusion not in _PASSING_CONCLUSIONS:
            has_pending = True
    return "pending" if has_pending else "success"


class DependencyPRManager:
    """Polls configured GitHub repos for open dependency PRs and manages merges."""

    def __init__(self, hass: HomeAssistant, coordinator: HaSentinelCoordinator) -> None:
        self._hass = hass
        self._coord = coordinator
        self._unsub_timer: Callable[[], None] | None = None
        self._sync_callbacks: list[Callable[[], None]] = []
        self._etags: dict[str, str] = {}
        self._repo_prs: dict[str, list[DependencyPR]] = {}
        self._prs: dict[str, DependencyPR] = {}
        self._last_checked_at: str | None = None
        self._last_error: str | None = None
        self._lock = asyncio.Lock()
        self._configured_poll_hours: int = DEFAULT_DEP_PRS_POLL_HOURS

    @property
    def enabled(self) -> bool:
        return bool(self._coord.config.get(CONF_DEP_PRS_ENABLED, DEFAULT_DEP_PRS_ENABLED))

    @property
    def repos(self) -> list[str]:
        return normalize_repos(self._coord.config.get(CONF_DEP_PRS_REPOS) or [])

    @property
    def poll_hours(self) -> int:
        raw = self._coord.config.get(CONF_DEP_PRS_POLL_HOURS, DEFAULT_DEP_PRS_POLL_HOURS)
        try:
            return max(1, min(168, int(raw)))
        except (TypeError, ValueError):
            return DEFAULT_DEP_PRS_POLL_HOURS

    @property
    def merge_method(self) -> str:
        raw = str(
            self._coord.config.get(CONF_DEP_PRS_MERGE_METHOD) or DEFAULT_DEP_PRS_MERGE_METHOD
        ).strip().lower()
        return raw if raw in DEP_PRS_MERGE_METHODS else DEFAULT_DEP_PRS_MERGE_METHOD

    @property
    def open_prs(self) -> dict[str, DependencyPR]:
        """Return currently tracked open dependency PRs keyed by repo#number."""
        return dict(self._prs)

    def register_sync_callback(self, callback: Callable[[], None]) -> Callable[[], None]:
        """Register a listener invoked whenever the open PR map changes."""
        self._sync_callbacks.append(callback)

        def _unsub() -> None:
            if callback in self._sync_callbacks:
                self._sync_callbacks.remove(callback)

        return _unsub

    def _notify_sync(self) -> None:
        for cb in list(self._sync_callbacks):
            try:
                cb()
            except Exception as err:
                LOGGER.debug("Dependency PR sync callback failed: %s", err)

    async def async_setup(self) -> None:
        """Schedule periodic dependency PR polling."""
        self._reschedule_timer()

    async def async_shutdown(self) -> None:
        """Cancel scheduled polling timer."""
        if self._unsub_timer is not None:
            self._unsub_timer()
            self._unsub_timer = None

    def _reschedule_timer(self) -> None:
        if self._unsub_timer is not None:
            self._unsub_timer()
            self._unsub_timer = None
        hours = self.poll_hours
        self._configured_poll_hours = hours
        self._unsub_timer = async_track_time_interval(
            self._hass,
            self._async_tick,
            timedelta(hours=hours),
            cancel_on_shutdown=True,
        )

    async def _async_tick(self, _now: Any = None) -> None:
        if self.enabled and self.repos:
            await self.async_refresh(force=False)

    def reconfigure(self) -> None:
        """Apply updated options (reschedule timer & prune removed repos)."""
        if self.poll_hours != self._configured_poll_hours:
            self._reschedule_timer()
        if not self.enabled:
            if self._prs or self._repo_prs:
                self._prs.clear()
                self._repo_prs.clear()
                self._notify_sync()
            return
        allowed = {r.lower() for r in self.repos}
        changed = False
        for repo_key in list(self._repo_prs):
            if repo_key not in allowed:
                self._repo_prs.pop(repo_key, None)
                self._etags.pop(repo_key, None)
                changed = True
        if changed:
            self._rebuild_pr_map()
            self._notify_sync()

    def _rebuild_pr_map(self) -> None:
        merged: dict[str, DependencyPR] = {}
        for pr_list in self._repo_prs.values():
            for pr in pr_list:
                merged[pr.key] = pr
        self._prs = merged

    async def _fetch_token(self, owner: str, repo: str) -> str | None:
        token, _ = await self._coord.auth.async_get_token_for_repo(owner, repo)
        return token

    async def _fetch_repo_prs(
        self, full_repo: str, *, force: bool = False
    ) -> list[DependencyPR]:
        owner, repo = full_repo.split("/", 1)
        repo_key = full_repo.lower()
        token = await self._fetch_token(owner, repo)
        etag = None if force else self._etags.get(repo_key)
        res = await self._coord.github.async_request_json(
            "GET",
            f"/repos/{owner}/{repo}/pulls",
            token=token,
            params={"state": "open", "per_page": 50},
            if_none_match=etag,
            return_headers=True,
            allow_404=True,
        )
        if res is None:
            return []
        if isinstance(res, tuple) and len(res) == 2:
            payload, resp_etag = res
        else:
            payload, resp_etag = res, None
        if payload is NOT_MODIFIED:
            return list(self._repo_prs.get(repo_key) or [])
        if resp_etag:
            self._etags[repo_key] = str(resp_etag)
        if not isinstance(payload, list):
            return list(self._repo_prs.get(repo_key) or [])

        found: list[DependencyPR] = []
        for item in payload:
            if not isinstance(item, dict) or not is_dependency_pr(item):
                continue
            pr_num = int(item.get("number") or 0)
            if pr_num <= 0:
                continue
            detail = await self._coord.github.async_request_json(
                "GET",
                f"/repos/{owner}/{repo}/pulls/{pr_num}",
                token=token,
                allow_404=True,
            )
            src = detail if isinstance(detail, dict) else item
            head = src.get("head") or {}
            base = src.get("base") or {}
            head_sha = str(head.get("sha") or "")
            ci_status = "unknown"
            if head_sha:
                checks = await self._coord.github.async_request_json(
                    "GET",
                    f"/repos/{owner}/{repo}/commits/{head_sha}/check-runs",
                    token=token,
                    allow_404=True,
                )
                ci_status = compute_ci_status(checks)
            installed_v, latest_v = extract_version_change(
                str(src.get("title") or ""), pr_num
            )
            labels = [
                str(lbl.get("name") or "")
                for lbl in (src.get("labels") or [])
                if isinstance(lbl, dict) and lbl.get("name")
            ]
            found.append(
                DependencyPR(
                    repo=full_repo,
                    number=pr_num,
                    title=str(src.get("title") or f"PR #{pr_num}"),
                    url=str(src.get("html_url") or ""),
                    author=str((src.get("user") or {}).get("login") or "unknown"),
                    head_ref=str(head.get("ref") or ""),
                    head_sha=head_sha,
                    base_ref=str(base.get("ref") or "main"),
                    labels=labels,
                    draft=bool(src.get("draft", False)),
                    mergeable=src.get("mergeable"),
                    mergeable_state=str(src.get("mergeable_state") or "unknown"),
                    ci_status=ci_status,
                    installed_version=installed_v,
                    latest_version=latest_v,
                    body=str(src.get("body") or "")[:2000],
                    created_at=str(src.get("created_at") or ""),
                    updated_at=str(src.get("updated_at") or ""),
                )
            )
        return found

    async def async_refresh(self, *, force: bool = False) -> dict[str, Any]:
        """Refresh open dependency PRs for all configured repositories."""
        async with self._lock:
            self._last_error = None
            if not self.enabled:
                if self._prs:
                    self._prs.clear()
                    self._repo_prs.clear()
                    self._notify_sync()
                return self.snapshot()

            new_repo_prs: dict[str, list[DependencyPR]] = {}
            errors: list[str] = []
            for full_repo in self.repos:
                repo_key = full_repo.lower()
                try:
                    new_repo_prs[repo_key] = await self._fetch_repo_prs(
                        full_repo, force=force
                    )
                except Exception as err:
                    LOGGER.warning(
                        "Dependency PR refresh failed for %s: %s", full_repo, err
                    )
                    errors.append(f"{full_repo}: {err}")
                    if repo_key in self._repo_prs:
                        new_repo_prs[repo_key] = self._repo_prs[repo_key]
            self._repo_prs = new_repo_prs
            self._rebuild_pr_map()
            self._last_checked_at = datetime.now(UTC).isoformat()
            if errors:
                self._last_error = "; ".join(errors)
            self._notify_sync()
            return self.snapshot()

    async def async_merge_pr(
        self, repo: str, number: int, *, merge_method: str | None = None
    ) -> dict[str, Any]:
        """Merge a dependency PR only after re-verifying mergeability and clean CI."""
        if "/" not in repo:
            raise ValueError(f"Invalid repository: {repo}")
        owner, name = repo.split("/", 1)
        method = str(merge_method or self.merge_method).strip().lower()
        if method not in DEP_PRS_MERGE_METHODS:
            method = DEFAULT_DEP_PRS_MERGE_METHOD

        token = await self._fetch_token(owner, name)
        detail = await self._coord.github.async_request_json(
            "GET",
            f"/repos/{owner}/{name}/pulls/{number}",
            token=token,
        )
        if not isinstance(detail, dict):
            raise RuntimeError(f"Could not fetch PR #{number} in {repo}")
        if detail.get("draft"):
            raise RuntimeError(f"PR #{number} in {repo} is a draft and cannot be merged")
        if detail.get("state") != "open":
            raise RuntimeError(f"PR #{number} in {repo} is no longer open")
        if detail.get("mergeable") is not True:
            raise RuntimeError(
                f"PR #{number} in {repo} is not mergeable (mergeable={detail.get('mergeable')})"
            )
        m_state = str(detail.get("mergeable_state") or "unknown").lower()
        if m_state not in _CLEAN_MERGE_STATES:
            raise RuntimeError(
                f"PR #{number} in {repo} has mergeable_state={m_state}"
            )
        head_sha = str((detail.get("head") or {}).get("sha") or "")
        if head_sha:
            checks = await self._coord.github.async_request_json(
                "GET",
                f"/repos/{owner}/{name}/commits/{head_sha}/check-runs",
                token=token,
                allow_404=True,
            )
            ci_status = compute_ci_status(checks)
            if ci_status != "success":
                raise RuntimeError(
                    f"PR #{number} in {repo} CI status is '{ci_status}', refusing merge"
                )

        result = await self._coord.github.async_request_json(
            "PUT",
            f"/repos/{owner}/{name}/pulls/{number}/merge",
            token=token,
            json_body={"merge_method": method, "sha": head_sha or None},
        )
        key = f"{repo.lower()}#{number}"
        self._prs.pop(key, None)
        repo_key = repo.lower()
        if repo_key in self._repo_prs:
            self._repo_prs[repo_key] = [
                p for p in self._repo_prs[repo_key] if p.number != number
            ]
        self._notify_sync()
        return result if isinstance(result, dict) else {"merged": True}

    def snapshot(self) -> dict[str, Any]:
        """Return JSON-serializable state snapshot for WS API and frontend panel."""
        return {
            "enabled": self.enabled,
            "repos": self.repos,
            "poll_hours": self.poll_hours,
            "merge_method": self.merge_method,
            "last_checked_at": self._last_checked_at,
            "last_error": self._last_error,
            "prs": [
                pr.to_dict()
                for pr in sorted(
                    self._prs.values(), key=lambda p: (p.repo.lower(), p.number)
                )
            ],
        }
