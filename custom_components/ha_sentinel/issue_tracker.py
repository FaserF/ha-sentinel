"""Built-in ETag-cached GitHub Issue Tracker & '+1 / Redacted Diagnostics' commenter."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from homeassistant.const import __version__ as HA_VERSION

from .const import CONF_DRY_RUN, INSTANCE_ID_PREFIX, LOGGER
from .ecosystem import async_collect_ecosystem_context
from .github_types import GitHubAPIError, GitHubNetworkError, GitHubRateLimitError
from .models import TrackedIssue
from .repairs import async_raise_leak_guard_repair

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

    from .coordinator import HaSentinelCoordinator

_TOKEN_RE = re.compile(r"[a-z0-9_]{3,}")
_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "from",
        "that",
        "this",
        "when",
        "error",
        "warning",
        "failed",
        "issue",
        "home",
        "assistant",
        "integration",
        "after",
        "not",
        "does",
        "cannot",
        "unable",
    }
)


def _tracked_map(coord: HaSentinelCoordinator) -> dict[tuple[str, int], TrackedIssue]:
    """Index tracked issues by (repo_lower, issue_number)."""
    return {
        (t.repo.lower(), t.issue_number): t for t in coord.store.tracked_issues.values()
    }


def _normalize_issue(
    raw: dict[str, Any],
    *,
    target_key: str,
    repo: str,
    tracked: TrackedIssue | None = None,
) -> dict[str, Any]:
    """Convert raw GitHub issue payload into clean UI summary dict."""
    labels = [
        {
            "name": str(lbl.get("name") or ""),
            "color": str(lbl.get("color") or "6b7280"),
        }
        for lbl in (raw.get("labels") or [])
        if isinstance(lbl, dict) and lbl.get("name")
    ]
    user = raw.get("user") if isinstance(raw.get("user"), dict) else {}
    return {
        "target_key": target_key,
        "repo": repo,
        "number": int(raw.get("number") or 0),
        "title": str(raw.get("title") or ""),
        "state": str(raw.get("state") or "open").lower(),
        "html_url": str(raw.get("html_url") or ""),
        "author": str(user.get("login") or ""),
        "created_at": str(raw.get("created_at") or ""),
        "updated_at": str(raw.get("updated_at") or ""),
        "comments_count": int(raw.get("comments") or 0),
        "labels": labels,
        "is_tracked_by_instance": tracked is not None,
        "tracked_at": tracked.created_at if tracked else None,
        "body_preview": str(raw.get("body") or "")[:300],
    }


async def async_list_target_issues(
    coord: HaSentinelCoordinator,
    *,
    target_key: str | None = None,
    state: str = "open",
    search: str = "",
    limit: int = 30,
) -> list[dict[str, Any]]:
    """List ETag-cached GitHub issues for one target or all instance-tracked issues."""
    tracked_by_key = _tracked_map(coord)
    q = search.strip().lower()
    want_state = state.strip().lower()
    if want_state not in ("open", "closed", "all"):
        want_state = "open"

    if not target_key or target_key == "__tracked__":
        items: list[dict[str, Any]] = []
        # Group tracked issues by repo to refresh state cleanly via ETag cache
        by_repo: dict[str, list[TrackedIssue]] = {}
        for t in coord.store.tracked_issues.values():
            by_repo.setdefault(t.repo, []).append(t)

        for repo, group in by_repo.items():
            owner, name = repo.split("/", 1) if "/" in repo else ("", "")
            raw_by_num: dict[int, dict[str, Any]] = {}
            if owner and name:
                try:
                    raw_issues, _ = await coord.github.async_get_repo_issues(
                        owner, name, per_page=50
                    )
                    raw_by_num = {int(i.get("number") or 0): i for i in raw_issues}
                except (GitHubRateLimitError, GitHubNetworkError, GitHubAPIError):
                    raw_by_num = {}
            for tr in group:
                raw = raw_by_num.get(tr.issue_number)
                if raw is not None:
                    norm = _normalize_issue(
                        raw, target_key=tr.target_key, repo=tr.repo, tracked=tr
                    )
                else:
                    norm = {
                        "target_key": tr.target_key,
                        "repo": tr.repo,
                        "number": tr.issue_number,
                        "title": tr.title,
                        "state": "closed" if tr.resolved_notified else "open",
                        "html_url": tr.issue_url,
                        "author": "",
                        "created_at": tr.created_at,
                        "updated_at": tr.created_at,
                        "comments_count": 0,
                        "labels": [],
                        "is_tracked_by_instance": True,
                        "tracked_at": tr.created_at,
                        "body_preview": "",
                    }
                if want_state != "all" and norm["state"] != want_state:
                    continue
                if (
                    q
                    and q not in norm["title"].lower()
                    and q not in norm["repo"].lower()
                ):
                    continue
                items.append(norm)
        items.sort(key=lambda x: str(x.get("updated_at") or ""), reverse=True)
        return items[: max(1, min(limit, 100))]

    target = coord.targets.get(target_key)
    if (
        target is None
        or not target.repo_owner
        or not target.repo_name
        or not target.full_repo
    ):
        raise ValueError(f"Unknown or non-GitHub target: {target_key}")

    raw_issues, _ = await coord.github.async_get_repo_issues(
        target.repo_owner, target.repo_name, per_page=50
    )
    results: list[dict[str, Any]] = []
    for raw in raw_issues:
        num = int(raw.get("number") or 0)
        st = str(raw.get("state") or "open").lower()
        if want_state != "all" and st != want_state:
            continue
        title = str(raw.get("title") or "")
        body = str(raw.get("body") or "")
        if q and q not in title.lower() and q not in body.lower() and q not in str(num):
            continue
        tracked = tracked_by_key.get((target.full_repo.lower(), num))
        results.append(
            _normalize_issue(
                raw,
                target_key=target.target_key,
                repo=target.full_repo,
                tracked=tracked,
            )
        )
        if len(results) >= max(1, min(limit, 100)):
            break
    return results


async def async_get_issue_detail(
    coord: HaSentinelCoordinator,
    *,
    target_key: str,
    issue_number: int,
) -> dict[str, Any]:
    """Fetch full issue details and recent comments (ETag-cached)."""
    target = coord.targets.get(target_key)
    if (
        target is None
        or not target.repo_owner
        or not target.repo_name
        or not target.full_repo
    ):
        raise ValueError(f"Unknown or non-GitHub target: {target_key}")

    owner, repo = target.repo_owner, target.repo_name
    raw_issue = await coord.github._async_read_json(
        f"/repos/{owner}/{repo}/issues/{issue_number}",
        owner=owner,
        repo=repo,
        allow_404=True,
    )
    if not isinstance(raw_issue, dict):
        raise ValueError(f"Issue #{issue_number} not found in {target.full_repo}")

    raw_comments: list[dict[str, Any]] = []
    try:
        fetched = await coord.github.async_get_issue_comments(owner, repo, issue_number)
        if isinstance(fetched, list):
            raw_comments = fetched
    except Exception as err:
        LOGGER.debug(
            "Comments fetch skipped for %s#%s: %s", target.full_repo, issue_number, err
        )

    tracked = _tracked_map(coord).get((target.full_repo.lower(), issue_number))
    norm = _normalize_issue(
        raw_issue,
        target_key=target.target_key,
        repo=target.full_repo,
        tracked=tracked,
    )
    norm["body"] = str(raw_issue.get("body") or "")[:6000]
    norm["comments"] = [
        {
            "id": int(c.get("id") or 0),
            "author": str((c.get("user") or {}).get("login") or "")
            if isinstance(c.get("user"), dict)
            else "",
            "created_at": str(c.get("created_at") or ""),
            "body": str(c.get("body") or "")[:1500],
            "html_url": str(c.get("html_url") or ""),
        }
        for c in raw_comments[-20:]
        if isinstance(c, dict)
    ]
    return norm


async def async_attach_reaction_comment(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    *,
    target_key: str,
    issue_number: int,
    note: str = "",
    include_diagnostics: bool = True,
    preview_only: bool = False,
) -> dict[str, Any]:
    """Build, redact, leak-guard, and optionally post a '+1 / Me Too' comment."""
    target = coord.targets.get(target_key)
    if (
        target is None
        or not target.repo_owner
        or not target.repo_name
        or not target.full_repo
    ):
        raise ValueError(f"Unknown or non-GitHub target: {target_key}")

    lines = [
        "### +1 — Also affected on another Home Assistant instance",
        "",
        f"- **Target:** `{target.name}` (`{target.short_name}` v`{target.version}`, channel `{target.channel}`)",
        f"- **Home Assistant:** `{HA_VERSION}`",
    ]
    if note.strip():
        lines.extend(["", "**Additional context:**", note.strip()])

    if include_diagnostics:
        eco = await async_collect_ecosystem_context(
            hass, target, coord.targets, coord.redactor
        )
        if eco.get("bullets"):
            lines.extend(["", "**Correlated services:**", *eco["bullets"]])
        recent_logs = coord.get_recent_logs(target.target_key)[-15:]
        if recent_logs:
            lines.extend(
                [
                    "",
                    "<details><summary>Redacted recent log excerpt</summary>",
                    "",
                    "```text",
                    "\n".join(recent_logs),
                    "```",
                    "</details>",
                ]
            )
        if eco.get("log_excerpt"):
            lines.extend(
                [
                    "",
                    "<details><summary>Correlated add-on log excerpt</summary>",
                    "",
                    "```text",
                    str(eco["log_excerpt"]),
                    "```",
                    "</details>",
                ]
            )

    if coord.instance_id:
        lines.extend(["", f"<!-- {INSTANCE_ID_PREFIX}{coord.instance_id} -->"])

    redacted = coord.redactor.redact("\n".join(lines))
    passed, reasons = coord.redactor.verify_no_leaks("", redacted.text)
    if preview_only:
        return {
            "ok": True,
            "preview_only": True,
            "dry_run": bool(coord.config.get(CONF_DRY_RUN, False)),
            "body": redacted.text,
            "replacements_count": redacted.replacements_count,
            "leak_guard_passed": passed,
            "leak_guard_reasons": reasons,
        }

    if not passed:
        coord.stats.leak_guard_blocks += 1
        async_raise_leak_guard_repair(hass, target.name, reasons)
        raise ValueError(f"Leak Guard blocked comment: {', '.join(reasons)}")

    if bool(coord.config.get(CONF_DRY_RUN, False)):
        return {
            "ok": True,
            "preview_only": False,
            "dry_run": True,
            "body": redacted.text,
            "comment_url": "",
            "leak_guard_passed": True,
            "leak_guard_reasons": [],
        }

    posted = await coord.github.async_create_comment(
        target.repo_owner,
        target.repo_name,
        issue_number,
        redacted.text,
        account_id=target.account_id,
    )
    comment_url = str(posted.get("html_url") or "")
    coord.stats.comments_posted += 1
    if coord.instance_id:
        coord.store.track_issue(
            TrackedIssue(
                repo=target.full_repo,
                issue_number=issue_number,
                issue_url=f"https://github.com/{target.full_repo}/issues/{issue_number}",
                title=f"Issue #{issue_number}",
                target_key=target.target_key,
                instance_id=coord.instance_id,
                created_at=datetime.now(UTC).isoformat(),
            )
        )
    await coord.store.async_save()
    return {
        "ok": True,
        "preview_only": False,
        "dry_run": False,
        "body": redacted.text,
        "comment_url": comment_url,
        "leak_guard_passed": True,
        "leak_guard_reasons": [],
    }


async def async_search_similar_open_issues(
    coord: HaSentinelCoordinator,
    *,
    target_key: str,
    query: str,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Fast ETag-cached duplicate matcher using token overlap (0 Search API quota)."""
    q_clean = query.strip().lower()
    if len(q_clean) < 3:
        return []
    q_tokens = {tok for tok in _TOKEN_RE.findall(q_clean) if tok not in _STOPWORDS}
    issues = await async_list_target_issues(
        coord, target_key=target_key, state="open", limit=50
    )
    scored: list[tuple[float, dict[str, Any]]] = []
    for item in issues:
        title_low = str(item.get("title") or "").lower()
        if q_clean in title_low:
            scored.append((1.0, item))
            continue
        if not q_tokens:
            continue
        t_tokens = {
            tok for tok in _TOKEN_RE.findall(title_low) if tok not in _STOPWORDS
        }
        if not t_tokens:
            continue
        overlap = len(q_tokens & t_tokens)
        if overlap:
            score = overlap / max(1, len(q_tokens))
            if score >= 0.34 or overlap >= 2:
                scored.append((score, item))
    scored.sort(key=lambda pair: (-pair[0], -int(pair[1].get("comments_count") or 0)))
    return [pair[1] for pair in scored[:limit]]
