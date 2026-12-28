"""Issue/comment submission, tracking, notifications, and retry outbox flushing."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from .auth import GitHubReauthRequiredError, RepoNotAuthorizedError
from .const import (
    CONF_DRAFT_NOTIFY_SERVICE,
    DEFAULT_DRAFT_NOTIFY_SERVICE,
    LOGGER,
    MODE_AUTO,
)
from .github_types import GitHubAPIError, GitHubNetworkError, GitHubRateLimitError
from .models import TargetInfo, TrackedIssue
from .notifications import async_notify_issue_created
from .repairs import async_raise_leak_guard_repair

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator


async def async_handle_open_comment(
    coord: HaSentinelCoordinator,
    target: TargetInfo,
    fp: str,
    issue_num: int,
    raw_comment: str,
    mode: str,
    *,
    issue_url: str = "",
    issue_title: str = "",
) -> str:
    """Handle posting a deduplication/instance comment on an existing open issue."""
    if (
        mode != MODE_AUTO
        or not target.repo_owner
        or not target.repo_name
        or not target.full_repo
    ):
        coord.stats.duplicates_suppressed += 1
        coord.store.set_cooldown(fp)
        return "comment_skipped_dry_run"

    if not coord.store.within_rate_limits(
        target.full_repo,
        target_key=target.target_key,
        is_monorepo=target.is_monorepo,
    ):
        coord.stats.rate_limited_suppressed += 1
        return "rate_limited"

    comment_res = coord.redactor.redact(raw_comment)
    safe, reasons = coord.redactor.verify_no_leaks("", comment_res.text)
    if not safe:
        coord.stats.leak_guard_blocks += 1
        async_raise_leak_guard_repair(coord.hass, target.name, reasons)
        return "leak_guard_blocked"

    if not coord.store.is_submission_spaced():
        coord.store.enqueue_retry(
            kind="comment",
            target_key=target.target_key,
            repo=target.full_repo,
            fingerprint=fp,
            title="",
            body=comment_res.text,
            issue_number=issue_num,
            error="submission_spacing",
        )
        return "queued_retry"

    try:
        await coord.github.async_create_comment(
            target.repo_owner,
            target.repo_name,
            issue_num,
            comment_res.text,
            account_id=target.account_id,
        )
        coord.stats.comments_posted += 1
        coord.store.set_cooldown(fp)
        coord.store.record_post_rate(target.full_repo, target_key=target.target_key)
        if target.notify_issue_resolved and coord.instance_id:
            coord.store.track_issue(
                TrackedIssue(
                    repo=target.full_repo,
                    issue_number=issue_num,
                    issue_url=issue_url
                    or f"https://github.com/{target.full_repo}/issues/{issue_num}",
                    title=issue_title or f"Issue #{issue_num}",
                    target_key=target.target_key,
                    instance_id=coord.instance_id,
                    created_at=datetime.now(UTC).isoformat(),
                )
            )
        return "commented"
    except RepoNotAuthorizedError:
        return "not_authorized"
    except (GitHubRateLimitError, GitHubNetworkError) as err:
        reset_at = err.reset_at if isinstance(err, GitHubRateLimitError) else None
        coord.store.enqueue_retry(
            kind="comment",
            target_key=target.target_key,
            repo=target.full_repo,
            fingerprint=fp,
            title="",
            body=comment_res.text,
            issue_number=issue_num,
            error=str(err),
            reset_at=reset_at,
        )
        return "queued_retry"
    except GitHubAPIError as err:
        LOGGER.warning("Failed posting dedup comment: %s", err)
        return "github_error"


async def async_submit_issue(
    coord: HaSentinelCoordinator,
    target: TargetInfo,
    rendered: Any,
    fp: str,
) -> str:
    """Submit rendered issue to GitHub or internal Cevlon Scrum Hub based on issue_target."""
    from .const import CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET
    from .scrum_hub_client import async_report_internal_issue_to_scrum

    issue_target = str(coord.config.get(CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET) or "github").strip().lower()
    if issue_target == "scrum":
        res = await async_report_internal_issue_to_scrum(
            coord.hass,
            coord.config,
            title=rendered.title,
            body=rendered.body,
            repo_full_name=rendered.repo,
            labels=list(rendered.labels or []),
            dedup_key=fp,
            affected_version=str(target.version or ""),
            internal_only=True,
        )
        if not res.get("ok"):
            coord.stats.last_error = str(res.get("error") or "scrum_error")
            return "scrum_error"
        coord.stats.issues_created += 1
        coord.stats.last_issue_url = str(res.get("issue_url") or "") or coord.stats.last_issue_url
        coord.store.set_cooldown(fp)
        coord.store.record_post_rate(rendered.repo, target_key=target.target_key)
        return "created_scrum"

    if not target.repo_owner or not target.repo_name:
        return "missing_repo"
    if not coord.store.is_submission_spaced():
        coord.store.enqueue_retry(
            kind="issue",
            target_key=target.target_key,
            repo=rendered.repo,
            fingerprint=fp,
            title=rendered.title,
            body=rendered.body,
            labels=rendered.labels,
            error="submission_spacing",
        )
        return "queued_retry"
    unavailable_repos: set[str] | None = getattr(coord, "_unavailable_repos", None)
    if unavailable_repos is None:
        unavailable_repos = set()
        coord._unavailable_repos = unavailable_repos
    repo_key = rendered.repo.lower()
    if repo_key in unavailable_repos:
        LOGGER.debug(
            "Skipping cached unavailable repo %s for issue creation", rendered.repo
        )
        return "repo_unavailable"
    try:
        created = await coord.github.async_create_issue(
            target.repo_owner,
            target.repo_name,
            rendered.title,
            rendered.body,
            labels=rendered.labels,
            account_id=target.account_id,
        )
    except RepoNotAuthorizedError as err:
        LOGGER.info("Skipping %s: %s", rendered.repo, err)
        return "not_authorized"
    except GitHubReauthRequiredError as err:
        coord.stats.last_error = str(err)
        coord.entry.async_start_reauth(coord.hass)
        return "reauth_required"
    except (GitHubRateLimitError, GitHubNetworkError) as err:
        coord.stats.last_error = str(err)
        reset_at = err.reset_at if isinstance(err, GitHubRateLimitError) else None
        coord.store.enqueue_retry(
            kind="issue",
            target_key=target.target_key,
            repo=rendered.repo,
            fingerprint=fp,
            title=rendered.title,
            body=rendered.body,
            labels=rendered.labels,
            error=str(err),
            reset_at=reset_at,
        )
        return "queued_retry"
    except GitHubAPIError as err:
        err_msg = str(err)
        if any(
            code in err_msg
            for code in ("(404)", "(403)", "(410)", "Issues are disabled")
        ):
            unavailable_repos.add(repo_key)
            LOGGER.info(
                "Repo %s unavailable for issue creation (%s); caching skip for this session",
                rendered.repo,
                err_msg,
            )
            return "repo_unavailable"
        coord.stats.last_error = err_msg
        LOGGER.warning("Failed creating issue on %s: %s", rendered.repo, err_msg)
        return "github_error"

    issue_url = str(created.get("html_url") or "")
    issue_num = int(created.get("number") or 0)
    coord.stats.issues_created += 1
    coord.stats.last_issue_url = issue_url or None
    coord.store.set_cooldown(fp)
    coord.store.record_post_rate(rendered.repo, target_key=target.target_key)

    if issue_num and coord.instance_id:
        coord.store.track_issue(
            TrackedIssue(
                repo=rendered.repo,
                issue_number=issue_num,
                issue_url=issue_url,
                title=rendered.title,
                target_key=target.target_key,
                instance_id=coord.instance_id,
                created_at=datetime.now(UTC).isoformat(),
            )
        )

    if target.notify_issue_created and issue_url:
        notify_svc = str(
            coord.config.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE)
            or ""
        )
        await async_notify_issue_created(
            coord.hass,
            repo=rendered.repo,
            target_name=target.name,
            issue_number=issue_num,
            issue_title=rendered.title,
            issue_url=issue_url,
            notify_service=notify_svc,
        )

    from .scrum_bridge import async_post_issue_hooks

    await async_post_issue_hooks(
        coord.hass,
        coord.config,
        title=rendered.title,
        body=rendered.body,
        repo_full_name=rendered.repo,
        created=created,
    )
    return "created"


async def async_flush_retry_queue(coord: HaSentinelCoordinator) -> None:
    """Flush buffered outbox items when connectivity, quota, and limits allow."""
    for item in coord.store.due_retries(limit=3):
        if item.fingerprint in coord.store.dismissed_fps or coord.store.is_in_cooldown(
            item.fingerprint
        ):
            coord.store.remove_retry(item.fingerprint)
            continue
        target = coord.targets.get(item.target_key)
        if (
            not coord.store.within_rate_limits(
                item.repo,
                target_key=item.target_key,
                is_monorepo=bool(target and target.is_monorepo),
            )
            or not coord.store.is_submission_spaced()
        ):
            break
        passed, reasons = coord.redactor.verify_no_leaks(item.title, item.body)
        if not passed:
            coord.stats.leak_guard_blocks += 1
            async_raise_leak_guard_repair(coord.hass, item.target_key, reasons)
            coord.store.remove_retry(item.fingerprint)
            continue
        owner, repo = item.repo.split("/", 1)
        acct_id = target.account_id if target else None
        try:
            if item.kind == "comment" and item.issue_number:
                await coord.github.async_create_comment(
                    owner, repo, item.issue_number, item.body, account_id=acct_id
                )
                coord.stats.comments_posted += 1
            else:
                created = await coord.github.async_create_issue(
                    owner,
                    repo,
                    item.title,
                    item.body,
                    labels=item.labels,
                    account_id=acct_id,
                )
                coord.stats.issues_created += 1
                coord.stats.last_issue_url = str(created.get("html_url") or "") or None
                if target and target.notify_issue_created and created.get("html_url"):
                    notify_svc = str(
                        coord.config.get(
                            CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE
                        )
                        or ""
                    )
                    await async_notify_issue_created(
                        coord.hass,
                        repo=item.repo,
                        target_name=target.name,
                        issue_number=int(created.get("number") or 0),
                        issue_title=item.title,
                        issue_url=str(created.get("html_url") or ""),
                        notify_service=notify_svc,
                    )
            coord.store.set_cooldown(item.fingerprint)
            coord.store.record_post_rate(item.repo, target_key=item.target_key)
            coord.store.remove_retry(item.fingerprint)
        except (GitHubRateLimitError, GitHubNetworkError) as err:
            reset_at = err.reset_at if isinstance(err, GitHubRateLimitError) else None
            coord.store.enqueue_retry(
                kind=item.kind,
                target_key=item.target_key,
                repo=item.repo,
                fingerprint=item.fingerprint,
                title=item.title,
                body=item.body,
                labels=item.labels,
                issue_number=item.issue_number,
                error=str(err),
                reset_at=reset_at,
            )
            break
        except GitHubAPIError:
            coord.store.remove_retry(item.fingerprint)
