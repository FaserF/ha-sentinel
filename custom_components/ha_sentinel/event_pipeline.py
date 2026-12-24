"""Event processing pipeline (filter, redact, dedup, render, guard, route) for HA Sentinel."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from .classifier import CATEGORY_CODE_BUG, CATEGORY_LEARNED_SUPPRESSED
from .const import (
    CONF_ALLOW_DEV_EDGE,
    CONF_DRAFT_NOTIFY_SERVICE,
    CONF_DRY_RUN,
    CONF_MIN_OCCURRENCES_ERROR,
    CONF_MIN_OCCURRENCES_WARNING,
    CONF_SKIP_OUTDATED,
    DEFAULT_ALLOW_DEV_EDGE,
    DEFAULT_DRAFT_NOTIFY_SERVICE,
    DEFAULT_DRY_RUN,
    DEFAULT_MIN_OCCURRENCES_DEPRECATION,
    DEFAULT_MIN_OCCURRENCES_ERROR,
    DEFAULT_MIN_OCCURRENCES_WARNING,
    DEFAULT_SKIP_OUTDATED,
    LOGGER,
    MODE_APPROVAL,
    MODE_DRY_RUN,
    TARGET_INTEGRATION,
)
from .dedup import (
    async_check_github_duplicate,
    compute_fingerprint,
    is_target_outdated,
)
from .ecosystem import async_collect_ecosystem_context
from .github_types import GitHubNetworkError, GitHubRateLimitError
from .log_monitor import IN_REPORTER_PIPELINE
from .models import LogEvent, PendingDraft, TargetInfo
from .notifications import async_notify_issue_resolved
from .repairs import async_raise_draft_alert, async_raise_leak_guard_repair
from .submission import async_handle_open_comment, async_submit_issue

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator


def is_deterministic_deprecation_warning(event: LogEvent) -> bool:
    """Return True for deterministic HA Core deprecation warnings needing 1x reporting."""
    logger = (event.logger_name or "").lower()
    if logger.startswith("homeassistant.helpers.frame"):
        return True
    if logger.startswith("homeassistant.config_entries"):
        msg = (event.message or "").lower()
        return any(
            kw in msg
            for kw in (
                "deprecat",
                "will stop working",
                "will be removed",
                "detected that custom integration",
            )
        )
    return False


async def async_process_event(coord: HaSentinelCoordinator, event: LogEvent) -> str:
    """Filter, redact, deduplicate, template, guard, and route a LogEvent."""
    token = IN_REPORTER_PIPELINE.set(True)
    try:
        return await _async_process_event_inner(coord, event)
    finally:
        IN_REPORTER_PIPELINE.reset(token)


async def _async_process_event_inner(
    coord: HaSentinelCoordinator, event: LogEvent
) -> str:
    """Inner event processing pipeline protected by re-entrancy guard."""
    target = coord.targets.get(event.target_key)
    if target is None or not target.enabled or not target.full_repo:
        return "target_disabled"
    if event.levelno < coord._target_min_levelno(
        target
    ) and not is_deterministic_deprecation_warning(event):
        return "below_severity"
    if coord.store.is_target_flood_paused(target.target_key):
        coord.stats.rate_limited_suppressed += 1
        return "flood_paused"

    learned = coord.learning.is_suppressed(event)
    if learned is not None:
        coord.store.record_classification(
            CATEGORY_LEARNED_SUPPRESSED,
            target_key=target.target_key,
            sample=event.message,
        )
        coord.stats.filtered_local += 1
        return "filtered"

    classification = coord.error_filter.classify(event)
    coord.store.record_classification(
        classification.category,
        target_key=target.target_key,
        hint=classification.local_action_hint,
        sample=event.message,
    )
    if not classification.should_report_github:
        coord.stats.filtered_local += 1
        coord.store.dirty = True
        return "filtered"

    msg_res = coord.redactor.redact(event.message)
    tb_res = coord.redactor.redact(event.traceback)
    redacted_ctx = [
        coord.redactor.redact(line).text for line in (event.context_lines or [])
    ]
    sanitized_event = LogEvent(
        target_key=event.target_key,
        kind=event.kind,
        logger_name=event.logger_name,
        severity=event.severity,
        levelno=event.levelno,
        message=msg_res.text,
        traceback=tb_res.text,
        exception_type=event.exception_type,
        location=event.location,
        timestamp=event.timestamp,
        context_lines=redacted_ctx,
    )

    fp = compute_fingerprint(target, sanitized_event)
    if (
        fp in coord._in_flight_fps
        or fp in coord.store.dismissed_fps
        or fp in coord.store.retry_queue
        or coord.store.is_in_cooldown(fp)
    ):
        coord.stats.duplicates_suppressed += 1
        coord.store.dirty = True
        return "cooldown"

    coord._in_flight_fps.add(fp)
    try:
        return await _async_process_unique_event(
            coord,
            target,
            sanitized_event,
            msg_res.text,
            tb_res.text,
            fp,
            classification_category=classification.category,
        )
    finally:
        coord._in_flight_fps.discard(fp)


async def _async_process_unique_event(
    coord: HaSentinelCoordinator,
    target: TargetInfo,
    sanitized_event: LogEvent,
    sanitized_msg: str,
    sanitized_tb: str,
    fp: str,
    *,
    classification_category: str = CATEGORY_CODE_BUG,
) -> str:
    """Process a non-duplicate event through thresholds, dedup, guard, and routing."""
    assert target.full_repo is not None
    if coord.store.record_target_unique_event(target.target_key, fp):
        LOGGER.warning(
            "Anti-flood breaker paused %s for 60m after burst of unique errors",
            target.target_key,
        )
        return "flood_paused"

    occurrences, first_seen, last_seen = coord.store.record_occurrence(fp)
    if sanitized_event.levelno < 40:
        threshold = (
            DEFAULT_MIN_OCCURRENCES_DEPRECATION
            if is_deterministic_deprecation_warning(sanitized_event)
            else int(
                coord.config.get(
                    CONF_MIN_OCCURRENCES_WARNING, DEFAULT_MIN_OCCURRENCES_WARNING
                )
            )
        )
    else:
        threshold = int(
            coord.config.get(CONF_MIN_OCCURRENCES_ERROR, DEFAULT_MIN_OCCURRENCES_ERROR)
        )
    if occurrences < max(1, threshold):
        return "below_threshold"

    if not coord.store.within_rate_limits(
        target.full_repo,
        target_key=target.target_key,
        is_monorepo=target.is_monorepo,
    ):
        coord.stats.rate_limited_suppressed += 1
        coord.store.dirty = True
        return "rate_limited"

    if bool(coord.config.get(CONF_SKIP_OUTDATED, DEFAULT_SKIP_OUTDATED)):
        allow_dev = bool(coord.config.get(CONF_ALLOW_DEV_EDGE, DEFAULT_ALLOW_DEV_EDGE))
        if (
            target.kind == TARGET_INTEGRATION
            and target.latest_version is None
            and target.repo_owner
            and target.repo_name
        ):
            target.latest_version = await coord.github.async_get_latest_release(
                target.repo_owner, target.repo_name
            )
        if is_target_outdated(target, target.latest_version, allow_dev_edge=allow_dev):
            coord.stats.outdated_suppressed += 1
            coord.store.set_cooldown(fp)
            return "outdated"

    try:
        dup = await async_check_github_duplicate(
            coord.github,
            target,
            sanitized_event,
            fp,
            coord.config,
            instance_id=coord.instance_id,
        )
    except (GitHubRateLimitError, GitHubNetworkError) as err:
        coord.stats.last_error = str(err)
        LOGGER.debug("Deferred dedup check for %s: %s", target.target_key, err)
        return "github_deferred"

    effective_mode = (
        MODE_DRY_RUN
        if bool(coord.config.get(CONF_DRY_RUN, DEFAULT_DRY_RUN))
        else target.mode
    )

    if dup.action in ("skip_open", "skip_closed"):
        coord.stats.duplicates_suppressed += 1
        coord.store.set_cooldown(fp)
        return dup.action

    if dup.action == "comment_open" and dup.issue_number and dup.comment_body:
        return await async_handle_open_comment(
            coord,
            target,
            fp,
            dup.issue_number,
            dup.comment_body,
            effective_mode,
            issue_url=dup.issue_url or "",
        )

    eco_ctx = (
        await async_collect_ecosystem_context(
            coord.hass, target, coord.targets, coord.redactor
        )
        if target.diagnostic_reporting
        else {}
    )
    rendered = await coord.template_engine.async_render_issue(
        coord.hass,
        target,
        sanitized_event,
        sanitized_message=sanitized_msg,
        sanitized_traceback=sanitized_tb,
        fingerprint=fp,
        occurrences=occurrences,
        first_seen=first_seen,
        last_seen=last_seen,
        regression_of=dup.issue_number if dup.action == "regression_new" else None,
        instance_id=coord.instance_id,
        ecosystem_context=eco_ctx,
        classification_category=classification_category,
    )

    rendered.title, rendered.body = coord.redactor.redact_rendered_issue(
        rendered.title, rendered.body
    )
    passed, reasons = coord.redactor.verify_no_leaks(rendered.title, rendered.body)
    if not passed:
        coord.stats.leak_guard_blocks += 1
        async_raise_leak_guard_repair(coord.hass, target.name, reasons)
        LOGGER.warning(
            "Pre-flight Leak Guard aborted %s (%s)",
            target.target_key,
            ", ".join(reasons),
        )
        coord.store.set_cooldown(fp)
        return "leak_guard_blocked"

    if effective_mode in (MODE_DRY_RUN, MODE_APPROVAL):
        draft = PendingDraft(
            draft_id=uuid.uuid4().hex[:10],
            target_key=target.target_key,
            target_name=target.name,
            kind=target.kind,
            repo=rendered.repo,
            title=rendered.title,
            body=rendered.body,
            labels=rendered.labels,
            fingerprint=fp,
            severity=sanitized_event.severity,
            version=target.version,
            created_at=datetime.now(UTC).isoformat(),
            occurrences=occurrences,
            template_used=rendered.template_used,
            dry_run_only=(effective_mode == MODE_DRY_RUN),
        )
        coord.store.store_draft(draft)
        if effective_mode == MODE_APPROVAL:
            await async_raise_draft_alert(
                coord.hass, draft, config=coord.config, excerpt=sanitized_msg
            )
        coord.store.set_cooldown(fp)
        return "dry_run_draft" if effective_mode == MODE_DRY_RUN else "approval_queued"

    return await async_submit_issue(coord, target, rendered, fp)


async def async_check_resolved_issues(coord: HaSentinelCoordinator) -> None:
    """Check tracked issues via ETag cache and notify opted-in repos on closure."""
    notify_svc = str(
        coord.config.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE) or ""
    )
    repos_to_check: dict[str, list[tuple[object, TargetInfo]]] = {}
    for tracked in coord.store.tracked_issues.values():
        if tracked.resolved_notified:
            continue
        target = coord.targets.get(tracked.target_key)
        if target is None or not target.notify_issue_resolved:
            continue
        repos_to_check.setdefault(tracked.repo, []).append((tracked, target))

    for full_repo, items in repos_to_check.items():
        if "/" not in full_repo:
            continue
        owner, repo = full_repo.split("/", 1)
        try:
            issues, _ = await coord.github.async_get_repo_issues(owner, repo)
        except (GitHubRateLimitError, GitHubNetworkError):
            continue
        by_num = {int(i["number"]): i for i in issues if "number" in i}
        for tracked_obj, target in items:
            issue_num = int(getattr(tracked_obj, "issue_number", 0))
            gh_issue = by_num.get(issue_num)
            if gh_issue and str(gh_issue.get("state") or "").lower() == "closed":
                tracked_obj.resolved_notified = True  # type: ignore[attr-defined]
                coord.store.dirty = True
                issue_labels = [
                    str(lbl.get("name") or "")
                    for lbl in (gh_issue.get("labels") or [])
                    if isinstance(lbl, dict)
                ]
                coord.learning.record_github_outcome(
                    target.target_key,
                    str(gh_issue.get("title") or getattr(tracked_obj, "title", "")),
                    state_reason=str(gh_issue.get("state_reason") or ""),
                    labels=issue_labels,
                )
                await async_notify_issue_resolved(
                    coord.hass,
                    repo=full_repo,
                    target_name=target.name,
                    issue_number=issue_num,
                    issue_title=str(
                        gh_issue.get("title") or getattr(tracked_obj, "title", "")
                    ),
                    issue_url=str(
                        gh_issue.get("html_url")
                        or getattr(tracked_obj, "issue_url", "")
                    ),
                    notify_service=notify_svc,
                )
