"""Persistent state store, cooldowns, rate limits, opt-in decisions, and tracking."""

from __future__ import annotations

import uuid
from collections import deque
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .const import (
    CONF_ANALYTICS_COOLDOWN_DAYS,
    CONF_COOLDOWN_HOURS,
    CONF_MAX_ISSUES_PER_HOUR,
    CONF_MAX_ISSUES_PER_REPO_DAY,
    CONF_OCCURRENCE_WINDOW_MINUTES,
    DEFAULT_ANALYTICS_COOLDOWN_DAYS,
    DEFAULT_COOLDOWN_HOURS,
    DEFAULT_MAX_ISSUES_PER_DAY,
    DEFAULT_MAX_ISSUES_PER_HOUR,
    DEFAULT_MAX_ISSUES_PER_MONOREPO_DAY,
    DEFAULT_MAX_ISSUES_PER_REPO_DAY,
    DEFAULT_OCCURRENCE_WINDOW_MINUTES,
    FLOOD_BREAKER_MAX_UNIQUE,
    FLOOD_BREAKER_PAUSE_MINUTES,
    FLOOD_BREAKER_WINDOW_MINUTES,
    MAX_DRAFTS_STORED,
    MAX_RETRY_ATTEMPTS,
    MAX_RETRY_QUEUE_SIZE,
    MIN_SUBMISSION_INTERVAL_SECONDS,
    STORAGE_KEY,
    STORAGE_VERSION,
)
from .learning import LearnedRule
from .models import PendingDraft, QueuedSubmission, ReporterStats, TrackedIssue
from .state_store_io import _ReporterStateStoreIOMixin


def _parse_iso(raw: str) -> datetime:
    """Parse ISO timestamp string safely, returning epoch on failure."""
    try:
        dt = datetime.fromisoformat(raw)
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return datetime.fromtimestamp(0, tz=UTC)


class ReporterStateStore(_ReporterStateStoreIOMixin):
    """Manages persistent .storage state, cooldowns, opt-ins, analytics, and tracking."""

    def __init__(self, hass: HomeAssistant, config: dict[str, Any]) -> None:
        """Initialize persistent store."""
        self._store: Store[dict[str, Any]] = Store(hass, STORAGE_VERSION, STORAGE_KEY)
        self._config = config
        self.pending_drafts: dict[str, PendingDraft] = {}
        self.retry_queue: dict[str, QueuedSubmission] = {}
        self.stats = ReporterStats()
        self.cooldowns: dict[str, str] = {}
        self.dismissed_fps: set[str] = set()
        self.hourly_posts: list[str] = []
        self.daily_posts: list[str] = []
        self.repo_daily_posts: dict[str, list[str]] = {}
        self.target_daily_posts: dict[str, list[str]] = {}
        self.occurrence_windows: dict[str, list[datetime]] = {}
        self.seen_addon_hashes: dict[str, deque[str]] = {}
        self.target_paused_until: dict[str, str] = {}
        self._target_unique_fps: dict[str, list[tuple[datetime, str]]] = {}
        self.opt_in_decisions: dict[str, dict[str, Any]] = {}
        self.tracked_issues: dict[str, TrackedIssue] = {}
        self.analytics_last_sent: dict[str, str] = {}
        self.learned_rules: dict[str, LearnedRule] = {}
        self.classification_counts: dict[str, int] = {}
        self.local_hints: list[dict[str, str]] = []
        self.snoozed_security_findings: dict[str, str] = {}
        self.config_backup_state: dict[str, Any] = {}
        self.update_manager_state: dict[str, Any] = {}
        self.dirty = False

    def snooze_security_findings(self, finding_ids: Iterable[str]) -> None:
        """Persist acknowledged/snoozed security finding IDs."""
        now_iso = datetime.now(UTC).isoformat()
        for fid in finding_ids:
            clean = str(fid).strip()
            if clean:
                self.snoozed_security_findings[clean] = now_iso
        self.dirty = True

    def is_security_finding_snoozed(self, finding_id: str) -> bool:
        """Return True if finding_id is currently snoozed."""
        return str(finding_id).strip() in self.snoozed_security_findings

    def clear_snoozed_security_findings(self) -> None:
        """Clear all snoozed security finding acknowledgements."""
        if self.snoozed_security_findings:
            self.snoozed_security_findings.clear()
            self.dirty = True

    def record_classification(
        self,
        category: str,
        *,
        target_key: str = "",
        hint: str = "",
        sample: str = "",
    ) -> None:
        """Increment classification counters and store recent actionable local hints."""
        self.classification_counts[category] = (
            self.classification_counts.get(category, 0) + 1
        )
        if hint:
            entry = {
                "category": category,
                "target_key": target_key,
                "hint": hint,
                "sample": sample[:140],
                "at": datetime.now(UTC).isoformat(),
            }
            self.local_hints = [
                h
                for h in self.local_hints
                if h.get("hint") != hint or h.get("target_key") != target_key
            ]
            self.local_hints.append(entry)
            self.local_hints = self.local_hints[-20:]
        self.dirty = True

    def record_opt_in_decision(
        self,
        target_key: str,
        *,
        auto_reporting: bool,
        diagnostic_reporting: bool,
        analytics_enabled: bool = False,
    ) -> None:
        """Persist a user's opt-in/opt-out decision so Repairs never nag repeatedly."""
        self.opt_in_decisions[target_key] = {
            "auto_reporting": bool(auto_reporting),
            "diagnostic_reporting": bool(diagnostic_reporting),
            "analytics_enabled": bool(analytics_enabled),
            "decided_at": datetime.now(UTC).isoformat(),
        }
        self.dirty = True

    def has_opt_in_decision(self, target_key: str) -> bool:
        """Return True if the user already made an opt-in/out decision for target."""
        return target_key in self.opt_in_decisions

    def track_issue(self, tracked: TrackedIssue) -> None:
        """Track a reported/commented issue for resolution notifications."""
        key = f"{tracked.repo.lower()}#{tracked.issue_number}"
        self.tracked_issues[key] = tracked
        while len(self.tracked_issues) > 200:
            oldest = next(iter(self.tracked_issues))
            self.tracked_issues.pop(oldest, None)
        self.dirty = True

    def is_analytics_due(self, domain: str) -> bool:
        """Return True if domain has never reported analytics or cooldown elapsed."""
        last_raw = self.analytics_last_sent.get(domain.lower())
        if not last_raw:
            return True
        days = max(
            1,
            int(
                self._config.get(
                    CONF_ANALYTICS_COOLDOWN_DAYS, DEFAULT_ANALYTICS_COOLDOWN_DAYS
                )
            ),
        )
        return (datetime.now(UTC) - _parse_iso(last_raw)) >= timedelta(days=days)

    def mark_analytics_sent(self, domain: str) -> None:
        """Record timestamp of successful GitHub analytics check-in for domain."""
        now_iso = datetime.now(UTC).isoformat()
        self.analytics_last_sent[domain.lower()] = now_iso
        self.stats.analytics_reports_sent += 1
        self.stats.last_analytics_at = now_iso
        self.dirty = True

    def store_draft(self, draft: PendingDraft) -> None:
        """Store draft while deduplicating by fingerprint/title and keeping bounded history."""
        duplicate_ids = [
            existing_id
            for existing_id, existing in self.pending_drafts.items()
            if (
                existing.fingerprint == draft.fingerprint
                or (existing.repo == draft.repo and existing.title == draft.title)
            )
        ]
        for existing_id in duplicate_ids:
            self.pending_drafts.pop(existing_id, None)
        self.pending_drafts[draft.draft_id] = draft
        while len(self.pending_drafts) > MAX_DRAFTS_STORED:
            oldest = next(iter(self.pending_drafts))
            self.pending_drafts.pop(oldest, None)
        self.dirty = True

    def is_in_cooldown(self, fp: str) -> bool:
        """Check whether fingerprint was handled within cooldown window."""
        ts_raw = self.cooldowns.get(fp)
        if not ts_raw:
            return False
        hours = max(
            1, int(self._config.get(CONF_COOLDOWN_HOURS, DEFAULT_COOLDOWN_HOURS))
        )
        try:
            ts = datetime.fromisoformat(ts_raw)
        except ValueError:
            return False
        if (datetime.now(UTC) - ts) < timedelta(hours=hours):
            return True
        self.cooldowns.pop(fp, None)
        return False

    def set_cooldown(self, fp: str) -> None:
        """Mark fingerprint as recently processed."""
        self.cooldowns[fp] = datetime.now(UTC).isoformat()
        self.dirty = True

    def record_occurrence(self, fp: str) -> tuple[int, str, str]:
        """Track occurrence count inside sliding window."""
        now = datetime.now(UTC)
        win_mins = max(
            1,
            int(
                self._config.get(
                    CONF_OCCURRENCE_WINDOW_MINUTES, DEFAULT_OCCURRENCE_WINDOW_MINUTES
                )
            ),
        )
        cutoff = now - timedelta(minutes=win_mins)
        stamps = [t for t in self.occurrence_windows.get(fp, []) if t >= cutoff]
        stamps.append(now)
        self.occurrence_windows[fp] = stamps
        return len(stamps), stamps[0].isoformat(), stamps[-1].isoformat()

    def within_rate_limits(
        self,
        full_repo: str,
        *,
        target_key: str | None = None,
        is_monorepo: bool = False,
    ) -> bool:
        """Enforce global hourly, global daily, and per-repo / per-target daily limits."""
        now = datetime.now(UTC)
        hour_ago = now - timedelta(hours=1)
        day_ago = now - timedelta(days=1)

        self.hourly_posts = [
            ts for ts in self.hourly_posts if _parse_iso(ts) >= hour_ago
        ]
        max_hour = max(
            1,
            int(
                self._config.get(CONF_MAX_ISSUES_PER_HOUR, DEFAULT_MAX_ISSUES_PER_HOUR)
            ),
        )
        if len(self.hourly_posts) >= max_hour:
            return False

        self.daily_posts = [ts for ts in self.daily_posts if _parse_iso(ts) >= day_ago]
        if len(self.daily_posts) >= DEFAULT_MAX_ISSUES_PER_DAY:
            return False

        repo_key = full_repo.lower()
        repo_list = [
            ts
            for ts in self.repo_daily_posts.get(repo_key, [])
            if _parse_iso(ts) >= day_ago
        ]
        self.repo_daily_posts[repo_key] = repo_list
        max_repo_day = max(
            1,
            int(
                self._config.get(
                    CONF_MAX_ISSUES_PER_REPO_DAY, DEFAULT_MAX_ISSUES_PER_REPO_DAY
                )
            ),
        )

        if is_monorepo and target_key:
            t_key = target_key.lower()
            target_list = [
                ts
                for ts in self.target_daily_posts.get(t_key, [])
                if _parse_iso(ts) >= day_ago
            ]
            self.target_daily_posts[t_key] = target_list
            if len(target_list) >= max_repo_day:
                return False
            monorepo_cap = max(max_repo_day, DEFAULT_MAX_ISSUES_PER_MONOREPO_DAY)
            return len(repo_list) < monorepo_cap

        return len(repo_list) < max_repo_day

    def is_submission_spaced(self) -> bool:
        """Return True if minimum interval since last live GitHub write has elapsed."""
        if not self.hourly_posts:
            return True
        last_ts = _parse_iso(self.hourly_posts[-1])
        return (datetime.now(UTC) - last_ts) >= timedelta(
            seconds=MIN_SUBMISSION_INTERVAL_SECONDS
        )

    def is_target_flood_paused(self, target_key: str) -> bool:
        """Return True if target is temporarily paused by the anti-flood breaker."""
        raw = self.target_paused_until.get(target_key)
        if not raw:
            return False
        if datetime.now(UTC) < _parse_iso(raw):
            return True
        self.target_paused_until.pop(target_key, None)
        self.dirty = True
        return False

    def record_target_unique_event(self, target_key: str, fp: str) -> bool:
        """Track unique fingerprints per target; pause target on crash-loop storm."""
        now = datetime.now(UTC)
        cutoff = now - timedelta(minutes=FLOOD_BREAKER_WINDOW_MINUTES)
        entries = [
            (ts, f)
            for ts, f in self._target_unique_fps.get(target_key, [])
            if ts >= cutoff
        ]
        if not any(f == fp for _, f in entries):
            entries.append((now, fp))
        self._target_unique_fps[target_key] = entries
        if len(entries) >= FLOOD_BREAKER_MAX_UNIQUE:
            pause_until = now + timedelta(minutes=FLOOD_BREAKER_PAUSE_MINUTES)
            self.target_paused_until[target_key] = pause_until.isoformat()
            self.dirty = True
            return True
        return False

    def enqueue_retry(
        self,
        *,
        kind: str,
        target_key: str,
        repo: str,
        fingerprint: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
        issue_number: int | None = None,
        error: str = "",
        reset_at: datetime | None = None,
    ) -> QueuedSubmission:
        """Buffer failed issue/comment in persistent outbox with exponential backoff."""
        now = datetime.now(UTC)
        existing = self.retry_queue.get(fingerprint)
        attempts = (existing.attempts + 1) if existing else 1
        backoff_secs = [120, 600, 1800, 7200, 21600][min(attempts - 1, 4)]
        next_at = now + timedelta(seconds=backoff_secs)
        if reset_at is not None:
            candidate = reset_at + timedelta(seconds=5)
            if candidate > next_at:
                next_at = candidate

        item = QueuedSubmission(
            queue_id=existing.queue_id if existing else uuid.uuid4().hex[:10],
            kind=kind,
            target_key=target_key,
            repo=repo,
            fingerprint=fingerprint,
            title=title,
            body=body,
            labels=list(labels or []),
            issue_number=issue_number,
            created_at=existing.created_at if existing else now.isoformat(),
            next_retry_at=next_at.isoformat(),
            attempts=attempts,
            last_error=error[:240],
        )
        self.retry_queue[fingerprint] = item
        while len(self.retry_queue) > MAX_RETRY_QUEUE_SIZE:
            oldest = next(iter(self.retry_queue))
            self.retry_queue.pop(oldest, None)
        self.stats.retry_queue_size = len(self.retry_queue)
        self.dirty = True
        return item

    def due_retries(self, limit: int = 3) -> list[QueuedSubmission]:
        """Return up to `limit` buffered submissions ready for retry."""
        now = datetime.now(UTC)
        due: list[QueuedSubmission] = []
        for fp, item in list(self.retry_queue.items()):
            if item.attempts >= MAX_RETRY_ATTEMPTS:
                self.retry_queue.pop(fp, None)
                self.dirty = True
                continue
            if _parse_iso(item.next_retry_at) <= now:
                due.append(item)
                if len(due) >= limit:
                    break
        self.stats.retry_queue_size = len(self.retry_queue)
        return due

    def remove_retry(self, fingerprint: str) -> None:
        """Remove a buffered submission after successful delivery or permanent drop."""
        if self.retry_queue.pop(fingerprint, None) is not None:
            self.stats.retry_queue_size = len(self.retry_queue)
            self.dirty = True

    def record_post_rate(
        self,
        full_repo: str,
        *,
        target_key: str | None = None,
    ) -> None:
        """Record timestamp of a created GitHub issue or comment for rate limiting."""
        now_iso = datetime.now(UTC).isoformat()
        self.hourly_posts.append(now_iso)
        self.daily_posts.append(now_iso)
        self.repo_daily_posts.setdefault(full_repo.lower(), []).append(now_iso)
        if target_key:
            self.target_daily_posts.setdefault(target_key.lower(), []).append(now_iso)
        self.dirty = True

    def clear_cooldowns(self, target_key: str | None = None) -> None:
        """Clear cooldowns, occurrence windows, and optionally dismissals."""
        if target_key is None:
            self.cooldowns.clear()
            self.dismissed_fps.clear()
            self.occurrence_windows.clear()
        else:
            self.cooldowns.clear()
            self.occurrence_windows.clear()
        self.dirty = True

