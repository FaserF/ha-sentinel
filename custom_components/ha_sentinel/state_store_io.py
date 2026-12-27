"""Load/save persistence mixin for ReporterStateStore."""

from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING, Any

from .const import LOGGER, MAX_SEEN_ADDON_LINES
from .learning import LearnedRule
from .models import PendingDraft, QueuedSubmission, ReporterStats, TrackedIssue


class _ReporterStateStoreIOMixin:
    """Serialization helpers for ReporterStateStore."""

    if TYPE_CHECKING:
        _store: Any
        analytics_last_sent: dict[str, str]
        classification_counts: dict[str, int]
        config_backup_state: dict[str, Any]
        update_manager_state: dict[str, Any]
        cooldowns: dict[str, str]
        daily_posts: list[str]
        dirty: bool
        dismissed_fps: set[str]
        hourly_posts: list[str]
        learned_rules: dict[str, LearnedRule]
        local_hints: list[dict[str, str]]
        opt_in_decisions: dict[str, dict[str, Any]]
        pending_drafts: dict[str, PendingDraft]
        repo_daily_posts: dict[str, list[str]]
        retry_queue: dict[str, QueuedSubmission]
        seen_addon_hashes: dict[str, deque[str]]
        snoozed_security_findings: dict[str, str]
        stats: ReporterStats
        target_daily_posts: dict[str, list[str]]
        target_paused_until: dict[str, str]
        tracked_issues: dict[str, TrackedIssue]

    async def async_load(self) -> None:
        """Restore persisted coordinator state from .storage."""
        data = await self._store.async_load()
        if not isinstance(data, dict):
            return
        self.cooldowns = dict(data.get("cooldowns") or {})
        self.dismissed_fps = set(data.get("dismissed_fps") or [])
        self.hourly_posts = list(data.get("hourly_posts") or [])
        self.daily_posts = list(data.get("daily_posts") or [])
        self.repo_daily_posts = {
            str(k): list(v) for k, v in (data.get("repo_daily_posts") or {}).items()
        }
        self.target_daily_posts = {
            str(k): list(v) for k, v in (data.get("target_daily_posts") or {}).items()
        }
        self.target_paused_until = {
            str(k): str(v) for k, v in (data.get("target_paused_until") or {}).items()
        }
        self.opt_in_decisions = {
            str(k): dict(v)
            for k, v in (data.get("opt_in_decisions") or {}).items()
            if isinstance(v, dict)
        }
        self.analytics_last_sent = {
            str(k): str(v) for k, v in (data.get("analytics_last_sent") or {}).items()
        }
        self.classification_counts = {
            str(k): int(v) for k, v in (data.get("classification_counts") or {}).items()
        }
        self.local_hints = [
            {str(lk): str(lv) for lk, lv in h.items()}
            for h in (data.get("local_hints") or [])
            if isinstance(h, dict)
        ][-20:]
        self.snoozed_security_findings = {
            str(k): str(v)
            for k, v in (data.get("snoozed_security_findings") or {}).items()
            if str(k).strip()
        }
        raw_cb = data.get("config_backup_state")
        self.config_backup_state = dict(raw_cb) if isinstance(raw_cb, dict) else {}
        raw_um = data.get("update_manager_state")
        self.update_manager_state = dict(raw_um) if isinstance(raw_um, dict) else {}
        for r_key, r_raw in (data.get("learned_rules") or {}).items():
            try:
                self.learned_rules[str(r_key)] = LearnedRule.from_dict(r_raw)
            except Exception as err:
                LOGGER.debug("Skipping invalid stored learned rule: %s", err)
        for t_key, t_raw in (data.get("tracked_issues") or {}).items():
            try:
                self.tracked_issues[str(t_key)] = TrackedIssue.from_dict(t_raw)
            except Exception as err:
                LOGGER.debug("Skipping invalid stored tracked issue: %s", err)
        for fp_key, q_raw in (data.get("retry_queue") or {}).items():
            try:
                self.retry_queue[str(fp_key)] = QueuedSubmission.from_dict(q_raw)
            except Exception as err:
                LOGGER.debug("Skipping invalid stored retry item: %s", err)
        for d_raw in (data.get("pending_drafts") or {}).values():
            try:
                draft = PendingDraft.from_dict(d_raw)
                self.pending_drafts[draft.draft_id] = draft
            except Exception as err:
                LOGGER.debug("Skipping invalid stored draft: %s", err)
        for slug, hashes in (data.get("seen_addon_hashes") or {}).items():
            self.seen_addon_hashes[str(slug)] = deque(
                [str(h) for h in hashes], maxlen=MAX_SEEN_ADDON_LINES
            )
        st = data.get("stats") or {}
        self.stats = ReporterStats(
            issues_created=int(st.get("issues_created", 0)),
            comments_posted=int(st.get("comments_posted", 0)),
            duplicates_suppressed=int(st.get("duplicates_suppressed", 0)),
            outdated_suppressed=int(st.get("outdated_suppressed", 0)),
            filtered_local=int(st.get("filtered_local", 0)),
            rate_limited_suppressed=int(st.get("rate_limited_suppressed", 0)),
            leak_guard_blocks=int(st.get("leak_guard_blocks", 0)),
            retry_queue_size=len(self.retry_queue),
            last_issue_url=st.get("last_issue_url"),
            last_scan_at=st.get("last_scan_at"),
            analytics_reports_sent=int(st.get("analytics_reports_sent", 0)),
            last_analytics_at=st.get("last_analytics_at"),
            security_findings_count=int(st.get("security_findings_count", 0)),
            security_critical_count=int(st.get("security_critical_count", 0)),
            last_security_scan_at=st.get("last_security_scan_at"),
        )

    async def async_save(self) -> None:
        """Persist coordinator state to .storage."""
        payload = {
            "cooldowns": self.cooldowns,
            "dismissed_fps": sorted(self.dismissed_fps),
            "hourly_posts": self.hourly_posts[-100:],
            "daily_posts": self.daily_posts[-200:],
            "repo_daily_posts": self.repo_daily_posts,
            "target_daily_posts": self.target_daily_posts,
            "target_paused_until": self.target_paused_until,
            "opt_in_decisions": self.opt_in_decisions,
            "analytics_last_sent": self.analytics_last_sent,
            "classification_counts": self.classification_counts,
            "local_hints": self.local_hints[-20:],
            "snoozed_security_findings": self.snoozed_security_findings,
            "config_backup_state": self.config_backup_state,
            "update_manager_state": self.update_manager_state,
            "learned_rules": {k: v.to_dict() for k, v in self.learned_rules.items()},
            "tracked_issues": {k: v.to_dict() for k, v in self.tracked_issues.items()},
            "retry_queue": {k: v.to_dict() for k, v in self.retry_queue.items()},
            "pending_drafts": {k: v.to_dict() for k, v in self.pending_drafts.items()},
            "seen_addon_hashes": {
                k: list(v) for k, v in self.seen_addon_hashes.items()
            },
            "stats": {
                "issues_created": self.stats.issues_created,
                "comments_posted": self.stats.comments_posted,
                "duplicates_suppressed": self.stats.duplicates_suppressed,
                "outdated_suppressed": self.stats.outdated_suppressed,
                "filtered_local": self.stats.filtered_local,
                "rate_limited_suppressed": self.stats.rate_limited_suppressed,
                "leak_guard_blocks": self.stats.leak_guard_blocks,
                "last_issue_url": self.stats.last_issue_url,
                "last_scan_at": self.stats.last_scan_at,
                "analytics_reports_sent": self.stats.analytics_reports_sent,
                "last_analytics_at": self.stats.last_analytics_at,
                "security_findings_count": self.stats.security_findings_count,
                "security_critical_count": self.stats.security_critical_count,
                "last_security_scan_at": self.stats.last_security_scan_at,
            },
        }
        await self._store.async_save(payload)
        self.dirty = False
