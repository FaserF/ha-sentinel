"""Extracted methods (part 1) for HaSentinelCoordinator."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.core import callback
from homeassistant.helpers.hassio import is_hassio

from .auth import GitHubAuthError
from .const import (
    CONF_INCLUDE_CORE_ADDONS,
    CONF_TARGET_OVERRIDES,
    DEFAULT_INCLUDE_CORE_ADDONS,
    DOMAIN,
    LOGGER,
    SEVERITY_LEVELS,
    TARGET_INTEGRATION,
)
from .discovery import (
    apply_target_policies,
    async_discover_addons,
    async_discover_integrations,
    async_resolve_renamed_repos,
)
from .event_pipeline import (
    async_check_resolved_issues,
    async_process_event,
    is_deterministic_deprecation_warning,
)
from .instance_id import async_get_sentinel_instance_id
from .log_monitor import (
    async_fetch_core_logs,
    async_poll_addon_logs,
    parse_core_log_lines,
)
from .models import LogEvent, SecurityFinding, TargetInfo
from .preview import async_render_preview, build_coordinator_snapshot
from .repairs import (
    async_clear_draft_alert,
    async_clear_opt_in_repair,
    async_raise_leak_guard_repair,
    async_sync_opt_in_summary_repair,
)
from .submission import async_flush_retry_queue

_is_deterministic_deprecation_warning = is_deterministic_deprecation_warning


class _HaSentinelCoordinatorPart1Mixin:
    """Mixin part 1 for HaSentinelCoordinator."""

    if TYPE_CHECKING:
        _addon_startup_counts: Any
        _collect_subentry_configs: Any
        _discovery_refresh_task: Any
        _drain_task: Any
        _last_discovery_at: Any
        _log_handler: Any
        _process_lock: Any
        analytics: Any
        async_set_updated_data: Any
        auth: Any
        catalog: Any
        config: Any
        config_backup: Any
        entry: Any
        github: Any
        hass: Any
        instance_id: Any
        learning: Any
        pending_drafts: Any
        redactor: Any
        security_analyzer: Any
        stats: Any
        store: Any
        targets: Any

    @callback
    def _handle_config_entry_changed(self, *_: Any) -> None:
        """Refresh harvested secrets and target discovery when config entries change."""
        self.hass.async_create_task(self.redactor.async_refresh_secrets(self.hass))
        if (
            self._discovery_refresh_task is not None
            and not self._discovery_refresh_task.done()
        ):
            return
        self._discovery_refresh_task = self.hass.async_create_task(
            self._async_debounced_discovery_refresh()
        )

    async def _async_debounced_discovery_refresh(self) -> None:
        """Coalesce config-entry change bursts, then auto-discover new integrations."""
        try:
            await asyncio.sleep(2.0)
            await self.async_refresh_discovery()
            self.async_set_updated_data(self._build_snapshot())
        except asyncio.CancelledError:
            raise
        except Exception as err:
            LOGGER.debug("Debounced discovery refresh failed: %s", err)

    @callback
    def _schedule_log_drain(self) -> None:
        """Debounce live log queue processing to avoid tight loops."""
        if self._drain_task is not None and not self._drain_task.done():
            return
        self._drain_task = self.hass.async_create_task(self._async_debounced_drain())

    async def _async_debounced_drain(self) -> None:
        """Wait briefly to coalesce burst log lines, then process queue."""
        try:
            await asyncio.sleep(2.0)
            await self._async_drain_log_queue()
            if self.store.dirty:
                await self.store.async_save()
                self.async_set_updated_data(self._build_snapshot())
        except asyncio.CancelledError:
            raise
        except Exception as err:
            LOGGER.warning("Error draining integration log queue: %s", err)

    async def _async_startup_backfill(self) -> None:
        """Scan recent core logs once at startup for early component failures."""
        core_lines = await async_fetch_core_logs(self.hass, lines=500)
        if not core_lines:
            return
        events = parse_core_log_lines(core_lines, self._integration_min_levels())
        for ev in events:
            self._log_handler.queue.append(ev)
        if events:
            await self._async_drain_log_queue()
            if self.store.dirty:
                await self.store.async_save()

    def _integration_min_levels(self) -> dict[str, int]:
        """Build mapping of enabled integration:<domain> -> minimum logging levelno."""
        return {
            t.target_key: SEVERITY_LEVELS.get(t.min_severity, 40)
            for t in self.targets.values()
            if t.kind == TARGET_INTEGRATION and t.enabled and t.full_repo
        }

    def _target_min_levelno(self, target: TargetInfo) -> int:
        """Return minimum numeric logging level for target."""
        return SEVERITY_LEVELS.get(target.min_severity, 40)

    def _sync_opt_in_repairs(self) -> None:
        """Raise one consolidated opt-in Repair for undecided supported integrations."""
        subentries = self._collect_subentry_configs()
        overrides = self.config.get(CONF_TARGET_OVERRIDES) or {}
        pending: list[TargetInfo] = []
        for target in self.targets.values():
            if (
                target.kind != TARGET_INTEGRATION
                or target.short_name == DOMAIN
                or not target.full_repo
                or not (target.is_official or target.is_faserf)
            ):
                continue
            if (
                self.store.has_opt_in_decision(target.target_key)
                or target.target_key in subentries
                or target.target_key in overrides
            ):
                continue
            pending.append(target)
        async_sync_opt_in_summary_repair(self.hass, pending)

    async def async_apply_bulk_opt_in_decisions(
        self,
        target_keys: list[str],
        *,
        auto_reporting: bool,
        diagnostic_reporting: bool,
        analytics_enabled: bool = False,
    ) -> None:
        """Persist opt-in decisions for multiple targets in a single refresh."""
        for target_key in target_keys:
            self.store.record_opt_in_decision(
                target_key,
                auto_reporting=auto_reporting,
                diagnostic_reporting=diagnostic_reporting,
                analytics_enabled=analytics_enabled,
            )
            target = self.targets.get(target_key)
            if target is not None:
                async_clear_opt_in_repair(self.hass, target.short_name)
        await self.async_refresh_discovery()
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())

    async def async_apply_opt_in_decision(
        self,
        target_key: str,
        *,
        auto_reporting: bool,
        diagnostic_reporting: bool,
        analytics_enabled: bool = False,
        untested_confirmed: bool = False,
    ) -> None:
        """Persist opt-in decision from Repair or Discovery flow and update targets."""
        self.store.record_opt_in_decision(
            target_key,
            auto_reporting=auto_reporting,
            diagnostic_reporting=diagnostic_reporting,
            analytics_enabled=analytics_enabled,
        )
        if untested_confirmed:
            overrides = dict(self.entry.options.get(CONF_TARGET_OVERRIDES) or {})
            ov = dict(overrides.get(target_key) or {})
            ov.update(
                {
                    "untested_confirmed": True,
                    "enabled": auto_reporting,
                    "diagnostic_reporting": diagnostic_reporting,
                    "analytics_enabled": analytics_enabled,
                }
            )
            overrides[target_key] = ov
            self.config[CONF_TARGET_OVERRIDES] = overrides
            self.hass.config_entries.async_update_entry(
                self.entry,
                options={**self.entry.options, CONF_TARGET_OVERRIDES: overrides},
            )
        target = self.targets.get(target_key)
        if target is not None:
            async_clear_opt_in_repair(self.hass, target.short_name)
        await self.async_refresh_discovery()
        if analytics_enabled and target_key in self.targets and self.instance_id:
            await self.analytics.async_report_for_target(
                self.hass, self.targets[target_key], self.instance_id
            )
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())

    async def async_refresh_discovery(self) -> None:
        """Discover installed custom integrations & add-ons, apply policies, and sync renamed repos."""
        owner = self.auth.get_authenticated_owner()
        if owner is None:
            try:
                await self.auth.async_initialize()
                owner = self.auth.get_authenticated_owner()
            except GitHubAuthError as err:
                LOGGER.debug("Deferred auth init during discovery failed: %s", err)

        integrations = await async_discover_integrations(self.hass)
        include_core = bool(
            self.config.get(CONF_INCLUDE_CORE_ADDONS, DEFAULT_INCLUDE_CORE_ADDONS)
        )
        addons = await async_discover_addons(
            self.hass, self.github, include_core=include_core
        )
        self.targets = apply_target_policies(
            integrations + addons,
            self.config,
            owner,
            catalog=self.catalog,
            opt_in_decisions=self.store.opt_in_decisions,
            subentry_configs=self._collect_subentry_configs(),
        )

        renamed = await async_resolve_renamed_repos(
            self.targets, self.github, self.config, owner
        )
        if renamed:
            self._persist_renamed_overrides(renamed)

        self._sync_opt_in_repairs()
        self.redactor.set_public_targets(self.targets.values(), owner=owner)
        self._log_handler.update_targets(self._integration_min_levels())
        self._last_discovery_at = datetime.now(UTC)

    def _persist_renamed_overrides(self, renamed: dict[str, tuple[str, str]]) -> None:
        """Update stored target repo_override entries when GitHub renamed a repository."""
        raw_overrides = self.config.get(CONF_TARGET_OVERRIDES)
        if not isinstance(raw_overrides, dict):
            return
        updated_overrides = dict(raw_overrides)
        changed = False
        for target_key, (old_full, new_full) in renamed.items():
            ov = updated_overrides.get(target_key)
            if isinstance(ov, dict) and ov.get("repo_override"):
                if old_full.lower() in str(ov["repo_override"]).strip().lower():
                    updated_overrides[target_key] = {**ov, "repo_override": new_full}
                    changed = True
        if changed:
            self.config[CONF_TARGET_OVERRIDES] = updated_overrides
            self.hass.config_entries.async_update_entry(
                self.entry,
                options={
                    **self.entry.options,
                    CONF_TARGET_OVERRIDES: updated_overrides,
                },
            )

    async def async_run_security_scan(
        self, *, force: bool = True, reset_snooze: bool = False
    ) -> list[SecurityFinding]:
        """Run dynamic custom integration security & compatibility analysis."""
        if reset_snooze:
            self.store.clear_snoozed_security_findings()
        snoozed = set(self.store.snoozed_security_findings.keys())
        findings = await self.security_analyzer.async_scan_all(
            self.hass, force=force, snoozed_ids=snoozed
        )
        self.stats.security_findings_count = len(findings)
        self.stats.security_critical_count = sum(
            1
            for f in findings
            if f.severity in ("critical", "high") and f.finding_id not in snoozed
        )
        if self.security_analyzer.last_scan_at is not None:
            self.stats.last_security_scan_at = (
                self.security_analyzer.last_scan_at.isoformat()
            )
        self.store.dirty = True
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())
        return findings

    async def async_report_analytics(self, *, force: bool = False) -> int:
        """Report anonymous GitHub Discussions analytics for opted-in integrations."""
        if not self.instance_id:
            self.instance_id = await async_get_sentinel_instance_id(self.hass)
        sent = await self.analytics.async_report_due_targets(
            self.hass, self.targets, self.instance_id, force=force
        )
        if sent:
            await self.store.async_save()
            self.async_set_updated_data(self._build_snapshot())
        return sent

    async def _async_update_data(self) -> dict[str, Any]:
        """Periodic coordinator refresh: discovery, add-on logs, dedup, analytics, security."""
        now = datetime.now(UTC)
        if self._last_discovery_at is None or (
            now - self._last_discovery_at
        ) > timedelta(minutes=30):
            await self.catalog.async_refresh()
            await self.async_refresh_discovery()
            await self.redactor.async_refresh_secrets(self.hass)

        addon_states: dict[str, str] = {}
        if is_hassio(self.hass):
            sup = get_supervisor_client(self.hass)
            if sup is not None:
                try:
                    for addon in await sup.addons.list():
                        slug = str(getattr(addon, "slug", "") or "")
                        if slug:
                            addon_states[slug] = str(getattr(addon, "state", "") or "")
                except Exception as err:
                    LOGGER.debug("Failed fetching Supervisor add-on states: %s", err)

        addon_events = await async_poll_addon_logs(
            self.hass,
            self.targets,
            self.store.seen_addon_hashes,
            self._target_min_levelno,
            addon_states=addon_states,
            startup_counts=self._addon_startup_counts,
        )
        async with self._process_lock:
            for ev in addon_events:
                await async_process_event(self, ev)

        await self._async_drain_log_queue()
        for label, coro in (
            ("retry_queue", async_flush_retry_queue(self)),
            ("resolved_issues", async_check_resolved_issues(self)),
        ):
            try:
                await coro
            except Exception as err:
                LOGGER.warning("Periodic %s check failed: %s", label, err)

        if self.instance_id:
            try:
                await self.analytics.async_report_due_targets(
                    self.hass, self.targets, self.instance_id, force=False
                )
            except Exception as err:
                LOGGER.warning("Periodic analytics reporting failed: %s", err)

        if self.security_analyzer.is_scan_due():
            try:
                snoozed = set(self.store.snoozed_security_findings.keys())
                findings = await self.security_analyzer.async_scan_all(
                    self.hass, force=False, snoozed_ids=snoozed
                )
                self.stats.security_findings_count = len(findings)
                self.stats.security_critical_count = sum(
                    1
                    for f in findings
                    if f.severity in ("critical", "high")
                    and f.finding_id not in snoozed
                )
                if self.security_analyzer.last_scan_at is not None:
                    self.stats.last_security_scan_at = (
                        self.security_analyzer.last_scan_at.isoformat()
                    )
            except Exception as err:
                LOGGER.warning("Periodic security scan failed: %s", err)

        if self.github.rate_limit_remaining is None:
            await self.github.async_refresh_rate_limit()

        if self.config_backup.is_enabled:
            await self.config_backup.async_sync_bidirectional()

        self.stats.api_circuit_open = self.github.is_circuit_open
        self.stats.retry_queue_size = len(self.store.retry_queue)
        self.stats.last_scan_at = now.isoformat()
        self.store.dirty = True
        await self.store.async_save()
        return self._build_snapshot()

    async def _async_drain_log_queue(self) -> None:
        """Process all queued integration log events sequentially."""
        async with self._process_lock:
            while self._log_handler.queue:
                ev = self._log_handler.queue.popleft()
                await async_process_event(self, ev)

    async def _async_process_event(self, event: LogEvent) -> str:
        """Process a single LogEvent through the full pipeline."""
        return await async_process_event(self, event)

    async def async_scan_now(self) -> dict[str, Any]:
        """Force immediate catalog, discovery, secret refresh, and log scan."""
        await self.catalog.async_refresh(force=True)
        await self.async_refresh_discovery()
        await self.redactor.async_refresh_secrets(self.hass)
        return await self._async_update_data()

    async def async_approve_draft(self, draft_id: str) -> dict[str, Any]:
        """Re-verify Layer 4 Leak Guard, publish draft to GitHub, and clear alert."""
        draft = self.pending_drafts.get(draft_id)
        if draft is None:
            raise ValueError(f"Unknown draft ID: {draft_id}")

        passed, reasons = self.redactor.verify_no_leaks(draft.title, draft.body)
        if not passed:
            self.stats.leak_guard_blocks += 1
            async_raise_leak_guard_repair(self.hass, draft.target_name, reasons)
            raise ValueError(
                f"Leak Guard aborted draft {draft_id}: {', '.join(reasons)}"
            )

        owner, repo = draft.repo.split("/", 1)
        target = self.targets.get(draft.target_key)
        created = await self.github.async_create_issue(
            owner,
            repo,
            draft.title,
            draft.body,
            labels=draft.labels,
            account_id=target.account_id if target else None,
        )
        self.pending_drafts.pop(draft_id, None)
        await async_clear_draft_alert(self.hass, draft_id, config=self.config)
        self.stats.issues_created += 1
        self.stats.last_issue_url = str(created.get("html_url") or "") or None
        self.store.set_cooldown(draft.fingerprint)
        self.store.record_post_rate(draft.repo, target_key=draft.target_key)
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())
        return created

    async def async_dismiss_draft(
        self, draft_id: str, *, learn_rule: bool = False
    ) -> None:
        """Dismiss a draft, record its fingerprint, optionally learn suppression, and clear alert."""
        draft = self.pending_drafts.pop(draft_id, None)
        await async_clear_draft_alert(self.hass, draft_id, config=self.config)
        if draft is not None:
            self.store.dismissed_fps.add(draft.fingerprint)
            self.store.set_cooldown(draft.fingerprint)
            self.learning.record_dismissal(
                draft.target_key,
                draft.title,
                threshold=1 if learn_rule else 2,
            )
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())

    async def async_clear_cooldowns(self, target_key: str | None = None) -> None:
        """Clear stored cooldowns and dismissals."""
        self.store.clear_cooldowns(target_key)
        await self.store.async_save()
        self.async_set_updated_data(self._build_snapshot())

    async def async_preview_draft(
        self,
        *,
        draft_id: str | None = None,
        target_key: str | None = None,
        sample_message: str | None = None,
        severity: str = "ERROR",
    ) -> dict[str, Any]:
        """Return full sanitized preview + leak guard + duplicate check without posting."""
        return await async_render_preview(
            self,
            draft_id=draft_id,
            target_key=target_key,
            sample_message=sample_message,
            severity=severity,
        )

    def _build_snapshot(self) -> dict[str, Any]:
        """Build sensor-ready coordinator data snapshot."""
        return build_coordinator_snapshot(self)
