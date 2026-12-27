"""Extracted methods (part 2) for HaSentinelCoordinator."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import SIGNAL_CONFIG_ENTRY_CHANGED
from homeassistant.const import (
    EVENT_HOMEASSISTANT_STARTED,
    EVENT_HOMEASSISTANT_STOP,
    EVENT_SERVICE_REGISTERED,
)
from homeassistant.core import Event, callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect

from .auth import GitHubAuthError, GitHubReauthRequiredError
from .const import (
    CONF_PROFILES,
    CONF_SUBENTRY_TARGET_KEY,
    LOGGER,
    SUBENTRY_TYPE_REPOSITORY,
)
from .event_pipeline import (
    is_deterministic_deprecation_warning,
)
from .instance_id import async_get_sentinel_instance_id
from .models import PendingDraft, ReporterStats, SecurityFinding
from .preview import async_render_preview, build_coordinator_snapshot
from .profiles import DEFAULT_PROFILES, PROFILE_REGISTRY
from .repairs import (
    async_clear_draft_alert,
    async_clear_issues_by_prefix,
    async_sync_draft_alerts,
)

_is_deterministic_deprecation_warning = is_deterministic_deprecation_warning


class _HaSentinelCoordinatorPart2Mixin:
    """Mixin part 2 for HaSentinelCoordinator."""

    if TYPE_CHECKING:
        _async_startup_backfill: Any
        _build_snapshot: Any
        _discovery_refresh_task: Any
        _drain_task: Any
        _handle_config_entry_changed: Any
        _handler_attached: Any
        _log_handler: Any
        _unsub_dispatcher: Any
        _unsub_service_registered: Any
        async_refresh_discovery: Any
        async_set_updated_data: Any
        auth: Any
        catalog: Any
        config: Any
        config_backup: Any
        entry: Any
        hass: Any
        instance_id: Any
        learning: Any
        redactor: Any
        retry_outbox: Any
        security_analyzer: Any
        store: Any
        update_manager: Any
        dependency_prs: Any

    @property
    def pending_drafts(self) -> dict[str, PendingDraft]:
        """Expose pending drafts from persistent store."""
        return self.store.pending_drafts

    @property
    def stats(self) -> ReporterStats:
        """Expose operational metrics from persistent store."""
        return self.store.stats

    def get_recent_logs(self, target_key: str) -> list[str]:
        """Return recent formatted log lines buffered for a target."""
        return self._log_handler.get_recent_logs(target_key)

    @property
    def active_profiles(self) -> list[str]:
        """Return active operational profile IDs."""
        return [
            p.profile_id
            for p in PROFILE_REGISTRY.resolve_profiles(
                self.config.get(CONF_PROFILES) or DEFAULT_PROFILES
            )
        ]

    def _collect_subentry_configs(self) -> dict[str, dict[str, Any]]:
        """Build mapping of target_key/repo -> per-repo ConfigSubentry data."""
        mapped: dict[str, dict[str, Any]] = {}
        subentries = getattr(self.entry, "subentries", None)
        if not isinstance(subentries, dict):
            return mapped
        for sub in subentries.values():
            if getattr(sub, "subentry_type", "") != SUBENTRY_TYPE_REPOSITORY:
                continue
            data = dict(getattr(sub, "data", {}) or {})
            tkey = str(data.get(CONF_SUBENTRY_TARGET_KEY) or "").strip()
            repo = str(data.get("repo") or "").strip().lower()
            if tkey:
                mapped[tkey] = data
            if repo:
                mapped[repo] = data
        return mapped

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

    async def _async_sync_draft_alerts(self) -> None:
        """Reconcile active Repair/notification alerts with persisted drafts."""
        await async_sync_draft_alerts(self.hass, self.pending_drafts, self.config)

    async def async_setup(self) -> None:
        """Load persisted state, resolve instance ID, attach handlers, and defer network setup."""
        await self.store.async_load()
        await self.retry_outbox.async_load()
        await self.update_manager.async_setup()
        await self.dependency_prs.async_setup()
        self.config_backup.load_persisted_state()
        self.instance_id = await async_get_sentinel_instance_id(self.hass)
        await self._async_sync_draft_alerts()

        pending_opt_in = self.config.get("pending_discovery_opt_in")
        if isinstance(pending_opt_in, dict) and pending_opt_in.get("target_key"):
            self.store.record_opt_in_decision(
                str(pending_opt_in["target_key"]),
                auto_reporting=bool(pending_opt_in.get("auto_reporting", False)),
                diagnostic_reporting=bool(
                    pending_opt_in.get("diagnostic_reporting", True)
                ),
                analytics_enabled=bool(pending_opt_in.get("analytics_enabled", False)),
            )

        bulk_decisions = self.config.get("bulk_opt_in_decisions")
        if isinstance(bulk_decisions, dict):
            for tkey, dec in bulk_decisions.items():
                if isinstance(dec, dict) and not self.store.has_opt_in_decision(
                    str(tkey)
                ):
                    self.store.record_opt_in_decision(
                        str(tkey),
                        auto_reporting=bool(dec.get("auto_reporting", False)),
                        diagnostic_reporting=bool(
                            dec.get("diagnostic_reporting", True)
                        ),
                        analytics_enabled=bool(dec.get("analytics_enabled", False)),
                    )

        # Clean up legacy per-item spam repairs immediately on setup, even before GitHub auth.
        async_clear_issues_by_prefix(
            self.hass, "opt_in_", keep_issue_id="opt_in_summary"
        )
        async_clear_issues_by_prefix(
            self.hass, "security_", keep_issue_id="security_advisory_summary"
        )

        logging.getLogger().addHandler(self._log_handler)
        self._handler_attached = True
        self._unsub_dispatcher = async_dispatcher_connect(
            self.hass, SIGNAL_CONFIG_ENTRY_CHANGED, self._handle_config_entry_changed
        )

        @callback
        def _on_service_registered(event: Event) -> None:
            if self.retry_outbox.pending_count <= 0:
                return
            data = event.data or {}
            domain = str(data.get("domain") or "").strip()
            service = str(data.get("service") or "").strip()
            if domain and service:
                self.entry.async_create_background_task(
                    self.hass,
                    self.retry_outbox.async_handle_service_registered(domain, service),
                    f"ha_sentinel_outbox_recover_{domain}_{service}",
                )

        self._unsub_service_registered = self.hass.bus.async_listen(
            EVENT_SERVICE_REGISTERED, _on_service_registered
        )

        # Defer heavy GitHub/Supervisor/discovery/backfill I/O so HA bootstrap is never blocked.
        async def _async_deferred_init(_event: Event | None = None) -> None:
            try:
                await self.auth.async_initialize()
            except GitHubReauthRequiredError as err:
                LOGGER.warning("GitHub re-authentication required: %s", err)
                self.entry.async_start_reauth(self.hass)
                return
            except GitHubAuthError as err:
                LOGGER.warning("GitHub initialization warning: %s", err)

            try:
                await self.catalog.async_refresh()
                await self.async_refresh_discovery()
                await self.redactor.async_refresh_secrets(self.hass)
                await self._async_startup_backfill()
                if self.retry_outbox.pending_count > 0:
                    await self.retry_outbox.async_flush_outbox(
                        force=False, reason="ha_started"
                    )
                self.async_set_updated_data(self._build_snapshot())
            except Exception as err:
                LOGGER.debug("Deferred HA Sentinel initialization error: %s", err)

        if self.hass.is_running:
            self.entry.async_create_background_task(
                self.hass,
                _async_deferred_init(),
                "ha_sentinel_deferred_init",
            )
        else:
            unsub_holder: list[Any] = []

            def _on_ha_started(event: Any) -> None:
                unsub_holder.clear()
                self.entry.async_create_background_task(
                    self.hass,
                    _async_deferred_init(event),
                    "ha_sentinel_deferred_init",
                    eager_start=False,
                )

            unsub_holder.append(
                self.hass.bus.async_listen_once(
                    EVENT_HOMEASSISTANT_STARTED,
                    _on_ha_started,
                )
            )

            def _safe_unsub() -> None:
                if unsub_holder:
                    cb = unsub_holder.pop()
                    cb()

            self.entry.async_on_unload(_safe_unsub)

        @callback
        def _on_ha_stop(_event: Event) -> None:
            if self._drain_task is not None and not self._drain_task.done():
                self._drain_task.cancel()
            if (
                self._discovery_refresh_task is not None
                and not self._discovery_refresh_task.done()
            ):
                self._discovery_refresh_task.cancel()

        self.entry.async_on_unload(
            self.hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_ha_stop)
        )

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

    async def async_shutdown(self) -> None:
        """Detach log handler, cancel pending tasks, and persist state."""
        if self._handler_attached:
            logging.getLogger().removeHandler(self._log_handler)
            self._handler_attached = False
        if self._unsub_dispatcher is not None:
            self._unsub_dispatcher()
            self._unsub_dispatcher = None
        if self._unsub_service_registered is not None:
            self._unsub_service_registered()
            self._unsub_service_registered = None
        await self.retry_outbox.async_shutdown()
        await self.update_manager.async_shutdown()
        await self.dependency_prs.async_shutdown()
        if self._drain_task is not None and not self._drain_task.done():
            self._drain_task.cancel()
        if (
            self._discovery_refresh_task is not None
            and not self._discovery_refresh_task.done()
        ):
            self._discovery_refresh_task.cancel()
        await self.store.async_save()
