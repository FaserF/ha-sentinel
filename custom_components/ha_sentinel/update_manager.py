"""Autonomous Update Manager coordinating classification, scheduling, approvals, notifications, and Rclone offload."""

from __future__ import annotations

import asyncio
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

from homeassistant.components import persistent_notification
from homeassistant.const import EVENT_STATE_CHANGED
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.event import async_track_time_interval

from .const import (
    CONF_RCLONE_OFFLOAD_ENABLED,
    CONF_RCLONE_OFFLOAD_MODE,
    CONF_RCLONE_REMOTE_SUBPATH,
    CONF_UPDATE_MANAGER_DRY_RUN,
    CONF_UPDATE_MANAGER_ENABLED,
    CONF_UPDATE_MANAGER_PAUSED,
    CONF_UPDATE_MANAGER_PRESET,
    CONF_UPDATE_NOTIFY_SERVICES,
    CONF_UPDATE_NOTIFY_VERBOSITY,
    DOMAIN,
    LOGGER,
    UPDATE_ACTION_URL_PATH,
    UPDATE_MOBILE_APPROVE_PREFIX,
    UPDATE_MOBILE_DEFER_PREFIX,
    UPDATE_MOBILE_SKIP_PREFIX,
)
from .update_actions import (
    UpdateActionView,
    async_offload_all_backups,
    async_offload_single_backup,
    parse_notify_services,
)
from .update_executor import UpdateExecutor, UpdateRunResult
from .update_notify_format import (
    clean_update_display_name,
    format_failure_or_quarantine,
    is_german_locale,
    notification_tag_for_entity,
)
from .update_policy import (
    UpdateCandidate,
    UpdateDecision,
    async_preload_update_policy_spec,
    classify_update_entity,
    evaluate_candidate,
    get_update_policy_spec,
    is_in_window,
    is_presence_guard_active,
    next_window_hint,
    sort_candidates_by_order,
)

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

_HTTP_VIEW_KEY = f"{DOMAIN}_update_action_view_registered"
_EVAL_INTERVAL = timedelta(minutes=5)
_MAX_HISTORY = 100


class AutonomousUpdateManager:
    """Monitors HA update.* entities, executes safe updates, and bridges backups to Rclone."""

    def __init__(self, hass: HomeAssistant, coordinator: HaSentinelCoordinator) -> None:
        self._hass = hass
        self._coord = coordinator
        self._executor = UpdateExecutor(hass)
        self._unsubs: list[Any] = []
        self._debounce_task: asyncio.Task[None] | None = None
        self._eval_lock = asyncio.Lock()
        self.last_candidates: list[UpdateCandidate] = []
        self.last_decisions: dict[str, UpdateDecision] = {}
        self.last_evaluated_at: str | None = None

    @property
    def _state(self) -> dict[str, Any]:
        return self._coord.store.update_manager_state

    @property
    def enabled(self) -> bool:
        return bool(self._coord.config.get(CONF_UPDATE_MANAGER_ENABLED, False))

    @property
    def rclone_offload_enabled(self) -> bool:
        return bool(self._coord.config.get(CONF_RCLONE_OFFLOAD_ENABLED, False))

    async def async_setup(self) -> None:
        """Attach event listeners, HTTP approval endpoint, and 5-min scheduler."""
        await async_preload_update_policy_spec(self._hass)
        if getattr(self._hass, "http", None) is not None and not self._hass.data.get(_HTTP_VIEW_KEY):
            self._hass.http.register_view(UpdateActionView())
            self._hass.data[_HTTP_VIEW_KEY] = True

        @callback
        def _on_state_changed(event: Event[Any]) -> None:
            eid = str(event.data.get("entity_id") or "")
            if not eid.startswith("update."):
                return
            self._schedule_debounced_eval()

        @callback
        def _on_mobile_action(event: Event) -> None:
            action = str(event.data.get("action") or "")
            if action.startswith("HA_SENTINEL_RETRY:"):
                eid = action.removeprefix("HA_SENTINEL_RETRY:").strip()
                if eid:
                    self._hass.async_create_task(self.async_approve_update(eid))
                return
            if action.startswith("HA_SENTINEL_UNQUARANTINE:"):
                eid = action.removeprefix("HA_SENTINEL_UNQUARANTINE:").strip()
                if eid:
                    self._hass.async_create_task(self.async_unquarantine(eid))
                return
            for prefix, mode in (
                (UPDATE_MOBILE_APPROVE_PREFIX, "approve"),
                (UPDATE_MOBILE_DEFER_PREFIX, "defer"),
                (UPDATE_MOBILE_SKIP_PREFIX, "skip"),
            ):
                if action.startswith(prefix):
                    tok = action[len(prefix) :]
                    self._hass.async_create_task(self._async_handle_mobile_token(mode, tok))
                    return

        async def _on_backup_created(event: Event) -> None:
            if not self.rclone_offload_enabled:
                return
            data = dict(event.data or {})
            if data.get("cloud_native"):
                return
            fpath = str(data.get("path") or "").strip()
            dom = str(data.get("domain") or "").strip()
            if not fpath or not dom:
                return
            await self.async_offload_single_backup(
                file_path=fpath, domain=dom, sha256=str(data.get("sha256") or "") or None,
                metadata=data.get("metadata") if isinstance(data.get("metadata"), dict) else None,
            )

        self._unsubs.append(self._hass.bus.async_listen(EVENT_STATE_CHANGED, _on_state_changed))
        self._unsubs.append(self._hass.bus.async_listen("mobile_app_notification_action", _on_mobile_action))
        self._unsubs.append(self._hass.bus.async_listen("faserf_backup_created", _on_backup_created))
        self._unsubs.append(
            async_track_time_interval(self._hass, self._async_tick, _EVAL_INTERVAL, cancel_on_shutdown=True)
        )

    async def async_shutdown(self) -> None:
        while self._unsubs:
            cb = self._unsubs.pop()
            if callable(cb):
                cb()
        if self._debounce_task is not None and not self._debounce_task.done():
            self._debounce_task.cancel()

    def _schedule_debounced_eval(self) -> None:
        if not self.enabled:
            return
        if self._debounce_task is not None and not self._debounce_task.done():
            return

        async def _run() -> None:
            try:
                await asyncio.sleep(5.0)
                await self.async_evaluate_all()
            except asyncio.CancelledError:
                raise
            except Exception as err:
                LOGGER.debug("Debounced update evaluation failed: %s", err)

        self._debounce_task = self._hass.async_create_task(_run())

    async def _async_tick(self, _now: Any = None) -> None:
        if self.enabled:
            await self.async_evaluate_all()

    async def _async_handle_mobile_token(self, mode: str, token: str) -> None:
        for eid, info in list(self._state.get("pending_approvals", {}).items()):
            if isinstance(info, dict) and hmac.compare_digest(token, str(info.get("token") or "")):
                if mode == "approve":
                    await self.async_approve_update(eid)
                elif mode == "defer":
                    await self.async_defer_update(eid, hours=24)
                elif mode == "skip":
                    await self.async_skip_version(eid, str(info.get("version") or ""))
                return

    def _collect_candidates(self, now_utc: datetime) -> list[UpdateCandidate]:
        spec = get_update_policy_spec()
        ent_reg = er.async_get(self._hass)
        first_seen_map = self._state.setdefault("first_seen", {})
        candidates: list[UpdateCandidate] = []
        active_keys: set[str] = set()
        for state in self._hass.states.async_all("update"):
            if state.state != "on":
                continue
            attrs = dict(state.attributes or {})
            lat = str(attrs.get("latest_version") or "")
            fs_key = f"{state.entity_id}@{lat}"
            active_keys.add(fs_key)
            if fs_key not in first_seen_map:
                first_seen_map[fs_key] = now_utc.isoformat()
                self._coord.store.dirty = True
            q_entry = (self._state.get("quarantined_versions") or {}).get(state.entity_id)
            if isinstance(q_entry, dict) and lat and q_entry.get("version") != lat:
                self._state["quarantined_versions"].pop(state.entity_id, None)
                self._coord.store.dirty = True
            cand = classify_update_entity(
                state,
                ent_reg.async_get(state.entity_id),
                targets=self._coord.targets,
                security_findings=self._coord.security_analyzer.findings,
                first_seen_at=first_seen_map[fs_key],
                spec=spec,
            )
            if cand is not None:
                candidates.append(cand)
        for old_k in [k for k in first_seen_map if k not in active_keys]:
            first_seen_map.pop(old_k, None)
        return sort_candidates_by_order(candidates)

    async def async_evaluate_all(self, *, execute: bool = True) -> dict[str, Any]:
        """Classify all pending update.* entities, run eligible installs, and notify."""
        async with self._eval_lock:
            now_utc = datetime.now(UTC)
            now_local = datetime.now().astimezone()
            cfg = self._coord.config
            guard_active, _guard_eid = is_presence_guard_active(self._hass, cfg)
            candidates = self._collect_candidates(now_utc)
            decisions: dict[str, UpdateDecision] = {}
            results: list[UpdateRunResult] = []
            batch_applied: list[str] = []
            security_applied: list[str] = []

            for cand in candidates:
                dec = evaluate_candidate(
                    cand, cfg, self._state, now_utc=now_utc, now_local=now_local, guard_active=guard_active
                )
                decisions[cand.entity_id] = dec
                if dec.action == "notify_approve" and dec.blocked_reason in (None, f"waiting_window:{dec.window}"):
                    await self._async_ensure_approval_alert(cand)
                elif execute and self.enabled and dec.eligible_now:
                    res = await self._executor.async_execute_candidate(
                        cand, self._state, cfg, dry_run=dec.dry_run
                    )
                    self._record_history(res)
                    results.append(res)
                    if res.status == "succeeded":
                        batch_applied.append(f"{cand.name} ({cand.installed_version} -> {cand.latest_version})")
                        if cand.is_security:
                            security_applied.append(f"{cand.name} ({cand.latest_version})")
                    elif res.status in ("failed", "quarantined"):
                        is_de = is_german_locale(self._hass)
                        title, msg, actions = format_failure_or_quarantine(
                            name=cand.name,
                            entity_id=cand.entity_id,
                            version=cand.latest_version,
                            status=res.status,
                            reason=res.message,
                            attempts=res.attempts,
                            is_de=is_de,
                        )
                        await self._async_notify(
                            "failure_quarantine",
                            title,
                            msg,
                            tag=notification_tag_for_entity(cand.entity_id),
                            mobile_actions=actions,
                        )

            restart_status = "none"
            if execute and self.enabled and results and not bool(cfg.get(CONF_UPDATE_MANAGER_DRY_RUN, False)):
                restart_status = await self._executor.async_maybe_execute_batched_restart(
                    self._state, cfg, guard_active=guard_active
                )

            if security_applied:
                await self._async_notify("security_applied", "Security Updates Applied", "\n".join(f"- {x}" for x in security_applied))
            if len(batch_applied) > 1 or (batch_applied and restart_status != "none"):
                await self._async_notify("batch_summary", "HA Sentinel Update Batch Summary", "\n".join(f"- {x}" for x in batch_applied) + f"\nRestart: {restart_status}")

            self.last_candidates = candidates
            self.last_decisions = decisions
            self.last_evaluated_at = now_utc.isoformat()
            self._coord.store.dirty = True
            await self._coord.store.async_save()
            self._coord.async_set_updated_data(self._coord._build_snapshot())
            return {"candidates": len(candidates), "executed": len(results), "restart": restart_status}

    async def _async_ensure_approval_alert(self, cand: UpdateCandidate) -> None:
        approvals = self._state.setdefault("pending_approvals", {})
        existing = approvals.get(cand.entity_id)
        if isinstance(existing, dict) and existing.get("version") == cand.latest_version:
            return
        token = secrets.token_urlsafe(18)
        approvals[cand.entity_id] = {
            "entity_id": cand.entity_id,
            "name": cand.name,
            "version": cand.latest_version,
            "installed_version": cand.installed_version,
            "category": cand.category,
            "severity": cand.severity,
            "token": token,
            "created_at": datetime.now(UTC).isoformat(),
        }
        is_de = is_german_locale(self._hass)
        clean_name = clean_update_display_name(cand.name, cand.entity_id)
        q = urlencode({"entity_id": cand.entity_id, "token": token})
        msg = (
            f"v{cand.installed_version} → v{cand.latest_version} · {cand.severity.upper()}\n"
            f"{UPDATE_ACTION_URL_PATH}?{q}&decision=approve"
        )
        await self._async_notify(
            "approval_needed",
            f"Update freigeben: {clean_name}" if is_de else f"Update Approval Needed: {clean_name}",
            msg,
            tag=notification_tag_for_entity(cand.entity_id),
            mobile_actions=[
                {"action": f"{UPDATE_MOBILE_APPROVE_PREFIX}{token}", "title": "Installieren" if is_de else "Approve & Install"},
                {"action": f"{UPDATE_MOBILE_DEFER_PREFIX}{token}", "title": "24h später" if is_de else "Defer 24h"},
                {"action": f"{UPDATE_MOBILE_SKIP_PREFIX}{token}", "title": "Überspringen" if is_de else "Skip Version"},
            ],
        )

    async def _async_notify(
        self,
        kind: str,
        title: str,
        message: str,
        *,
        tag: str | None = None,
        mobile_actions: list[dict[str, str]] | None = None,
    ) -> None:
        verb = str(self._coord.config.get(CONF_UPDATE_NOTIFY_VERBOSITY) or "balanced")
        if verb == "errors_only" and kind not in ("approval_needed", "failure_quarantine"):
            return
        notif_id = tag or f"{DOMAIN}_upd_{kind}"
        persistent_notification.async_create(
            self._hass, message, title=title, notification_id=notif_id
        )
        is_de = is_german_locale(self._hass)
        group_label = "System & Netzwerk" if is_de else "System & Network"
        for dom, svc in parse_notify_services(self._coord.config.get(CONF_UPDATE_NOTIFY_SERVICES)):
            if not self._hass.services.has_service(dom, svc):
                continue
            payload: dict[str, Any] = {"title": title, "message": message}
            if svc.startswith("mobile_app_"):
                data: dict[str, Any] = {
                    "group": group_label,
                    "channel": group_label,
                    "url": "/ha-sentinel",
                    "clickAction": "/ha-sentinel",
                }
                if tag:
                    data["tag"] = tag
                if mobile_actions:
                    data["actions"] = mobile_actions[:3]
                payload["data"] = data
            try:
                await self._hass.services.async_call(dom, svc, payload)
            except Exception as err:
                LOGGER.debug("Notify %s.%s failed: %s", dom, svc, err)

    def _record_history(self, res: UpdateRunResult) -> None:
        hist = self._state.setdefault("history", [])
        hist.append(res.to_dict())
        self._state["history"] = hist[-_MAX_HISTORY:]

    async def async_approve_update(self, entity_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        """Approve and immediately execute a pending update entity."""
        state = self._hass.states.get(entity_id)
        if state is None:
            return {"status": "failed", "message": "entity_not_found"}
        ent_reg = er.async_get(self._hass)
        cand = classify_update_entity(
            state, ent_reg.async_get(entity_id),
            targets=self._coord.targets, security_findings=self._coord.security_analyzer.findings,
        )
        if cand is None:
            return {"status": "skipped", "message": "no_update_available"}
        res = await self._executor.async_execute_candidate(cand, self._state, self._coord.config, dry_run=dry_run)
        self._record_history(res)
        self._coord.store.dirty = True
        await self._coord.store.async_save()
        self._coord.async_set_updated_data(self._coord._build_snapshot())
        return res.to_dict()

    async def async_defer_update(self, entity_id: str, *, hours: int = 24) -> None:
        self._state.setdefault("deferred_until", {})[entity_id] = (datetime.now(UTC) + timedelta(hours=max(1, hours))).isoformat()
        self._state.get("pending_approvals", {}).pop(entity_id, None)
        self._coord.store.dirty = True
        await self._coord.store.async_save()

    async def async_skip_version(self, entity_id: str, version: str) -> None:
        self._state.setdefault("skipped_versions", {})[entity_id] = version
        self._state.get("pending_approvals", {}).pop(entity_id, None)
        self._coord.store.dirty = True
        await self._coord.store.async_save()

    async def async_unquarantine(self, entity_id: str) -> None:
        self._state.get("quarantined_versions", {}).pop(entity_id, None)
        self._state.get("retry_state", {}).pop(entity_id, None)
        self._coord.store.dirty = True
        await self._coord.store.async_save()

    async def async_offload_single_backup(
        self, *, file_path: str, domain: str, sha256: str | None = None, metadata: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """Forward a single local backup artifact to ha-rclone-backup with retry outbox fallback."""
        return await async_offload_single_backup(
            self._hass, self._coord, self._state, file_path=file_path, domain=domain, sha256=sha256, metadata=metadata
        )

    async def async_offload_all_backups(self, domains: list[str] | None = None) -> dict[str, Any]:
        """Trigger bulk sync of /config/backups/ (and optional HA config backup) to Rclone."""
        return await async_offload_all_backups(self._hass, self._coord, self._state, domains=domains)

    def snapshot(self) -> dict[str, Any]:
        """Return UI/WS-ready snapshot of update manager state."""
        cfg = self._coord.config
        now_local = datetime.now().astimezone()
        guard_active, guard_eid = is_presence_guard_active(self._hass, cfg)
        rclone_entries = [
            {"entry_id": e.entry_id, "title": e.title}
            for e in self._hass.config_entries.async_entries("rclone_backup")
        ]
        spec = get_update_policy_spec()
        return {
            "enabled": self.enabled,
            "paused": bool(cfg.get(CONF_UPDATE_MANAGER_PAUSED, False)),
            "dry_run": bool(cfg.get(CONF_UPDATE_MANAGER_DRY_RUN, False)),
            "preset": str(cfg.get(CONF_UPDATE_MANAGER_PRESET) or "smart_autonomous"),
            "presets": {k: {"label": v.get("label", k), "description": v.get("description", "")} for k, v in (spec.get("presets") or {}).items()},
            "categories": {k: {"label": v.get("label", k), "risk_tier": v.get("risk_tier", "medium")} for k, v in (spec.get("categories") or {}).items()},
            "nightly_active": is_in_window("nightly", cfg, now_local),
            "weekend_active": is_in_window("weekend", cfg, now_local),
            "next_window": next_window_hint(cfg, now_local),
            "presence_guard_active": guard_active,
            "presence_guard_entity": guard_eid,
            "last_evaluated_at": self.last_evaluated_at,
            "candidates": [
                {**c.to_dict(), "decision": self.last_decisions[c.entity_id].to_dict() if c.entity_id in self.last_decisions else None}
                for c in self.last_candidates
            ],
            "pending_approvals": list((self._state.get("pending_approvals") or {}).values()),
            "quarantined": self._state.get("quarantined_versions") or {},
            "pending_restart_domains": list(self._state.get("pending_restart_domains") or []),
            "history": list(reversed(self._state.get("history") or []))[:40],
            "rclone": {
                "available": bool(rclone_entries),
                "entries": rclone_entries,
                "enabled": self.rclone_offload_enabled,
                "mode": str(cfg.get(CONF_RCLONE_OFFLOAD_MODE) or "smart_offload"),
                "remote_subpath": str(cfg.get(CONF_RCLONE_REMOTE_SUBPATH) or "/backups/integrations"),
                "stats": dict(self._state.get("rclone_offload_stats") or {}),
            },
        }
