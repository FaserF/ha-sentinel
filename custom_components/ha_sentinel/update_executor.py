"""Dependency-ordered update executor with backups, health checks, retry, and restart batching."""

from __future__ import annotations

import asyncio
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import (
    CONF_UPDATE_AUTO_RESTART,
    CONF_UPDATE_MAX_RETRIES,
    CONF_UPDATE_RETRY_DELAYS,
    DOMAIN,
    LOGGER,
)
from .update_policy import UpdateCandidate, get_update_policy_spec

_POLL_INTERVAL_S = 5.0


@dataclass
class UpdateRunResult:
    """Result of executing (or simulating) one update."""

    entity_id: str
    target_version: str
    category: str
    severity: str
    status: str  # succeeded | dry_run | failed | quarantined | blocked
    message: str = ""
    backup_used: str = "none"
    attempts: int = 1
    next_retry_at: str | None = None
    restart_pending: bool = False
    finished_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class UpdateExecutor:
    """Serializes incompatible dependency groups and runs guarded HA updates."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self._lock = asyncio.Lock()
        self._active_groups: set[str] = set()

    def _is_group_blocked(self, dep_group: str) -> bool:
        pairs = get_update_policy_spec().get("incompatible_dep_groups") or []
        for active in self._active_groups:
            if active == dep_group:
                return True
            for pair in pairs:
                if len(pair) == 2 and {active, dep_group} == set(pair):
                    return True
        return False

    async def _async_create_ha_backup(self, candidate: UpdateCandidate) -> str:
        """Create a pre-update HA backup if target does not handle its own backup."""
        if self._hass.services.has_service("backup", "create_automatic"):
            try:
                await self._hass.services.async_call("backup", "create_automatic", blocking=True)
                return "ha_backup_automatic"
            except Exception as err:
                LOGGER.warning("Pre-update backup.create_automatic failed for %s: %s", candidate.entity_id, err)
        if self._hass.services.has_service("hassio", "backup_partial"):
            try:
                await self._hass.services.async_call(
                    "hassio",
                    "backup_partial",
                    {"name": f"pre-update-{candidate.entity_id.replace('update.', '')[:40]}"},
                    blocking=True,
                )
                return "hassio_backup_partial"
            except Exception as err:
                LOGGER.warning("Pre-update hassio.backup_partial failed for %s: %s", candidate.entity_id, err)
        return "none"

    async def _async_wait_for_completion(
        self, candidate: UpdateCandidate, *, timeout_s: float
    ) -> tuple[bool, str]:
        """Poll entity state until install finishes or times out."""
        deadline = asyncio.get_running_loop().time() + timeout_s
        seen_progress = False
        while asyncio.get_running_loop().time() < deadline:
            state = self._hass.states.get(candidate.entity_id)
            if state is None:
                return False, "entity_disappeared"
            attrs = dict(state.attributes or {})
            in_prog = bool(attrs.get("in_progress"))
            if in_prog:
                seen_progress = True
            elif state.state == "off":
                return True, "updated"
            elif seen_progress and not in_prog:
                inst = str(attrs.get("installed_version") or "")
                if inst and candidate.latest_version and inst == candidate.latest_version:
                    return True, "version_matched"
                if candidate.category in ("faserf_integration", "custom_integration"):
                    dom = candidate.entity_id.removeprefix("update.").removesuffix("_self_update").removesuffix("_update")
                    if self._has_restart_repair(dom):
                        return True, "restart_required"
                return False, f"still_pending_after_install(state={state.state})"
            await asyncio.sleep(_POLL_INTERVAL_S)
        return False, "install_timeout"

    def _has_restart_repair(self, domain: str) -> bool:
        try:
            reg = ir.async_get(self._hass)
            for issue in reg.issues.values():
                if issue.domain == domain and str(issue.issue_id).startswith("restart_required"):
                    return True
        except Exception as err:
            LOGGER.debug("Repair lookup failed for %s: %s", domain, err)
        return False

    def _record_failure(
        self,
        candidate: UpdateCandidate,
        state_dict: dict[str, Any],
        cfg: dict[str, Any],
        reason: str,
    ) -> UpdateRunResult:
        now = datetime.now(UTC)
        retry_map = state_dict.setdefault("retry_state", {})
        prev = retry_map.get(candidate.entity_id) or {}
        attempts = (int(prev.get("attempts", 0)) + 1) if prev.get("version") == candidate.latest_version else 1
        max_retries = max(1, int(cfg.get(CONF_UPDATE_MAX_RETRIES, 3)))
        raw_delays = cfg.get(CONF_UPDATE_RETRY_DELAYS) or [900, 3600, 14400]
        delays = [max(60, int(d)) for d in raw_delays] if isinstance(raw_delays, list) else [900, 3600, 14400]

        if attempts >= max_retries:
            state_dict.setdefault("quarantined_versions", {})[candidate.entity_id] = {
                "version": candidate.latest_version,
                "reason": reason,
                "attempts": attempts,
                "quarantined_at": now.isoformat(),
            }
            retry_map.pop(candidate.entity_id, None)
            return UpdateRunResult(
                candidate.entity_id, candidate.latest_version, candidate.category, candidate.severity,
                "quarantined", reason, attempts=attempts, finished_at=now.isoformat(),
            )

        delay = delays[min(attempts - 1, len(delays) - 1)]
        next_at = (now + timedelta(seconds=delay)).isoformat()
        retry_map[candidate.entity_id] = {
            "version": candidate.latest_version,
            "attempts": attempts,
            "last_error": reason,
            "next_retry_at": next_at,
        }
        return UpdateRunResult(
            candidate.entity_id, candidate.latest_version, candidate.category, candidate.severity,
            "failed", reason, attempts=attempts, next_retry_at=next_at, finished_at=now.isoformat(),
        )

    async def async_execute_candidate(
        self,
        candidate: UpdateCandidate,
        state_dict: dict[str, Any],
        cfg: dict[str, Any],
        *,
        dry_run: bool = False,
        verify_timeout_s: float | None = None,
    ) -> UpdateRunResult:
        """Execute a single update candidate with locking, backup, health check, and retry."""
        now_iso = datetime.now(UTC).isoformat()
        if dry_run:
            return UpdateRunResult(
                candidate.entity_id, candidate.latest_version, candidate.category, candidate.severity,
                "dry_run", f"Simulated install ({candidate.installed_version} -> {candidate.latest_version})",
                backup_used="entity_backup" if candidate.supports_backup else ("ha_backup" if candidate.requires_backup else "none"),
                finished_at=now_iso,
            )

        if self._is_group_blocked(candidate.dependency_group):
            return UpdateRunResult(
                candidate.entity_id, candidate.latest_version, candidate.category, candidate.severity,
                "blocked", f"Incompatible dependency group active ({candidate.dependency_group})",
                finished_at=now_iso,
            )

        async with self._lock:
            self._active_groups.add(candidate.dependency_group)
            backup_used = "none"
            try:
                svc_data: dict[str, Any] = {"entity_id": candidate.entity_id}
                if candidate.supports_backup:
                    svc_data["backup"] = True
                    backup_used = "entity_backup"
                elif candidate.requires_backup and candidate.category in ("ha_core_os", "ha_addon"):
                    backup_used = await self._async_create_ha_backup(candidate)
                if candidate.supports_specific_version and candidate.latest_version:
                    svc_data["version"] = candidate.latest_version

                await self._hass.services.async_call("update", "install", svc_data, blocking=True)

                timeout_s = verify_timeout_s if verify_timeout_s is not None else (
                    600.0 if candidate.category in ("ha_core_os", "network_firmware", "host_os_vm") else 180.0
                )
                ok, reason = await self._async_wait_for_completion(candidate, timeout_s=timeout_s)
                if not ok:
                    res = self._record_failure(candidate, state_dict, cfg, reason)
                    res.backup_used = backup_used
                    return res

                state_dict.get("retry_state", {}).pop(candidate.entity_id, None)
                state_dict.get("quarantined_versions", {}).pop(candidate.entity_id, None)
                state_dict.get("pending_approvals", {}).pop(candidate.entity_id, None)

                restart_pending = False
                if candidate.category in ("faserf_integration", "custom_integration"):
                    pending_domains = state_dict.setdefault("pending_restart_domains", [])
                    dom = candidate.entity_id.removeprefix("update.").removesuffix("_self_update").removesuffix("_update")
                    if dom and dom not in pending_domains:
                        pending_domains.append(dom)
                    restart_pending = True

                return UpdateRunResult(
                    candidate.entity_id, candidate.latest_version, candidate.category, candidate.severity,
                    "succeeded", reason, backup_used=backup_used, restart_pending=restart_pending,
                    finished_at=datetime.now(UTC).isoformat(),
                )
            except Exception as err:
                LOGGER.warning("Update install failed for %s: %s", candidate.entity_id, err)
                res = self._record_failure(candidate, state_dict, cfg, str(err))
                res.backup_used = backup_used
                return res
            finally:
                self._active_groups.discard(candidate.dependency_group)

    async def async_maybe_execute_batched_restart(
        self, state_dict: dict[str, Any], cfg: dict[str, Any], *, guard_active: bool
    ) -> str:
        """Restart HA once after custom integration updates, or raise a Repair if deferred."""
        domains = list(state_dict.get("pending_restart_domains") or [])
        if not domains:
            return "none"
        if not bool(cfg.get(CONF_UPDATE_AUTO_RESTART, True)):
            self._raise_restart_repair(domains, "auto_restart_disabled")
            return "repair_raised"
        if guard_active:
            self._raise_restart_repair(domains, "presence_guard_active")
            return "deferred_presence"
        state_dict["pending_restart_domains"] = []
        self._clear_restart_repair()
        await self._hass.services.async_call("homeassistant", "restart")
        return "restarted"

    def _raise_restart_repair(self, domains: list[str], reason: str) -> None:
        ir.async_create_issue(
            self._hass,
            DOMAIN,
            "update_manager_batched_restart",
            is_fixable=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key="update_manager_batched_restart",
            translation_placeholders={"domains": ", ".join(domains), "reason": reason},
        )

    def _clear_restart_repair(self) -> None:
        ir.async_delete_issue(self._hass, DOMAIN, "update_manager_batched_restart")
