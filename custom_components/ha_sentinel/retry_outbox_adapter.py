"""HA Sentinel adapter around PersistentRetryOutbox for resilient service dispatch."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.storage import Store

from .const import DOMAIN, LOGGER, STORAGE_VERSION
from .hermes_triage import async_emit_hermes_pretriage
from .retry_outbox import PersistentRetryOutbox, RetryEntry

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

RETRY_OUTBOX_STORAGE_KEY = f"{DOMAIN}.retry_outbox"


def _split_service(service_name: str) -> tuple[str, str]:
    """Split 'domain.service' string and validate both segments."""
    cleaned = service_name.strip()
    if "." not in cleaned:
        raise ValueError(
            f"Service must use 'domain.service' format, got {service_name!r}"
        )
    domain, service = cleaned.split(".", 1)
    if not domain.strip() or not service.strip():
        raise ValueError(
            f"Service must use 'domain.service' format, got {service_name!r}"
        )
    return domain.strip(), service.strip()


class SentinelRetryOutboxAdapter:
    """Adapter managing persistent idempotent service retries and recovery hooks."""

    def __init__(
        self,
        hass: HomeAssistant,
        coordinator: HaSentinelCoordinator,
        *,
        outbox: PersistentRetryOutbox | None = None,
    ) -> None:
        self.hass = hass
        self.coordinator = coordinator
        self.outbox = outbox or PersistentRetryOutbox(
            ha_store=Store(hass, STORAGE_VERSION, RETRY_OUTBOX_STORAGE_KEY)
        )
        self.last_error: str | None = None
        self.last_flush_at: str | None = None
        self.last_flush_count: int = 0
        self.last_dispatch_at: str | None = None
        self._retry_timer_unsub: CALLBACK_TYPE | None = None

    @property
    def pending_count(self) -> int:
        """Return number of pending outbound items in the retry outbox."""
        return len(self.outbox)

    async def async_load(self) -> None:
        """Restore persisted retry entries and schedule backoff wakeup if needed."""
        await self.outbox.async_load()
        entries = self.outbox.pending_entries()
        if entries:
            self.last_error = entries[-1].last_error
            self._schedule_next_retry()

    async def async_shutdown(self) -> None:
        """Cancel scheduled retry timer on integration unload."""
        if self._retry_timer_unsub is not None:
            self._retry_timer_unsub()
            self._retry_timer_unsub = None

    def _schedule_next_retry(self) -> None:
        """Schedule a single wakeup timer for the earliest due retry entry."""
        if self._retry_timer_unsub is not None:
            self._retry_timer_unsub()
            self._retry_timer_unsub = None
        entries = self.outbox.pending_entries()
        if not entries or not getattr(self.hass, "loop", None):
            return
        earliest = min(entry.next_retry_ts for entry in entries)
        delay = max(1.0, earliest - self.outbox._clock())

        @callback
        def _on_timer(_now: Any) -> None:
            self._retry_timer_unsub = None
            self.hass.async_create_task(
                self.async_flush_outbox(force=False, reason="backoff_timer")
            )

        self._retry_timer_unsub = async_call_later(self.hass, delay, _on_timer)

    async def _async_call_ha_service(self, payload: Mapping[str, Any]) -> None:
        """Invoke a Home Assistant service cleanly, raising if unavailable."""
        service_name = str(payload.get("service") or "").strip()
        domain, srv = _split_service(service_name)
        if not self.hass.services.has_service(domain, srv):
            raise HomeAssistantError(f"Service {domain}.{srv} is currently unavailable")
        svc_data = dict(payload.get("data") or {})
        if payload.get("reconcile_silent") and domain == "notify":
            svc_data.setdefault("data", {})
            if isinstance(svc_data["data"], dict):
                svc_data["data"].setdefault("silent", True)
        target = payload.get("target")
        await self.hass.services.async_call(
            domain,
            srv,
            svc_data,
            blocking=True,
            target=dict(target) if isinstance(target, Mapping) else None,
        )

    async def _async_send_fallback(
        self,
        fallback_service: str,
        fallback_data: Mapping[str, Any] | None,
        fallback_target: Mapping[str, Any] | None,
        payload: Mapping[str, Any],
    ) -> dict[str, Any] | bool:
        """Invoke optional instant fallback service once when primary fails."""
        domain, srv = _split_service(fallback_service)
        if not self.hass.services.has_service(domain, srv):
            raise HomeAssistantError(
                f"Fallback service {domain}.{srv} is currently unavailable"
            )
        base_data = (
            dict(fallback_data)
            if fallback_data is not None
            else dict(payload.get("data") or {})
        )
        await self.hass.services.async_call(
            domain,
            srv,
            base_data,
            blocking=True,
            target=dict(fallback_target) if fallback_target else None,
        )
        return {"ok": True, "fallback_service": f"{domain}.{srv}"}

    def _refresh_coordinator_state(self) -> None:
        """Push updated outbox metrics to coordinator sensors."""
        if hasattr(self.coordinator, "async_set_updated_data") and hasattr(
            self.coordinator, "_build_snapshot"
        ):
            self.coordinator.async_set_updated_data(self.coordinator._build_snapshot())

    async def async_execute_with_retry(
        self,
        *,
        service: str,
        data: Mapping[str, Any] | None = None,
        target: Mapping[str, Any] | None = None,
        fallback_service: str | None = None,
        fallback_data: Mapping[str, Any] | None = None,
        fallback_target: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        replace_tag: str | None = None,
        triage_tier: str = "normal",
        topic: str = "assistant",
        emit_pre_triage: bool = False,
    ) -> dict[str, Any]:
        """Dispatch service call immediately or enqueue persistent idempotent retry."""
        domain, srv = _split_service(service)
        payload: dict[str, Any] = {
            "service": f"{domain}.{srv}",
            "data": dict(data or {}),
            "triage_tier": triage_tier,
            "topic": topic,
        }
        if target:
            payload["target"] = dict(target)
        if idempotency_key:
            payload["idempotency_key"] = idempotency_key
        if replace_tag:
            payload["replace_tag"] = replace_tag

        fb_sender = None
        if fallback_service and fallback_service.strip():
            fb_clean = fallback_service.strip()
            _split_service(fb_clean)

            async def _fb(fb_payload: dict[str, Any]) -> dict[str, Any] | bool:
                return await self._async_send_fallback(
                    fb_clean, fallback_data, fallback_target, fb_payload
                )

            fb_sender = _fb

        dispatched, entry = await self.outbox.async_dispatch_or_enqueue(
            payload,
            primary_sender=self._async_call_ha_service,
            instant_fallback=fb_sender,
            idempotency_key=idempotency_key,
            replace_tag=replace_tag,
        )
        now_iso = datetime.now(tz=UTC).isoformat()
        self.last_dispatch_at = now_iso
        if dispatched:
            if self.pending_count == 0:
                self.last_error = None
        elif entry is not None:
            self.last_error = entry.last_error
            self._schedule_next_retry()

        if emit_pre_triage:
            svc_data = payload["data"]
            await async_emit_hermes_pretriage(
                self.hass,
                event_kind="execute_with_retry",
                title=str(svc_data.get("title") or f"Service {domain}.{srv}"),
                message=str(svc_data.get("message") or svc_data.get("text") or ""),
                severity="warning" if not dispatched else "info",
                triage_tier=triage_tier,
                topic=topic,
                target_key=f"service:{domain}.{srv}",
                idempotency_key=entry.idempotency_key
                if entry
                else (idempotency_key or ""),
                metadata={"dispatched": dispatched, "queue_depth": self.pending_count},
                config=getattr(self.coordinator, "config", None),
                redactor=getattr(self.coordinator, "redactor", None),
            )

        self._refresh_coordinator_state()
        return {
            "dispatched": dispatched,
            "queued": not dispatched,
            "queue_depth": self.pending_count,
            "entry_id": entry.entry_id if entry else None,
            "idempotency_key": entry.idempotency_key if entry else idempotency_key,
            "fallback_sent": bool(entry and entry.fallback_alerted),
            "last_error": entry.last_error if entry else None,
        }

    async def async_flush_outbox(
        self,
        *,
        force: bool = True,
        reason: str = "manual",
    ) -> dict[str, Any]:
        """Replay due (or all when force=True) entries when HA services are healthy."""

        async def _health_probe() -> bool:
            return bool(getattr(self.hass, "is_running", True))

        delivered = await self.outbox.async_flush_due(
            self._async_call_ha_service,
            health_probe=_health_probe,
            force_on_healthy=force,
        )
        self.last_flush_at = datetime.now(tz=UTC).isoformat()
        self.last_flush_count = len(delivered)
        remaining = self.outbox.pending_entries()
        if not remaining:
            self.last_error = None
        else:
            self.last_error = remaining[-1].last_error or self.last_error
            self._schedule_next_retry()
        if delivered or reason != "periodic":
            LOGGER.debug(
                "Retry outbox flush (%s): delivered=%d remaining=%d",
                reason,
                len(delivered),
                len(remaining),
            )
        self._refresh_coordinator_state()
        return {
            "flushed_count": len(delivered),
            "delivered_ids": delivered,
            "remaining": len(remaining),
            "last_flush_at": self.last_flush_at,
            "last_error": self.last_error,
        }

    async def async_handle_service_registered(
        self, domain: str, service: str
    ) -> dict[str, Any] | None:
        """Flush queued retries when a matching target service recovers/registers."""
        target = f"{domain.strip()}.{service.strip()}"
        entries = self.outbox.pending_entries()
        if not any(e.payload.get("service") == target for e in entries):
            return None
        return await self.async_flush_outbox(
            force=True, reason=f"service_registered:{target}"
        )

    def _serialize_entry_summary(self, entry: RetryEntry) -> dict[str, Any]:
        return {
            "entry_id": entry.entry_id,
            "service": entry.payload.get("service"),
            "idempotency_key": entry.idempotency_key,
            "replace_tag": entry.replace_tag,
            "attempt": entry.attempt,
            "occurrence_count": entry.occurrence_count,
            "fallback_alerted": entry.fallback_alerted,
            "reconcile_silent": entry.reconcile_silent,
            "next_retry_at": datetime.fromtimestamp(
                entry.next_retry_ts, tz=UTC
            ).isoformat(),
            "last_error": entry.last_error,
        }

    def sensor_attributes(self) -> dict[str, Any]:
        """Return safe diagnostic metadata for sensor.ha_sentinel_retry_queue_depth."""
        entries = self.outbox.pending_entries()
        next_retry_at = (
            datetime.fromtimestamp(
                min(e.next_retry_ts for e in entries), tz=UTC
            ).isoformat()
            if entries
            else None
        )
        github_queue = len(
            getattr(getattr(self.coordinator, "store", None), "retry_queue", {})
        )
        return {
            "pending_count": len(entries),
            "github_retry_queue_size": github_queue,
            "last_error": self.last_error,
            "last_flush_at": self.last_flush_at,
            "last_flush_count": self.last_flush_count,
            "last_dispatch_at": self.last_dispatch_at,
            "next_retry_at": next_retry_at,
            "pending_entries": [
                self._serialize_entry_summary(entry) for entry in entries[:20]
            ],
        }


__all__ = ["RETRY_OUTBOX_STORAGE_KEY", "SentinelRetryOutboxAdapter"]
