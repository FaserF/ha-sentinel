"""PersistentRetryOutbox import with standalone fallback matching faserf-ha-templates."""

from __future__ import annotations

try:
    from faserf_ha_templates.retry_outbox import (
        RETRY_BACKOFF_SCHEDULE_S,
        PersistentRetryOutbox,
        RetryEntry,
    )
except ImportError:
    import asyncio
    import hashlib
    import json
    import logging
    import time
    import uuid
    from collections.abc import Awaitable, Callable, Mapping, Sequence
    from dataclasses import asdict, dataclass, field
    from pathlib import Path
    from typing import Any

    _LOGGER = logging.getLogger(__name__)
    RETRY_BACKOFF_SCHEDULE_S: tuple[float, ...] = (5.0, 30.0, 120.0, 600.0, 1800.0)  # type: ignore[no-redef]
    PrimarySender = Callable[[dict[str, Any]], Awaitable[Any]]
    FallbackSender = Callable[
        [dict[str, Any]], Awaitable[Mapping[str, Any] | bool | None]
    ]
    HealthProbe = Callable[[], Awaitable[bool]]

    def _derive_idempotency_key(payload: Mapping[str, Any]) -> str:
        explicit = payload.get("idempotency_key") or payload.get("id")
        if isinstance(explicit, str) and explicit.strip():
            return explicit.strip()
        raw = json.dumps(
            {
                k: payload.get(k)
                for k in ("service", "topic", "tag", "replace_tag", "text", "message")
            },
            sort_keys=True,
            ensure_ascii=False,
        )
        return "idem-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    @dataclass(slots=True)
    class RetryEntry:  # type: ignore[no-redef]
        """Persisted outbound delivery attempt awaiting target recovery."""

        entry_id: str
        payload: dict[str, Any]
        idempotency_key: str
        replace_tag: str | None = None
        attempt: int = 0
        next_retry_ts: float = 0.0
        created_ts: float = 0.0
        updated_ts: float = 0.0
        occurrence_count: int = 1
        fallback_alerted: bool = False
        reconcile_silent: bool = False
        fallback_metadata: dict[str, Any] = field(default_factory=dict)
        last_error: str | None = None

        def to_dict(self) -> dict[str, Any]:
            """Serialize entry to JSON-safe dictionary."""
            return asdict(self)

        @classmethod
        def from_dict(cls, raw: Mapping[str, Any]) -> RetryEntry:
            """Deserialize entry from persisted dictionary."""
            return cls(
                entry_id=str(raw["entry_id"]),
                payload=dict(raw.get("payload") or {}),
                idempotency_key=str(raw["idempotency_key"]),
                replace_tag=(
                    str(raw["replace_tag"]) if raw.get("replace_tag") else None
                ),
                attempt=int(raw.get("attempt", 0)),
                next_retry_ts=float(raw.get("next_retry_ts", 0.0)),
                created_ts=float(raw.get("created_ts", 0.0)),
                updated_ts=float(raw.get("updated_ts", 0.0)),
                occurrence_count=max(1, int(raw.get("occurrence_count", 1))),
                fallback_alerted=bool(raw.get("fallback_alerted", False)),
                reconcile_silent=bool(raw.get("reconcile_silent", False)),
                fallback_metadata=dict(raw.get("fallback_metadata") or {}),
                last_error=str(raw["last_error"]) if raw.get("last_error") else None,
            )

    def _write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        tmp.replace(path)

    class PersistentRetryOutbox:  # type: ignore[no-redef]
        """Async persistent outbox queue with instant fallback, coalescing & replay."""

        def __init__(
            self,
            *,
            storage_path: str | Path | None = None,
            ha_store: Any | None = None,
            backoff_schedule_s: Sequence[float] = RETRY_BACKOFF_SCHEDULE_S,
            max_attempts: int = 10,
            max_entries: int = 500,
            clock: Callable[[], float] | None = None,
        ) -> None:
            self.storage_path = Path(storage_path) if storage_path is not None else None
            self._ha_store = ha_store
            self.backoff_schedule_s = tuple(float(s) for s in backoff_schedule_s) or (
                5.0,
            )
            self.max_attempts = max(1, int(max_attempts))
            self.max_entries = max(1, int(max_entries))
            self._clock = clock or time.time
            self._entries: list[RetryEntry] = []
            self._lock = asyncio.Lock()

        def __len__(self) -> int:
            return len(self._entries)

        def pending_entries(self) -> list[RetryEntry]:
            """Return snapshot of pending retry entries."""
            return list(self._entries)

        def next_backoff_delay(self, attempt: int) -> float:
            """Return exponential backoff delay in seconds for attempt index."""
            return self.backoff_schedule_s[
                min(max(0, attempt), len(self.backoff_schedule_s) - 1)
            ]

        async def async_load(self) -> None:
            """Load persisted retry entries from HA Store or JSON path."""
            async with self._lock:
                raw_data: Any = None
                if self._ha_store is not None:
                    raw_data = await self._ha_store.async_load()
                elif self.storage_path is not None and self.storage_path.is_file():
                    raw_data = json.loads(
                        await asyncio.to_thread(self.storage_path.read_text, "utf-8")
                    )
                items = (
                    raw_data.get("entries", []) if isinstance(raw_data, Mapping) else []
                )
                self._entries = [
                    RetryEntry.from_dict(i) for i in items if isinstance(i, Mapping)
                ][-self.max_entries :]

        async def _async_save_unlocked(self) -> None:
            doc = {"version": 1, "entries": [e.to_dict() for e in self._entries]}
            if self._ha_store is not None:
                await self._ha_store.async_save(doc)
            if self.storage_path is not None:
                await asyncio.to_thread(_write_json_atomic, self.storage_path, doc)

        async def async_save(self) -> None:
            """Persist current retry entries atomically."""
            async with self._lock:
                await self._async_save_unlocked()

        async def async_enqueue(
            self,
            payload: Mapping[str, Any],
            *,
            idempotency_key: str | None = None,
            replace_tag: str | None = None,
            error: str | None = None,
            instant_fallback: FallbackSender | None = None,
        ) -> RetryEntry:
            """Enqueue or coalesce a failed payload and trigger instant fallback once."""
            now = self._clock()
            idem = (idempotency_key or "").strip() or _derive_idempotency_key(payload)
            rep = (replace_tag or str(payload.get("replace_tag") or "")).strip() or None
            async with self._lock:
                existing = next(
                    (e for e in self._entries if e.idempotency_key == idem), None
                )
                by_tag = False
                if existing is None and rep is not None:
                    existing = next(
                        (e for e in self._entries if e.replace_tag == rep), None
                    )
                    by_tag = existing is not None
                if existing is not None:
                    if by_tag:
                        existing.occurrence_count += 1
                    existing.payload = {
                        **dict(payload),
                        "idempotency_key": existing.idempotency_key,
                        "occurrence_count": existing.occurrence_count,
                    }
                    existing.updated_ts = now
                    if error:
                        existing.last_error = error
                    entry = existing
                else:
                    entry = RetryEntry(
                        entry_id=uuid.uuid4().hex,
                        payload={**dict(payload), "idempotency_key": idem},
                        idempotency_key=idem,
                        replace_tag=rep,
                        next_retry_ts=now + self.next_backoff_delay(0),
                        created_ts=now,
                        updated_ts=now,
                        last_error=error,
                    )
                    self._entries.append(entry)
                    self._entries = self._entries[-self.max_entries :]

                if instant_fallback is not None and not entry.fallback_alerted:
                    try:
                        fb_res = await instant_fallback(dict(entry.payload))
                    except Exception as exc:
                        _LOGGER.warning(
                            "Instant fallback failed for %s: %s",
                            entry.idempotency_key,
                            exc,
                        )
                    else:
                        if (
                            bool(fb_res.get("ok", True))
                            if isinstance(fb_res, Mapping)
                            else bool(fb_res)
                        ):
                            entry.fallback_alerted = entry.reconcile_silent = True
                            if isinstance(fb_res, Mapping):
                                entry.fallback_metadata = dict(fb_res)
                await self._async_save_unlocked()
                return entry

        async def async_dispatch_or_enqueue(
            self,
            payload: Mapping[str, Any],
            *,
            primary_sender: PrimarySender,
            instant_fallback: FallbackSender | None = None,
            idempotency_key: str | None = None,
            replace_tag: str | None = None,
        ) -> tuple[bool, RetryEntry | None]:
            """Dispatch immediately or enqueue on failure."""
            try:
                await primary_sender(dict(payload))
                return True, None
            except Exception as exc:
                _LOGGER.warning("Primary target unreachable (%s); queueing retry", exc)
                return False, await self.async_enqueue(
                    payload,
                    idempotency_key=idempotency_key,
                    replace_tag=replace_tag,
                    error=str(exc),
                    instant_fallback=instant_fallback,
                )

        async def async_flush_due(
            self,
            primary_sender: PrimarySender,
            *,
            health_probe: HealthProbe | None = None,
            force_on_healthy: bool = True,
        ) -> list[str]:
            """Replay due entries; injects reconcile_silent=True if fallback alerted."""
            if not self._entries:
                return []
            probe_healthy = False
            if health_probe is not None:
                try:
                    probe_healthy = bool(await health_probe())
                except Exception as exc:
                    _LOGGER.debug("Outbox health probe failed: %s", exc)
                    return []
                if not probe_healthy:
                    return []

            now, delivered, changed = self._clock(), [], False
            async with self._lock:
                remaining: list[RetryEntry] = []
                for entry in self._entries:
                    if not (
                        (probe_healthy and force_on_healthy)
                        or now >= entry.next_retry_ts
                    ):
                        remaining.append(entry)
                        continue
                    replay = {
                        **entry.payload,
                        "idempotency_key": entry.idempotency_key,
                        "occurrence_count": entry.occurrence_count,
                    }
                    if entry.reconcile_silent:
                        replay.update(
                            {
                                "reconcile_silent": True,
                                "silent": True,
                                "disable_notification": True,
                            }
                        )
                        if entry.fallback_metadata:
                            replay["fallback_metadata"] = dict(entry.fallback_metadata)
                    try:
                        await primary_sender(replay)
                        delivered.append(entry.entry_id)
                        changed = True
                    except Exception as exc:
                        changed = True
                        entry.attempt += 1
                        entry.updated_ts, entry.last_error = now, str(exc)
                        if entry.attempt >= self.max_attempts:
                            _LOGGER.warning(
                                "Dropping retry entry %s after %d attempts: %s",
                                entry.idempotency_key,
                                entry.attempt,
                                exc,
                            )
                        else:
                            entry.next_retry_ts = now + self.next_backoff_delay(
                                entry.attempt
                            )
                            remaining.append(entry)
                self._entries = remaining
                if changed:
                    await self._async_save_unlocked()
            return delivered


__all__ = ["RETRY_BACKOFF_SCHEDULE_S", "PersistentRetryOutbox", "RetryEntry"]
