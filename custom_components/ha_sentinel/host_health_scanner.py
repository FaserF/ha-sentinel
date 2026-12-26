"""Local-only host memory/swap and Supervisor stuck-freeze health scanner."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.hassio import is_hassio

from .const import DOMAIN, LOGGER
from .supervisor_client import SUPERVISOR_TIMEOUT_SECONDS, format_exception

ISSUE_ID_HOST_MEMORY = "host_memory_exhaustion"
ISSUE_ID_SUPERVISOR_FREEZE = "supervisor_stuck_freeze"
SWAP_USED_PCT_THRESHOLD = 90.0
MEM_AVAILABLE_PCT_THRESHOLD = 5.0
FREEZE_MIN_POLLS = 2
FREEZE_MIN_DURATION = timedelta(minutes=20)
_STATE_KEY = f"{DOMAIN}_host_health_state"


@dataclass(frozen=True)
class HostMemoryStats:
    """Parsed /proc/meminfo percentages."""

    mem_available_pct: float | None
    swap_used_pct: float | None
    mem_total_kb: int
    swap_total_kb: int


def parse_meminfo(text: str) -> HostMemoryStats:
    """Parse Linux /proc/meminfo text into available RAM and swap usage percentages."""
    values: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        parts = rest.strip().split()
        if parts and parts[0].isdigit():
            values[key.strip()] = int(parts[0])
    mem_total = values.get("MemTotal", 0)
    mem_avail = values.get("MemAvailable", 0)
    swap_total = values.get("SwapTotal", 0)
    swap_free = values.get("SwapFree", 0)
    mem_avail_pct = (mem_avail / mem_total * 100.0) if mem_total > 0 else None
    swap_used_pct = (
        ((swap_total - swap_free) / swap_total * 100.0) if swap_total > 0 else None
    )
    return HostMemoryStats(mem_avail_pct, swap_used_pct, mem_total, swap_total)


def read_meminfo(path: Path = Path("/proc/meminfo")) -> HostMemoryStats | None:
    """Read /proc/meminfo synchronously when available."""
    if not path.is_file():
        return None
    try:
        return parse_meminfo(path.read_text(encoding="utf-8", errors="ignore"))
    except OSError as err:
        LOGGER.debug("Could not read %s: %s", path, err)
        return None


def _has_progressing_job(
    jobs_payload: Any, prev_progress: dict[str, float]
) -> tuple[bool, dict[str, float]]:
    """Return True if any Supervisor job made progress since the previous poll."""
    jobs = getattr(jobs_payload, "jobs", None)
    if jobs is None and isinstance(jobs_payload, dict):
        jobs = jobs_payload.get("jobs")
    if not isinstance(jobs, list):
        return False, {}
    current: dict[str, float] = {}
    progressing = False
    for job in jobs:
        job_id = str(getattr(job, "uuid", None) or (job.get("uuid") if isinstance(job, dict) else "") or "")
        done = getattr(job, "done", None) if not isinstance(job, dict) else job.get("done")
        prog = getattr(job, "progress", None) if not isinstance(job, dict) else job.get("progress")
        if not job_id or done is True:
            continue
        try:
            pct = float(prog if prog is not None else 0.0)
        except (TypeError, ValueError):
            pct = 0.0
        current[job_id] = pct
        if job_id not in prev_progress or pct > prev_progress[job_id]:
            progressing = True
    return progressing, current


async def _fetch_supervisor_info_and_jobs(
    hass: HomeAssistant,
    is_hassio_fn: Callable[[HomeAssistant], bool],
    get_supervisor_fn: Callable[[HomeAssistant], Any],
) -> tuple[str | None, Any]:
    if not is_hassio_fn(hass):
        return None, None
    supervisor = get_supervisor_fn(hass)
    if supervisor is None:
        return None, None
    try:
        async with asyncio.timeout(SUPERVISOR_TIMEOUT_SECONDS):
            sup_api = getattr(supervisor, "supervisor", supervisor)
            info = await sup_api.info()
            state = getattr(info, "state", None)
            if state is None and isinstance(info, dict):
                state = info.get("state")
            jobs_api = getattr(supervisor, "jobs", None)
            jobs_info = await jobs_api.info() if jobs_api is not None else None
        return str(state).lower() if state is not None else None, jobs_info
    except Exception as err:
        LOGGER.debug("Supervisor health check skipped: %s", format_exception(err))
        return None, None


async def async_scan_host_health(
    hass: HomeAssistant,
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    now: datetime | None = None,
    is_hassio_fn: Callable[[HomeAssistant], bool] = is_hassio,
    get_supervisor_fn: Callable[[HomeAssistant], Any] = get_supervisor_client,
) -> dict[str, Any]:
    """Check host memory/swap exhaustion and Supervisor stuck freeze state."""
    current_time = now or datetime.now(UTC)
    issues_raised: list[str] = []

    mem = await hass.async_add_executor_job(read_meminfo, meminfo_path)
    if mem is not None:
        swap_high = (
            mem.swap_used_pct is not None
            and mem.swap_used_pct >= SWAP_USED_PCT_THRESHOLD
        )
        ram_low = (
            mem.mem_available_pct is not None
            and mem.mem_available_pct < MEM_AVAILABLE_PCT_THRESHOLD
        )
        if swap_high or ram_low:
            issues_raised.append(ISSUE_ID_HOST_MEMORY)
            ir.async_create_issue(
                hass,
                DOMAIN,
                ISSUE_ID_HOST_MEMORY,
                is_fixable=False,
                is_persistent=True,
                severity=ir.IssueSeverity.WARNING,
                translation_key=ISSUE_ID_HOST_MEMORY,
                translation_placeholders={
                    "swap_used_pct": f"{mem.swap_used_pct:.1f}" if mem.swap_used_pct is not None else "n/a",
                    "mem_available_pct": f"{mem.mem_available_pct:.1f}" if mem.mem_available_pct is not None else "n/a",
                },
            )
        else:
            ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_HOST_MEMORY)

    tracker = hass.data.setdefault(_STATE_KEY, {})
    sup_state, jobs_info = await _fetch_supervisor_info_and_jobs(
        hass, is_hassio_fn, get_supervisor_fn
    )
    if sup_state == "freeze":
        prev_progress = tracker.get("job_progress") or {}
        progressing, cur_progress = _has_progressing_job(jobs_info, prev_progress)
        tracker["job_progress"] = cur_progress
        if progressing or "freeze_started_at" not in tracker:
            tracker["freeze_started_at"] = current_time
            tracker["freeze_polls"] = 1
        else:
            tracker["freeze_polls"] = int(tracker.get("freeze_polls", 0)) + 1
        elapsed = current_time - tracker["freeze_started_at"]
        if (
            tracker["freeze_polls"] >= FREEZE_MIN_POLLS
            and elapsed > FREEZE_MIN_DURATION
            and not progressing
        ):
            issues_raised.append(ISSUE_ID_SUPERVISOR_FREEZE)
            ir.async_create_issue(
                hass,
                DOMAIN,
                ISSUE_ID_SUPERVISOR_FREEZE,
                is_fixable=False,
                is_persistent=True,
                severity=ir.IssueSeverity.ERROR,
                translation_key=ISSUE_ID_SUPERVISOR_FREEZE,
                translation_placeholders={
                    "minutes": str(int(elapsed.total_seconds() // 60)),
                    "polls": str(tracker["freeze_polls"]),
                },
            )
    elif sup_state is not None:
        tracker.pop("freeze_started_at", None)
        tracker.pop("freeze_polls", None)
        tracker.pop("job_progress", None)
        ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_SUPERVISOR_FREEZE)

    return {
        "mem_available_pct": mem.mem_available_pct if mem else None,
        "swap_used_pct": mem.swap_used_pct if mem else None,
        "supervisor_state": sup_state,
        "issues_raised": issues_raised,
    }
