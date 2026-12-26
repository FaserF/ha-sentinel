"""Dual log monitoring engine for HA custom integrations and Supervisor add-ons."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import traceback as tb_mod
from collections import deque
from collections.abc import Callable
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

from .const import (
    LOGGER,
    MAX_LOG_CHARS,
    MAX_LOG_QUEUE_SIZE,
    MAX_TRACEBACK_LINES,
    TARGET_INTEGRATION,
)
from .models import LogEvent

IN_REPORTER_PIPELINE: ContextVar[bool] = ContextVar(
    "ha_sentinel_in_pipeline", default=False
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
_CUSTOM_LOGGER_RE = re.compile(r"^custom_components\.([a-z0-9_]+)(?:\.|$)")
_BLAME_INTEGRATION_RE = re.compile(
    r"custom integration '([a-z0-9_]+)'|"
    r"author of the '([a-z0-9_]+)' custom integration|"
    r"was used from ([a-z0-9_]+)|"
    r"custom_components\.([a-z0-9_]+)"
)
_CORE_LOG_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)\s+"
    r"(WARNING|ERROR|CRITICAL)\s+\([^)]+\)\s+\[([^\]]+)\]\s*(.*)$"
)
_EXC_TYPE_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9]+(?:Error|Exception|Warning|Timeout|Fault))\b"
)
_TS_PREFIX = (
    r"(?:\[?\d{4}[-/]\d{2}[-/]\d{2}(?:[T\s]\d{2}:\d{2}:\d{2}"
    r"(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\]?\s+)?"
    r"(?:\[\d{2}:\d{2}:\d{2}\]\s+)?"
)
_ADDON_BENIGN_LEVEL_RE = re.compile(
    rf"^(?:\[[A-Za-z0-9_.-]+\]\s+)?{_TS_PREFIX}(?:[A-Za-z0-9_.-]+:\s+)?"
    r"(?:\[(?:info|notice|debug|trace)\]|"
    r"(?:INFO|NOTICE|DEBUG|TRACE)\s*[:|-]|"
    r"\b(?:INFO|NOTICE|DEBUG|TRACE)\b(?:\s|$))",
    re.IGNORECASE,
)
_ADDON_TEXT_LEVEL_RE = re.compile(
    r"(?i:\[(CRITICAL|FATAL|CRIT|ERROR|ERR|WARNING|WARN|PANIC)\])|"
    r"(?:^|\s)(CRITICAL|FATAL|ERROR|WARNING|PANIC)(?:\s*[:|-]|\s)|"
    rf"^{_TS_PREFIX}(?i:(critical|fatal|crit|error|err|warning|warn|panic))\s*[:|-]"
)
_UNPREFIXED_ADDON_ERROR_RE = re.compile(
    rf"^{_TS_PREFIX}"
    r"(?:"
    r"[A-Za-z0-9_./-][A-Za-z0-9_ ./-]{2,80}\s+failed:(?:\s+\S.*)?$|"
    r"failed\s+to\s+[^:\n]+:\s*\S.*$|"
    r"[A-Z][A-Za-z0-9]+(?:Error|Exception|Fault):\s+\S.*|"
    r".*\s+at\s+/\S+\.(?:pm|pl|rb|php)\s+line\s+\d+\.?$"
    r")",
    re.IGNORECASE,
)
_BENIGN_FAILED_ZERO_RE = re.compile(r"\bfailed\s*[:=]\s*0\b", re.IGNORECASE)
_DECORATIVE_LINE_RE = re.compile(
    r"^(?:\[?\d{2}:\d{2}:\d{2}\]?\s*)?(?:ERROR|WARN(?:ING)?|CRITICAL|FATAL)?\s*[:|-]?\s*[\s\u2500-\u257f\-=*~_:|/\\#•·⚠️🚨❌]+$"
)
_STACK_START_RE = re.compile(
    r"^(?:"
    r"Traceback \(most recent call last\):|"
    r"UnhandledPromiseRejection|"
    r"Unhandled\s+(?:rejected\s+promise|promise\s+rejection|exception|rejection)|"
    r"Uncaught\s+(?:exception|\(in\s+promise\))|"
    r"(?:Task|Future)\s+exception\s+was\s+never\s+retrieved|"
    r"panic:|fatal\s+error:|"
    r"thread\s+'[^']+'\s+panicked\s+at|"
    r"Segmentation\s+fault(?:\s+\(core\s+dumped\))?|"
    r"Out\s+of\s+memory|OOMKilled"
    r")",
    re.IGNORECASE,
)
_STACK_CONT_RE = re.compile(
    r"^(?:\s{2,}|\t|\s+at\s+|File \"|Caused by:|goroutine \d+|at )"
)

_PINO_LEVEL_MAP: dict[int, tuple[int, str]] = {
    10: (logging.DEBUG, "DEBUG"),
    20: (logging.DEBUG, "DEBUG"),
    30: (logging.INFO, "INFO"),
    40: (logging.WARNING, "WARNING"),
    50: (logging.ERROR, "ERROR"),
    60: (logging.CRITICAL, "CRITICAL"),
}

_STR_LEVEL_MAP: dict[str, tuple[int, str]] = {
    "trace": (logging.DEBUG, "DEBUG"),
    "debug": (logging.DEBUG, "DEBUG"),
    "info": (logging.INFO, "INFO"),
    "warn": (logging.WARNING, "WARNING"),
    "warning": (logging.WARNING, "WARNING"),
    "err": (logging.ERROR, "ERROR"),
    "error": (logging.ERROR, "ERROR"),
    "fatal": (logging.CRITICAL, "CRITICAL"),
    "crit": (logging.CRITICAL, "CRITICAL"),
    "critical": (logging.CRITICAL, "CRITICAL"),
    "panic": (logging.CRITICAL, "CRITICAL"),
}


def _level_name(levelno: int) -> str:
    """Map numeric logging level to standard severity label."""
    if levelno >= logging.CRITICAL:
        return "CRITICAL"
    if levelno >= logging.ERROR:
        return "ERROR"
    return "WARNING"


def _extract_exception_type(message: str, traceback_text: str) -> str:
    """Extract likely exception or fault class name from message/traceback."""
    for source in (traceback_text, message):
        if not source:
            continue
        for line in reversed(source.splitlines()):
            match = _EXC_TYPE_RE.search(line)
            if match:
                return match.group(1)
    return ""


def _trim_traceback(raw_tb: str) -> str:
    """Keep traceback bounded for GitHub issue payload safety."""
    if not raw_tb:
        return ""
    lines = raw_tb.splitlines()
    if len(lines) > MAX_TRACEBACK_LINES:
        lines = lines[-MAX_TRACEBACK_LINES:]
    joined = "\n".join(lines)
    if len(joined) > MAX_LOG_CHARS:
        return joined[-MAX_LOG_CHARS:]
    return joined


def _resolve_domain_from_record(record: logging.LogRecord, message: str) -> str | None:
    """Identify custom integration domain from logger name, HA frame warning, or traceback."""
    logger_name = record.name or ""
    match = _CUSTOM_LOGGER_RE.match(logger_name)
    if match:
        return match.group(1)

    if logger_name == "homeassistant.components" or logger_name.startswith(
        (
            "homeassistant.helpers.frame",
            "homeassistant.helpers.entity",
            "homeassistant.setup",
            "homeassistant.config_entries",
            "homeassistant.loader",
            "homeassistant.bootstrap",
            "homeassistant.components.",
        )
    ):
        blame = _BLAME_INTEGRATION_RE.search(message)
        if blame:
            return blame.group(1) or blame.group(2) or blame.group(3) or blame.group(4)

    if record.levelno >= logging.ERROR and record.exc_info and record.exc_info[2]:
        tb_obj = record.exc_info[2]
        for frame in tb_mod.extract_tb(tb_obj):
            if "custom_components" in frame.filename:
                parts = frame.filename.replace("\\", "/").split("/custom_components/")
                if len(parts) > 1:
                    dom = parts[1].split("/", 1)[0]
                    if dom:
                        return dom
    return None


class IntegrationLogHandler(logging.Handler):
    """Low-overhead in-memory logging handler with O(1) active-target filtering."""

    def __init__(
        self,
        loop: asyncio.AbstractEventLoop,
        on_event: Callable[[], None],
    ) -> None:
        """Initialize handler bound to Home Assistant's event loop."""
        super().__init__(level=logging.WARNING)
        self._loop = loop
        self._on_event = on_event
        self._active_levels: dict[str, int] = {}
        self._min_global_level: int = logging.CRITICAL + 10
        self.queue: deque[LogEvent] = deque(maxlen=MAX_LOG_QUEUE_SIZE)
        self.recent_logs: dict[str, deque[str]] = {}

    def get_recent_logs(self, target_key: str) -> list[str]:
        """Return recent formatted log lines for a target."""
        return list(self.recent_logs.get(target_key, ()))

    def update_targets(self, active_levels: dict[str, int]) -> None:
        """Update map of enabled integration:<domain> -> minimum levelno."""
        self._active_levels = dict(active_levels)
        self._min_global_level = (
            min(active_levels.values()) if active_levels else logging.CRITICAL + 10
        )

    def emit(self, record: logging.LogRecord) -> None:
        """Fast-path filter and enqueue matching custom integration events."""
        min_allowed = min(self._min_global_level, logging.WARNING)
        if (
            not self._active_levels
            or record.levelno < min_allowed
            or IN_REPORTER_PIPELINE.get()
        ):
            return

        try:
            message = record.getMessage()
        except (TypeError, ValueError, AttributeError):
            message = str(record.msg)

        # Loop-breaker: never self-report ha_sentinel submission/guard meta-errors
        if record.name.startswith("custom_components.ha_sentinel") and any(
            skip in message
            for skip in (
                "Pre-flight Leak Guard aborted",
                "Failed creating issue on",
                "Failed posting version comment",
                "Error draining integration log queue",
            )
        ):
            return

        domain = _resolve_domain_from_record(record, message)
        if not domain:
            return

        target_key = f"{TARGET_INTEGRATION}:{domain}"
        required_level = self._active_levels.get(target_key)
        if required_level is None:
            return
        if record.levelno < required_level:
            is_dep_warn = record.levelno == logging.WARNING and (
                record.name.startswith("homeassistant.helpers.frame")
                or (
                    record.name.startswith("homeassistant.config_entries")
                    and any(
                        kw in message.lower()
                        for kw in (
                            "deprecat",
                            "will stop working",
                            "will be removed",
                            "detected that custom integration",
                        )
                    )
                )
            )
            if not is_dep_warn:
                return

        raw_tb = ""
        if record.exc_info and record.exc_info[0] is not None:
            raw_tb = _trim_traceback("".join(tb_mod.format_exception(*record.exc_info)))

        exc_type = (
            record.exc_info[0].__name__
            if record.exc_info and record.exc_info[0] is not None
            else _extract_exception_type(message, raw_tb)
        )
        location = f"{record.pathname}:{record.lineno}" if record.pathname else ""
        rec_origin = getattr(record, "origin", None)
        if rec_origin not in ("backend", "frontend"):
            rec_origin = "frontend" if record.name.endswith(".frontend") else "backend"
        rec_trace_id = str(getattr(record, "trace_id", "") or "")
        event = LogEvent(
            target_key=target_key,
            kind=TARGET_INTEGRATION,
            logger_name=record.name,
            severity=_level_name(record.levelno),
            levelno=record.levelno,
            message=message[:MAX_LOG_CHARS],
            traceback=raw_tb,
            exception_type=exc_type,
            location=location,
            timestamp=datetime.now(UTC).isoformat(),
            origin=rec_origin,
            trace_id=rec_trace_id,
        )
        self.queue.append(event)
        line = f"[{event.timestamp}] [{event.severity}] [{event.logger_name}] {event.message}"
        if event.traceback:
            line = f"{line}\n{event.traceback}"
        self.recent_logs.setdefault(target_key, deque(maxlen=40)).append(line)
        try:
            self._loop.call_soon_threadsafe(self._on_event)
        except RuntimeError:
            LOGGER.debug("Event loop closed while scheduling log processing")


def parse_core_log_lines(
    lines: list[str],
    active_levels: dict[str, int],
) -> list[LogEvent]:
    """Parse recent HA core log lines (used once at startup backfill)."""
    if not active_levels:
        return []

    events: list[LogEvent] = []
    current: dict[str, Any] | None = None

    def _flush() -> None:
        nonlocal current
        if current is None:
            return
        tb_text = _trim_traceback("\n".join(current["tb_lines"]))
        msg = current["message"]
        events.append(
            LogEvent(
                target_key=current["target_key"],
                kind=TARGET_INTEGRATION,
                logger_name=current["logger"],
                severity=current["severity"],
                levelno=current["levelno"],
                message=msg[:MAX_LOG_CHARS],
                traceback=tb_text,
                exception_type=_extract_exception_type(msg, tb_text),
                timestamp=current["timestamp"],
            )
        )
        current = None

    for raw in lines:
        clean = _ANSI_ESCAPE_RE.sub("", raw).rstrip("\r\n")
        match = _CORE_LOG_LINE_RE.match(clean)
        if match:
            _flush()
            ts, sev_str, logger_name, msg = match.groups()
            levelno = getattr(logging, sev_str, logging.ERROR)
            dom_match = _CUSTOM_LOGGER_RE.match(logger_name)
            domain = dom_match.group(1) if dom_match else None
            if not domain:
                blame = _BLAME_INTEGRATION_RE.search(msg)
                if blame:
                    domain = (
                        blame.group(1)
                        or blame.group(2)
                        or blame.group(3)
                        or blame.group(4)
                    )
            if not domain:
                continue
            target_key = f"{TARGET_INTEGRATION}:{domain}"
            req_level = active_levels.get(target_key)
            if req_level is None or levelno < req_level:
                continue
            current = {
                "target_key": target_key,
                "logger": logger_name,
                "severity": _level_name(levelno),
                "levelno": levelno,
                "message": msg,
                "tb_lines": [],
                "timestamp": ts,
            }
        elif current is not None and (
            _STACK_CONT_RE.match(clean)
            or clean.startswith("Traceback ")
            or _EXC_TYPE_RE.match(clean)
        ):
            current["tb_lines"].append(clean)
        else:
            _flush()

    _flush()
    return events


def _parse_json_log_line(clean: str) -> tuple[int, str, str, str] | None:
    """Parse structured JSON log (slog/zerolog/Pino/FaserF JSONL) into (levelno, sev, msg, tb)."""
    parsed = _parse_json_log_meta(clean)
    if parsed is None:
        return None
    lvl, sev_str, msg, stack, _meta = parsed
    return lvl, sev_str, msg, stack


def _parse_json_log_meta(
    clean: str,
) -> tuple[int, str, str, str, dict[str, str]] | None:
    """Parse structured JSON log preserving FaserF unified metadata fields."""
    try:
        obj = json.loads(clean)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None

    raw_lvl = obj.get("level", obj.get("lvl", obj.get("severity")))
    mapped: tuple[int, str] | None = None
    if isinstance(raw_lvl, int):
        mapped = _PINO_LEVEL_MAP.get(raw_lvl)
    elif isinstance(raw_lvl, str):
        if raw_lvl.isdigit():
            mapped = _PINO_LEVEL_MAP.get(int(raw_lvl))
        else:
            mapped = _STR_LEVEL_MAP.get(raw_lvl.strip().lower())

    if mapped is None:
        return None

    levelno, sev_str = mapped
    msg = str(obj.get("msg") or obj.get("message") or obj.get("event") or "").strip()
    err_detail = str(obj.get("error") or obj.get("err") or "").strip()
    stack = str(obj.get("stack") or obj.get("traceback") or "").strip()
    if err_detail and err_detail not in msg:
        msg = f"{msg}: {err_detail}" if msg else err_detail
    if not msg:
        msg = clean[:300]
    raw_origin = str(obj.get("origin") or "backend").strip().lower()
    origin = raw_origin if raw_origin in ("backend", "frontend") else "backend"
    meta = {
        "origin": origin,
        "trace_id": str(obj.get("trace_id") or "")[:64],
        "error_type": str(obj.get("error_type") or "")[:120],
        "source": str(obj.get("source") or "")[:120],
        "ts": str(obj.get("ts") or "")[:64],
    }
    return levelno, sev_str, msg, _trim_traceback(stack), meta


from .log_monitor_parsers import (  # noqa: E402,F401
    async_fetch_core_logs,
    async_poll_addon_logs,
    parse_addon_log_lines,
)
