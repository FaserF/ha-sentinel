"""Multi-class root-cause classifier for HA Sentinel log events."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from .filters import (
    AUTH_PATTERNS,
    LIFECYCLE_PATTERNS,
    NETWORK_PATTERNS,
    RATE_LIMIT_PATTERNS,
)
from .models import LogEvent

CATEGORY_CODE_BUG = "code_bug"
CATEGORY_LOCAL_INSTANCE = "local_instance_error"
CATEGORY_NETWORK = "network_transient"
CATEGORY_AUTH_RATELIMIT = "auth_or_ratelimit"
CATEGORY_LIFECYCLE = "lifecycle_shutdown"
CATEGORY_UPSTREAM_DEPENDENCY = "upstream_dependency"
CATEGORY_LEARNED_SUPPRESSED = "learned_suppressed"

LOCAL_INSTANCE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:No space left on device|ENOSPC|disk full)\b", re.IGNORECASE),
        "Free up disk space on your Home Assistant host / media volume.",
    ),
    (
        re.compile(r"\b(?:PermissionError|EACCES|Permission denied)\b", re.IGNORECASE),
        "Check file/directory permissions or mount options in your HA configuration.",
    ),
    (
        re.compile(
            r"database disk image is malformed|sqlite3\.DatabaseError|JSONDecodeError.*\.storage",
            re.IGNORECASE,
        ),
        "A local Home Assistant storage/SQLite file appears corrupted; restore from backup.",
    ),
    (
        re.compile(
            r"\byaml\.scanner\.ScannerError|\byaml\.parser\.ParserError|Invalid config for\b",
            re.IGNORECASE,
        ),
        "Fix the syntax/configuration error in your local YAML configuration.",
    ),
    (
        re.compile(
            r"\bAddress already in use\b|EADDRINUSE|port \d+ is already allocated",
            re.IGNORECASE,
        ),
        "Another service or add-on is already bound to the configured local port.",
    ),
    (
        re.compile(
            r"\b(?:Error 1040:\s*Too many connections|too many clients already|max_connections|executing log batch statement:\s*invalid connection)\b",
            re.IGNORECASE,
        ),
        "Database connection limit reached; increase MariaDB/PostgreSQL max_connections or reduce add-on pool size.",
    ),
    (
        re.compile(
            r"\b(?:Unable to install package|Could not find a version that satisfies the requirement)\b",
            re.IGNORECASE,
        ),
        "Local Python/pip package installation failed; check DNS/PyPI connectivity, pinned version availability, or disk space.",
    ),
)

UPSTREAM_TRANSIENT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"missing index entry for https?://|\bupstream returned empty\b|Error fetching or parsing order page",
            re.IGNORECASE,
        ),
        "External upstream feed or web page returned incomplete/changed data; usually transient or caused by an upstream outage.",
    ),
)


def _build_network_hint(haystack: str) -> str:
    """Return a context-aware local remediation hint for network/HTTP failures."""
    low = haystack.lower()
    if any(
        tok in low
        for tok in (
            "dns",
            "name or service not known",
            "temporary failure in name resolution",
            "gaierror",
            "nameresolutionfailure",
        )
    ):
        return "DNS resolution failed; check router/Tailscale DNS settings, AdGuard/ShieldDNS, or hostname spelling."
    if any(
        tok in low
        for tok in (
            "502",
            "503",
            "504",
            "bad gateway",
            "service unavailable",
            "gateway timeout",
        )
    ):
        return "Upstream service/reverse proxy returned HTTP 502/503/504; check if the target container or server is restarting."
    if any(tok in low for tok in ("ssl", "tls", "certificate", "handshake")):
        return "TLS/SSL handshake failed; check certificates, reverse proxy config, or system clock."
    if any(tok in low for tok in ("timeout", "timed out", "deadline exceeded")):
        return "Connection timed out; verify the target host is online, responsive, and not overloaded."
    if any(
        tok in low
        for tok in ("connection refused", "connection reset", "errno 111", "errno 104")
    ):
        return "Target host refused or reset the connection; check that the service/port is running and reachable."
    return (
        "Check local network connectivity, DNS resolution, or remote host availability."
    )


CODE_BUG_EXCEPTION_TYPES: frozenset[str] = frozenset(
    {
        "TypeError",
        "KeyError",
        "AttributeError",
        "IndexError",
        "ZeroDivisionError",
        "UnboundLocalError",
        "NameError",
        "NotImplementedError",
        "AssertionError",
        "RecursionError",
        "SyntaxError",
        "ImportError",
        "ModuleNotFoundError",
    }
)

UPSTREAM_DEPENDENCY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:baileys|Stream Errored|restartRequired|loggedOut|multidevice mismatch|pre-key)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:upstream API|protocol version|schema mismatch|unexpected payload from)\b",
        re.IGNORECASE,
    ),
)


@dataclass(frozen=True)
class ClassificationResult:
    """Structured root-cause classification for a captured LogEvent."""

    category: str
    confidence: float
    reason: str
    should_report_github: bool
    local_action_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize classification result."""
        return {
            "category": self.category,
            "confidence": self.confidence,
            "reason": self.reason,
            "should_report_github": self.should_report_github,
            "local_action_hint": self.local_action_hint,
        }


def classify_log_event(
    event: LogEvent,
    *,
    ignore_network: bool = True,
    ignore_auth: bool = True,
    ignore_rate_limit: bool = True,
    ignore_lifecycle: bool = True,
) -> ClassificationResult:
    """Classify an event into code_bug vs local_instance vs network vs auth vs upstream."""
    haystack = f"{event.exception_type}\n{event.message}\n{event.traceback}"

    # 1. Local host / instance configuration & environment failures (never spam GitHub)
    for pat, hint in LOCAL_INSTANCE_PATTERNS:
        if pat.search(haystack):
            return ClassificationResult(
                category=CATEGORY_LOCAL_INSTANCE,
                confidence=0.92,
                reason="local_instance_environment_error",
                should_report_github=False,
                local_action_hint=hint,
            )

    # 2. Lifecycle / shutdown cancellations
    if ignore_lifecycle and any(p.search(haystack) for p in LIFECYCLE_PATTERNS):
        return ClassificationResult(
            category=CATEGORY_LIFECYCLE,
            confidence=0.95,
            reason="lifecycle_error",
            should_report_github=False,
        )

    # 3. Authentication & Rate-Limit errors
    if ignore_auth and any(p.search(haystack) for p in AUTH_PATTERNS):
        return ClassificationResult(
            category=CATEGORY_AUTH_RATELIMIT,
            confidence=0.90,
            reason="local_auth_error",
            should_report_github=False,
            local_action_hint="Re-authenticate or verify your credentials/API token in integration settings.",
        )
    if ignore_rate_limit and any(p.search(haystack) for p in RATE_LIMIT_PATTERNS):
        return ClassificationResult(
            category=CATEGORY_AUTH_RATELIMIT,
            confidence=0.90,
            reason="rate_limit_error",
            should_report_github=False,
            local_action_hint="Upstream API rate limit reached; reduce polling frequency if persistent.",
        )

    # 4. Network / transient connectivity errors
    if ignore_network and any(p.search(haystack) for p in NETWORK_PATTERNS):
        return ClassificationResult(
            category=CATEGORY_NETWORK,
            confidence=0.88,
            reason="local_network_error",
            should_report_github=False,
            local_action_hint=_build_network_hint(haystack),
        )

    # 4b. Transient upstream feed/page glitches (local hint, avoid issue spam)
    for pat, hint in UPSTREAM_TRANSIENT_PATTERNS:
        if pat.search(haystack):
            return ClassificationResult(
                category=CATEGORY_UPSTREAM_DEPENDENCY,
                confidence=0.86,
                reason="upstream_transient_feed_error",
                should_report_github=False,
                local_action_hint=hint,
            )

    # 5. External upstream dependency / protocol errors (e.g. Baileys / WhatsApp Web)
    if any(p.search(haystack) for p in UPSTREAM_DEPENDENCY_PATTERNS):
        return ClassificationResult(
            category=CATEGORY_UPSTREAM_DEPENDENCY,
            confidence=0.85,
            reason="upstream_dependency_protocol_error",
            should_report_github=True,
        )

    # 6. Strong code-bug signals (Python/runtime exceptions or custom_components stack frames)
    exc = (event.exception_type or "").strip()
    if exc in CODE_BUG_EXCEPTION_TYPES or "custom_components/" in event.traceback:
        return ClassificationResult(
            category=CATEGORY_CODE_BUG,
            confidence=0.95,
            reason="code_exception_or_traceback",
            should_report_github=True,
        )

    return ClassificationResult(
        category=CATEGORY_CODE_BUG,
        confidence=0.75,
        reason="unhandled_integration_or_addon_error",
        should_report_github=True,
    )
