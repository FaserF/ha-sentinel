"""Configurable local, transient, and custom error filtering."""

from __future__ import annotations

import re
from typing import Any

from .const import (
    CONF_CUSTOM_IGNORE_PATTERNS,
    CONF_IGNORE_AUTH_ERRORS,
    CONF_IGNORE_LIFECYCLE_ERRORS,
    CONF_IGNORE_NETWORK_ERRORS,
    CONF_IGNORE_RATE_LIMIT_ERRORS,
    CONF_TARGET_OVERRIDES,
    DEFAULT_IGNORE_AUTH_ERRORS,
    DEFAULT_IGNORE_LIFECYCLE_ERRORS,
    DEFAULT_IGNORE_NETWORK_ERRORS,
    DEFAULT_IGNORE_RATE_LIMIT_ERRORS,
    LOGGER,
)
from .models import LogEvent, TargetOverride
from .shared_specs import compile_regex_list, load_shared_spec

_FILTER_SPEC = load_shared_spec("error-filters.json")

NETWORK_PATTERNS: tuple[re.Pattern[str], ...] = compile_regex_list(
    _FILTER_SPEC.get("network", [])
) + (
    re.compile(
        r'open\(\)\s+"[^"]+"\s+failed\s+\(2:\s*No such file or directory\)',
        re.IGNORECASE,
    ),
    re.compile(
        r"\berror in sending keep\s*alive\b|\btimed out waiting for message\b|\bstream errored out\b|WhatsApp server rejected message with error:\s*\d+\b",
        re.IGNORECASE,
    ),
)

AUTH_PATTERNS: tuple[re.Pattern[str], ...] = compile_regex_list(
    _FILTER_SPEC.get("auth", [])
) + (
    re.compile(
        r"INVALID USERNAME/PASSWORD|Invalid credentials|Authentication failed|Authentication error|Invalid Bearer|Bad credentials|Invalid\s+\w+\s+password|gpsoauth|login failed",
        re.IGNORECASE,
    ),
    re.compile(
        r"session expired|token expired|invalid_grant|unauthorized", re.IGNORECASE
    ),
    re.compile(r"Please re-authenticate", re.IGNORECASE),
)

RATE_LIMIT_PATTERNS: tuple[re.Pattern[str], ...] = compile_regex_list(
    _FILTER_SPEC.get("rate_limit", [])
)

LIFECYCLE_PATTERNS: tuple[re.Pattern[str], ...] = compile_regex_list(
    _FILTER_SPEC.get("lifecycle", [])
) + (
    re.compile(
        r"\bCancelledError\b|Task was destroyed|Event loop is closed", re.IGNORECASE
    ),
    re.compile(r"Home Assistant is shutting down", re.IGNORECASE),
    re.compile(
        r"EMERGENCY LOAD SHEDDING ACTIVATED|temporarily suspended to prevent system freeze",
        re.IGNORECASE,
    ),
    re.compile(r"[\u2500-\u257f]{5,}"),
    re.compile(
        r"This App has failed to start \d+ times consecutively",
        re.IGNORECASE,
    ),
    re.compile(
        r"event stream connection failed;\s*retrying:",
        re.IGNORECASE,
    ),
    re.compile(
        r"Worker \d+ has no heartbeat \(\d+ seconds\)",
        re.IGNORECASE,
    ),
)


def _compile_custom_patterns(raw: Any) -> list[re.Pattern[str]]:
    """Compile user-defined regex list safely."""
    patterns: list[str] = []
    if isinstance(raw, list):
        patterns = [str(p).strip() for p in raw if str(p).strip()]
    elif isinstance(raw, str):
        patterns = [line.strip() for line in raw.splitlines() if line.strip()]

    compiled: list[re.Pattern[str]] = []
    for pat in patterns:
        try:
            compiled.append(re.compile(pat, re.IGNORECASE))
        except re.error as err:
            LOGGER.warning("Ignoring invalid custom filter regex %r: %s", pat, err)
    return compiled


class ErrorFilter:
    """Filters out local connectivity, auth, rate-limit, and user-ignored errors."""

    def __init__(self, config: dict[str, Any]) -> None:
        """Initialize filter flags and custom regex patterns."""
        self.update_config(config)

    def update_config(self, config: dict[str, Any]) -> None:
        """Reload filter toggles and compiled custom patterns."""
        self._ignore_network = bool(
            config.get(CONF_IGNORE_NETWORK_ERRORS, DEFAULT_IGNORE_NETWORK_ERRORS)
        )
        self._ignore_auth = bool(
            config.get(CONF_IGNORE_AUTH_ERRORS, DEFAULT_IGNORE_AUTH_ERRORS)
        )
        self._ignore_rate_limit = bool(
            config.get(CONF_IGNORE_RATE_LIMIT_ERRORS, DEFAULT_IGNORE_RATE_LIMIT_ERRORS)
        )
        self._ignore_lifecycle = bool(
            config.get(CONF_IGNORE_LIFECYCLE_ERRORS, DEFAULT_IGNORE_LIFECYCLE_ERRORS)
        )
        self._custom_patterns = _compile_custom_patterns(
            config.get(CONF_CUSTOM_IGNORE_PATTERNS)
        )
        raw_overrides = config.get(CONF_TARGET_OVERRIDES) or {}
        self._per_target_patterns: dict[str, list[re.Pattern[str]]] = {}
        for tkey, ov_raw in raw_overrides.items():
            ov = TargetOverride.from_dict(ov_raw)
            if ov.ignore_patterns:
                self._per_target_patterns[tkey] = _compile_custom_patterns(
                    ov.ignore_patterns
                )

    def classify(self, event: LogEvent) -> Any:
        """Return structured ClassificationResult for an event (custom rules + classifier)."""
        from .classifier import (
            CATEGORY_LEARNED_SUPPRESSED,
            ClassificationResult,
            classify_log_event,
        )

        haystack = f"{event.exception_type}\n{event.message}\n{event.traceback}"
        for pat in self._custom_patterns:
            if pat.search(haystack):
                return ClassificationResult(
                    category=CATEGORY_LEARNED_SUPPRESSED,
                    confidence=1.0,
                    reason="custom_ignore_pattern",
                    should_report_github=False,
                )
        for pat in self._per_target_patterns.get(event.target_key, ()):
            if pat.search(haystack):
                return ClassificationResult(
                    category=CATEGORY_LEARNED_SUPPRESSED,
                    confidence=1.0,
                    reason="target_ignore_pattern",
                    should_report_github=False,
                )

        return classify_log_event(
            event,
            ignore_network=self._ignore_network,
            ignore_auth=self._ignore_auth,
            ignore_rate_limit=self._ignore_rate_limit,
            ignore_lifecycle=self._ignore_lifecycle,
        )

    def should_ignore(self, event: LogEvent) -> tuple[bool, str | None]:
        """Return (True, reason) if event matches an ignored local/transient category."""
        res = self.classify(event)
        if not res.should_report_github:
            return True, str(res.reason)
        return False, None
