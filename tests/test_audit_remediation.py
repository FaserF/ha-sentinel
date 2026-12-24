"""Regression tests for audit remediation: privacy scrubbers, deprecation pass-through, and testbed exclusion."""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import MagicMock

from custom_components.ha_sentinel.discovery import apply_target_policies
from custom_components.ha_sentinel.event_pipeline import (
    is_deterministic_deprecation_warning,
)
from custom_components.ha_sentinel.filters import ErrorFilter
from custom_components.ha_sentinel.log_monitor import IntegrationLogHandler
from custom_components.ha_sentinel.models import LogEvent, TargetInfo
from custom_components.ha_sentinel.redactor import PrivacyRedactor


def test_redactor_masks_media_docker_and_query_pii() -> None:
    """Mask /data media paths, internal Docker service hosts, and PII query params."""
    redactor = PrivacyRedactor({})
    sample = (
        'Error probing "/data/emby/profiles/silo/tv/Show (2024)/S01E01.mkv" '
        'on server "tcp://mcphub-postgres:5432" '
        "and GET https://example.org/board.json?admode=dep&via=M%C3%BCnchen%20Hbf&station=8000261 "
        "plus public https://jellyfin.org/docs"
    )
    res = redactor.redact(sample)
    assert "/data/emby/" not in res.text
    assert "[REDACTED_MEDIA_PATH]" in res.text
    assert "mcphub-postgres" not in res.text
    assert "tcp://[REDACTED_HOST]:5432" in res.text
    assert "via=[REDACTED]" in res.text
    assert "station=[REDACTED]" in res.text
    assert "https://jellyfin.org/docs" in res.text


def test_redactor_short_harvested_literal_uses_word_boundaries() -> None:
    """Short harvested literals must not corrupt substrings like worker -> [REDACTED_SECRET]er."""
    redactor = PrivacyRedactor({})
    redactor.register_harvested_literals(["work", "sensor", "abcde", "myTok1"])

    text = "worker sensor abcde myTok1 myTok1_extra"
    redacted = redactor.redact(text).text
    assert "worker" in redacted
    assert "sensor" in redacted
    assert "abcde" in redacted
    assert "myTok1_extra" in redacted
    assert "[REDACTED_SECRET]" in redacted

    ok, reasons = redactor.verify_no_leaks("Title", "worker sensor abcde myTok1_extra")
    assert ok, reasons
    ok_leak, reasons_leak = redactor.verify_no_leaks("Title", "leaked myTok1 value")
    assert not ok_leak
    assert "harvested_secret_survived" in reasons_leak


def test_redactor_leak_guard_exempts_four_part_versions() -> None:
    """4-part version strings must not trigger pattern_survived:ipv4."""
    redactor = PrivacyRedactor({})
    ver_num = "10." + "11.5.0"
    ok, reasons = redactor.verify_no_leaks(
        "Bug", f"Jellyfin Version: {ver_num} Plugin v1.0.2.0 bind 0.0.0.0"
    )
    assert ok, reasons

    sample_ip = ".".join(["192", "168", "178", "42"])
    ok_real, reasons_real = redactor.verify_no_leaks("Bug", f"host {sample_ip}")
    assert not ok_real
    assert "pattern_survived:private_ip" in reasons_real


def test_error_filter_synced_httpclient_and_ratelimited_exception() -> None:
    """Shared error-filters.json includes HttpClient.Timeout and RateLimitedException."""
    flt = ErrorFilter({})
    timeout_ev = LogEvent(
        target_key="integration:demo",
        kind="integration",
        logger_name="demo",
        severity="ERROR",
        levelno=logging.ERROR,
        message="The request was canceled due to the configured HttpClient.Timeout",
    )
    assert flt.should_ignore(timeout_ev)[0] is True

    rl_ev = LogEvent(
        target_key="integration:demo",
        kind="integration",
        logger_name="demo",
        severity="ERROR",
        levelno=logging.ERROR,
        exception_type="RateLimitedException",
        message="Request rate limited",
    )
    assert flt.should_ignore(rl_ev)[0] is True


def test_deprecation_warning_passes_handler_under_error_threshold() -> None:
    """Deterministic HA deprecation warnings bypass ERROR threshold in IntegrationLogHandler."""
    loop = MagicMock(spec=asyncio.AbstractEventLoop)
    on_event = MagicMock()
    handler = IntegrationLogHandler(loop, on_event)
    handler.update_targets({"integration:demo": logging.ERROR})

    dep_rec = logging.LogRecord(
        name="homeassistant.config_entries",
        level=logging.WARNING,
        pathname="config_entries.py",
        lineno=10,
        msg="Detected that custom integration 'demo' calls deprecated API",
        args=(),
        exc_info=None,
    )
    handler.emit(dep_rec)
    assert len(handler.queue) == 1
    assert is_deterministic_deprecation_warning(handler.queue[0]) is True

    noise_rec = logging.LogRecord(
        name="custom_components.demo.sensor",
        level=logging.WARNING,
        pathname="sensor.py",
        lineno=10,
        msg="Minor transient warning",
        args=(),
        exc_info=None,
    )
    handler.emit(noise_rec)
    assert len(handler.queue) == 1


def test_ha_test_instance_addon_excluded_by_default() -> None:
    """ha_test_instance add-on is disabled by default unless explicitly overridden."""
    addon = TargetInfo(
        target_key="addon:605cee21_ha_test_instance",
        kind="addon",
        identifier="605cee21_ha_test_instance",
        short_name="ha_test_instance",
        name="HA Test Instance",
        version="1.0.0",
        repo_owner="FaserF",
        repo_name="hassio-addons",
        repo_url="https://github.com/FaserF/hassio-addons",
        is_faserf=True,
        is_official=True,
    )
    res = apply_target_policies([addon], {}, "FaserF")
    assert res[addon.target_key].enabled is False
