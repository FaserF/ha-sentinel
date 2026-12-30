"""Local-only PII and credential leak scanner for HA registries, states, and config."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, LOGGER

ISSUE_ID_LOCAL_PII = "local_pii_leak_summary"
MAX_SCAN_FILE_BYTES = 1024 * 1024
SKIP_DIRS = frozenset({
    ".git", ".github", ".ha_mcp", ".ha_sentinel_rollback", ".faserf_update", ".storage", ".cloud",
    ".cache", "__pycache__", "custom_components", "deps", "tts", "www",
    "backups", "blueprints", "audio_cache", "dummy_files",
})
SKIP_FILES = frozenset({"secrets.yaml", "secrets.fake.yaml"})
_REGISTRY_IGNORED_CATEGORIES = frozenset({"tailnet_host", "cgnat_ip"})

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "iban",
        re.compile(
            r"(?<![A-Za-z0-9])(?:[A-Z]{2}\d{2}(?:[ _]?[A-Z0-9]{4}){3,7}(?:[ _]?[A-Z0-9]{1,4})?|[a-z]{2}\d{2}(?:_\d{4}){3,7}(?:_\d{1,4})?)(?![A-Za-z0-9])"
        ),
    ),
    (
        "gps_5dec",
        re.compile(
            r"(?<![A-Za-z0-9.])-?(?:[0-8]?\d|90)[._]\d{5,}(?:\s*[,;_\s]\s*-?(?:1[0-7]\d|\d{1,2}|180)[._]\d{5,})(?![A-Za-z0-9.])"
        ),
    ),
    ("phone_e164", re.compile(r"(?<!\w)\+[1-9]\d{1,2}[\s.-]?\d{2,4}[\s.-]?\d{3,10}\b")),
        ("tailnet_host", re.compile(r"\.(?:tailnet\.[a-zA-Z0-9.-]+|ts\.net)(?![A-Za-z0-9-])", re.IGNORECASE)),
        ("cgnat_ip", re.compile(r"(?<![vV\d.])\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b(?![\d.])")),
    (
        "raw_credential",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
            r"|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"
            r"|\bgithub_pat_[A-Za-z0-9_]{20,}"
            r"|\bsk-[A-Za-z0-9_-]{20,}"
            r"|\bxox[baprs]-[A-Za-z0-9-]{10,}"
            r"|\bAKIA[0-9A-Z]{16}\b"
            r"|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
        ),
    ),
)


@dataclass(frozen=True)
class LocalPiiFinding:
    """Redacted metadata record describing a local PII/secret finding."""

    source: str
    location: str
    category: str


def _match_categories(text: str) -> list[str]:
    if not text:
        return []
    return [cat for cat, pat in _PII_PATTERNS if pat.search(text)]


def _scan_registry_json(config_dir: Path, filename: str, source: str) -> list[LocalPiiFinding]:
    """Scan a .storage registry JSON file without exposing raw values."""
    path = config_dir / ".storage" / filename
    if not path.is_file():
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, ValueError) as err:
        LOGGER.debug("Skipping unreadable registry %s: %s", filename, err)
        return []

    findings: list[LocalPiiFinding] = []
    seen: set[tuple[str, str]] = set()
    data = payload.get("data") if isinstance(payload, dict) else None
    key = "entities" if filename == "core.entity_registry" else "devices"
    items = data.get(key) if isinstance(data, dict) else None
    if not isinstance(items, list):
        return findings

    fields = (
        ("entity_id", "name", "original_name")
        if key == "entities"
        else ("name", "name_by_user", "model", "manufacturer", "configuration_url")
    )
    for item in items:
        if not isinstance(item, dict):
            continue
        loc = str(item.get("entity_id") or item.get("id") or "entry")
        for field_name in fields:
            val = item.get(field_name)
            if not isinstance(val, str):
                continue
            for cat in _match_categories(val):
                if cat in _REGISTRY_IGNORED_CATEGORIES:
                    continue
                sig = (loc, cat)
                if sig not in seen:
                    seen.add(sig)
                    findings.append(LocalPiiFinding(source, f"{loc}.{field_name}", cat))
    return findings


def _scan_config_files(config_dir: Path) -> list[LocalPiiFinding]:
    """Scan /config/**/*.{yaml,py} for PII and unmasked credentials."""
    if not config_dir.is_dir():
        return []
    findings: list[LocalPiiFinding] = []
    seen: set[tuple[str, str]] = set()
    for path in sorted(config_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in (".yaml", ".yml", ".py"):
            continue
        rel = path.relative_to(config_dir).as_posix()
        parts = PurePosixPath(rel).parts
        if (
            any(p in SKIP_DIRS or p.startswith((".backups_", "backups_")) for p in parts)
            or path.name.lower() in SKIP_FILES
        ):
            continue
        try:
            if path.stat().st_size > MAX_SCAN_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as err:
            LOGGER.debug("Skipping unreadable file %s: %s", rel, err)
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for cat in _match_categories(line):
                sig = (rel, cat)
                if sig not in seen:
                    seen.add(sig)
                    findings.append(LocalPiiFinding("config_file", f"{rel}:{lineno}", cat))
    return findings


_LOCATION_DOMAINS = ("device_tracker.", "person.", "zone.")
_PROXY_IMAGE_ATTRS = frozenset({
    "entity_picture",
    "poster_url",
    "series_poster_url",
    "backdrop_url",
    "series_backdrop_url",
    "image_url",
    "media_image_url",
    "thumbnail_url",
})


def _scan_state_attributes(hass: HomeAssistant) -> list[LocalPiiFinding]:
    """Scan recorded Home Assistant state attributes for PII patterns."""
    findings: list[LocalPiiFinding] = []
    seen: set[tuple[str, str]] = set()
    try:
        states = list(hass.states.async_all())
    except (AttributeError, RuntimeError, TypeError) as err:
        LOGGER.debug("Skipping state attribute PII scan: %s", err)
        return findings

    for state in states:
        attrs: dict[str, Any] = getattr(state, "attributes", None) or {}
        eid = str(getattr(state, "entity_id", "unknown"))
        is_location_entity = eid.startswith(_LOCATION_DOMAINS)
        for attr_key, attr_val in attrs.items():
            if not isinstance(attr_val, (str, float, int)):
                continue
            val_str = str(attr_val)
            if len(val_str) > 2048:
                continue
            for cat in _match_categories(val_str):
                if cat in _REGISTRY_IGNORED_CATEGORIES:
                    continue
                if cat == "gps_5dec" and is_location_entity:
                    continue
                if (
                    cat == "raw_credential"
                    and attr_key in _PROXY_IMAGE_ATTRS
                    and "/api/" in val_str
                ):
                    continue
                sig = (eid, cat)
                if sig not in seen:
                    seen.add(sig)
                    findings.append(LocalPiiFinding("state_attr", f"{eid}.{attr_key}", cat))
    return findings


def _sync_scan_disk(config_dir: Path) -> list[LocalPiiFinding]:
    return [
        *_scan_registry_json(config_dir, "core.entity_registry", "entity_registry"),
        *_scan_registry_json(config_dir, "core.device_registry", "device_registry"),
        *_scan_config_files(config_dir),
    ]


async def async_scan_local_pii_leaks(
    hass: HomeAssistant, *, config_dir: Path | None = None
) -> list[LocalPiiFinding]:
    """Run local-only PII leak scan and update the consolidated Repair issue."""
    base_dir = config_dir or Path(hass.config.config_dir)
    disk_findings = await hass.async_add_executor_job(_sync_scan_disk, base_dir)
    state_findings = _scan_state_attributes(hass)
    findings = [*disk_findings, *state_findings]

    if not findings:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_LOCAL_PII)
        return []

    bullets = [f"- `{f.category}` in `{f.source}` (`{f.location}`)" for f in findings[:15]]
    if len(findings) > 15:
        bullets.append(f"- … and {len(findings) - 15} more finding(s).")
    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_ID_LOCAL_PII,
        is_fixable=False,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key=ISSUE_ID_LOCAL_PII,
        translation_placeholders={
            "count": str(len(findings)),
            "details": "\n".join(bullets),
        },
    )
    return findings
