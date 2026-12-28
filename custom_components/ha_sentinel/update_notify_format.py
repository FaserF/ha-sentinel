"""Localized, compact notification formatting for HA Sentinel update manager."""

from __future__ import annotations

import re

_DUPLICATE_UPDATE_RE = re.compile(r"(\s+update){2,}$", re.IGNORECASE)
_MANIFEST_MISMATCH_RE = re.compile(
    r"manifest version mismatch:\s*expected\s+([^,\s]+),\s*got\s+([^\s)]+)",
    re.IGNORECASE,
)
_FAILED_PREFIX_RE = re.compile(
    r"^failed to install update(?: for\s+[a-z0-9_.-]+)?:\s*",
    re.IGNORECASE,
)


def is_german_locale(hass: object) -> bool:
    """Return True when Home Assistant UI language starts with 'de'."""
    cfg = getattr(hass, "config", None)
    lang = str(getattr(cfg, "language", "en") or "en").strip().lower()
    return lang.startswith("de")


def clean_update_display_name(raw_name: str, entity_id: str) -> str:
    """Collapse duplicate trailing 'Update Update' labels and clean fallback entity IDs."""
    text = str(raw_name or "").strip()
    if not text:
        text = entity_id.removeprefix("update.").replace("_", " ").title()
    return _DUPLICATE_UPDATE_RE.sub(" Update", text).strip()


def notification_tag_for_entity(entity_id: str) -> str:
    """Stable per-entity notification tag so Quarantined replaces stale Failed alerts."""
    slug = re.sub(r"[^a-z0-9_]+", "_", entity_id.removeprefix("update.").lower()).strip("_")
    return f"ha_sentinel_upd_{slug[:48]}"


def summarize_update_error(reason: str, *, is_de: bool) -> str:
    """Turn raw installer exceptions into concise, human-readable text."""
    raw = " ".join(str(reason or "").strip().splitlines()).strip()
    if not raw:
        return "Unbekannter Fehler" if is_de else "Unknown error"
    raw = _FAILED_PREFIX_RE.sub("", raw).strip()
    match = _MANIFEST_MISMATCH_RE.search(raw)
    if match:
        expected, actual = match.group(1), match.group(2)
        if is_de:
            return f"Manifest-Version passt nicht (erwartet {expected}, erhalten {actual})"
        return f"Manifest mismatch (expected {expected}, got {actual})"
    raw = re.sub(r"\s+", " ", raw)
    return (raw[:177] + "...") if len(raw) > 180 else raw


def format_failure_or_quarantine(
    *,
    name: str,
    entity_id: str,
    version: str,
    status: str,
    reason: str,
    attempts: int,
    is_de: bool,
) -> tuple[str, str, list[dict[str, str]]]:
    """Build (title, message, mobile_actions) for failed or quarantined updates."""
    clean_name = clean_update_display_name(name, entity_id)
    summary = summarize_update_error(reason, is_de=is_de)
    ver_clean = str(version or "").strip().lstrip("vV")
    if status == "quarantined":
        title = (
            f"Update pausiert: {clean_name}"
            if is_de
            else f"Update paused: {clean_name}"
        )
        attempt_txt = f"{attempts} Versuche" if is_de else f"{attempts} attempts"
        msg = f"v{ver_clean} · {summary} ({attempt_txt})" if ver_clean else f"{summary} ({attempt_txt})"
        actions = [
            {"action": f"HA_SENTINEL_UNQUARANTINE:{entity_id}", "title": "Freigeben" if is_de else "Unquarantine"},
            {"action": f"HA_SENTINEL_RETRY:{entity_id}", "title": "Erneut" if is_de else "Retry"},
            {"action": "URI", "title": "Öffnen" if is_de else "Open", "uri": "/ha-sentinel"},
        ]
    else:
        title = (
            f"Update fehlgeschlagen: {clean_name}"
            if is_de
            else f"Update failed: {clean_name}"
        )
        attempt_txt = f"Versuch {attempts}" if is_de else f"attempt {attempts}"
        msg = f"v{ver_clean} · {summary} ({attempt_txt})" if ver_clean else f"{summary} ({attempt_txt})"
        actions = [
            {"action": f"HA_SENTINEL_RETRY:{entity_id}", "title": "Erneut" if is_de else "Retry"},
            {"action": "URI", "title": "Öffnen" if is_de else "Open", "uri": "/ha-sentinel"},
        ]
    return title, msg, actions
