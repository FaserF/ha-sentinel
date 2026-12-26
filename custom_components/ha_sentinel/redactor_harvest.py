"""Layer 1 secret-harvesting helpers for PrivacyRedactor."""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.const import CONF_NAME
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.hassio import is_hassio

from .const import (
    CONF_FALLBACK_TOKEN,
    CONF_GITHUB_TOKEN,
    CONF_PRIVATE_KEY,
    DOMAIN,
    LOGGER,
)
from .supervisor_client import (
    SUPERVISOR_TIMEOUT_SECONDS,
    async_get_addon_info,
    async_list_addons,
    format_exception,
)

_SHORT_WORD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_VERSION_4PART_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9])(?:[a-z0-9_]*version|targetabi|v)[\s:=*`\"']{0,8}\d+\.\d+\.\d+\.\d+\b"
)
_LOOPBACK_IP_RE = re.compile(r"\b(?:0\.0\.0\.0|127\.0\.0\.1)\b")
_SENSITIVE_LABEL_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
)
_SENSITIVE_LABEL_FQDN_RE = re.compile(
    r"\b[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)+\.[A-Za-z]{2,}\b"
)
_SENSITIVE_LABEL_PHONE_RE = re.compile(
    r"(?<!\w)\+[1-9]\d{1,2}[\s.-]?\d{2,4}[\s.-]?\d{3,10}\b"
)
_SENSITIVE_LABEL_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ _-]?[A-Za-z0-9]{4}){3,7}(?:[ _-]?[A-Za-z0-9]{1,4})?(?![A-Za-z0-9])"
)
_SENSITIVE_LABEL_TOKEN_RE = re.compile(
    r"\b(?:(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,})\b"
)


def slugify_literal(value: str) -> str:
    """Return HA-style underscore-joined lowercase slug for a harvested value."""
    return re.sub(r"[^a-z0-9]+", "_", value.lower()).strip("_")


def extract_sensitive_label_values(raw: Any) -> list[str]:
    """Extract sensitive values (never plain short first names <8 chars) from labels."""
    if not isinstance(raw, str):
        return []
    val = raw.strip()
    if not val:
        return []
    found: list[str] = []
    for pattern in (
        _SENSITIVE_LABEL_EMAIL_RE,
        _SENSITIVE_LABEL_FQDN_RE,
        _SENSITIVE_LABEL_PHONE_RE,
        _SENSITIVE_LABEL_IBAN_RE,
        _SENSITIVE_LABEL_TOKEN_RE,
    ):
        for match in pattern.finditer(val):
            token = match.group(0).strip()
            if len(token) >= 6:
                found.append(token)
    if (
        len(val) >= 8
        and re.fullmatch(r"[A-Za-z0-9_.@+:-]{8,}", val)
        and any(ch.isdigit() for ch in val)
        and any(ch.isalpha() for ch in val)
    ):
        found.append(val)
    return found


def harvest_literal_pattern(lit: str) -> str:
    """Return boundary-guarded regex for alphanumeric literals (underscore-aware >=6)."""
    escaped = re.escape(lit)
    if _SHORT_WORD_RE.fullmatch(lit):
        if len(lit) >= 6:
            return rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])"
        return rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])"
    return escaped


def strip_non_ip_literals(text: str) -> str:
    """Strip HA proxy CIDRs, 4-part versions, and loopback bind literals before IP leak check."""
    cleaned = re.sub(r"\b172\.30\.3[23]\.0/2[34]\b", "", text)
    cleaned = _VERSION_4PART_RE.sub("", cleaned)
    return _LOOPBACK_IP_RE.sub("", cleaned)


def harvested_literal_matches(lit: str, text: str) -> bool:
    """Return True if a harvested literal survives in text using boundary matching."""
    if _SHORT_WORD_RE.fullmatch(lit):
        pat = re.compile(harvest_literal_pattern(lit))
        for match in pat.finditer(text):
            start, end = match.start(), match.end()
            line_start = text.rfind("\n", 0, start) + 1
            line_prefix = text[line_start:start].strip()
            if text[end : end + 2].startswith(":") and line_prefix in ("", "-"):
                continue
            return True
        return False
    return lit in text


def _add_label_candidates(
    collected: dict[str, str], value: Any, source: str, public_lower: set[str]
) -> None:
    """Add sensitive label matches and their underscore-slugified variants."""
    for candidate in extract_sensitive_label_values(value):
        if candidate.lower() in public_lower:
            continue
        collected[candidate] = source
        slug = slugify_literal(candidate)
        if len(slug) >= 6 and slug != candidate.lower() and slug not in public_lower:
            collected[slug] = f"{source}.slug"


async def async_harvest_secrets_with_sources(
    hass: HomeAssistant,
    walk_fn: Callable[..., dict[str, str]],
    read_secrets_fn: Callable[[Path], dict[str, str]],
    public_exclusion_fn: Callable[[set[str]], set[str]],
    *,
    is_hassio_fn: Callable[[HomeAssistant], bool] = is_hassio,
    get_supervisor_fn: Callable[[HomeAssistant], Any] = get_supervisor_client,
) -> dict[str, str]:
    """Harvest sensitive literals from config entries, secrets.yaml, and add-ons."""
    collected: dict[str, str] = {}
    entry_domains: set[str] = set()

    for entry in hass.config_entries.async_entries():
        if entry.domain:
            entry_domains.add(entry.domain)
        if entry.domain == DOMAIN:
            for key in (CONF_GITHUB_TOKEN, CONF_FALLBACK_TOKEN, CONF_PRIVATE_KEY):
                val = entry.data.get(key)
                if isinstance(val, str) and len(val.strip()) >= 6:
                    collected[val.strip()] = f"config_entry:{DOMAIN}.{key}"
            continue
        prefix = f"config_entry:{entry.domain}"
        collected.update(walk_fn(dict(entry.data), source_prefix=prefix))
        collected.update(walk_fn(dict(entry.options), source_prefix=prefix))

    public_lower = public_exclusion_fn(entry_domains)
    for entry in hass.config_entries.async_entries():
        if entry.domain == DOMAIN:
            continue
        prefix = f"config_entry:{entry.domain}"
        _add_label_candidates(collected, getattr(entry, "title", None), f"{prefix}.title", public_lower)
        _add_label_candidates(collected, entry.data.get(CONF_NAME), f"{prefix}.data.{CONF_NAME}", public_lower)
        _add_label_candidates(collected, entry.options.get(CONF_NAME), f"{prefix}.options.{CONF_NAME}", public_lower)

    try:
        dev_reg = dr.async_get(hass)
        for device in dev_reg.devices.values():
            _add_label_candidates(collected, getattr(device, "name", None), "device_registry.name", public_lower)
            _add_label_candidates(
                collected, getattr(device, "name_by_user", None), "device_registry.name_by_user", public_lower
            )
    except (AttributeError, KeyError, RuntimeError, TypeError) as err:
        LOGGER.debug("Skipping device registry label harvest: %s", format_exception(err))

    secrets_path = Path(hass.config.path("secrets.yaml"))
    collected.update(await hass.async_add_executor_job(read_secrets_fn, secrets_path))

    addons = await async_list_addons(
        hass,
        timeout=SUPERVISOR_TIMEOUT_SECONDS,
        is_hassio_fn=is_hassio_fn,
        get_supervisor_fn=get_supervisor_fn,
    )
    if addons is not None:
        supervisor = get_supervisor_fn(hass)
        for addon in addons:
            slug = getattr(addon, "slug", "")
            if not slug or supervisor is None:
                continue
            try:
                info = await async_get_addon_info(
                    supervisor, slug, timeout=SUPERVISOR_TIMEOUT_SECONDS
                )
                opts: Any = getattr(info, "options", None)
                if isinstance(opts, dict):
                    collected.update(walk_fn(opts, source_prefix=f"addon:{slug}"))
            except Exception as err:
                LOGGER.debug(
                    "Skipping options harvest for add-on %s: %s",
                    slug,
                    format_exception(err),
                )

    expanded: dict[str, str] = {}
    for item, src in collected.items():
        if item.lower() in public_lower:
            continue
        expanded[item] = src
        slug = slugify_literal(item)
        if (
            len(slug) >= 6
            and slug != item.lower()
            and slug not in public_lower
            and ("@" in item or "." in item or " " in item or "-" in item)
        ):
            expanded[slug] = src
        url_enc = quote(item, safe="")
        if url_enc != item and len(url_enc) >= 8:
            expanded[url_enc] = src
        if len(item) >= 8:
            b64 = base64.b64encode(item.encode("utf-8", errors="ignore")).decode(
                "ascii"
            )
            if len(b64) >= 12:
                expanded[b64] = src

    return {
        lit: src for lit, src in expanded.items() if lit.lower() not in public_lower
    }
