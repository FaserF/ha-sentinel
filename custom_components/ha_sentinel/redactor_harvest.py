"""Layer 1 secret-harvesting helpers for PrivacyRedactor."""

from __future__ import annotations

import base64
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.core import HomeAssistant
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
_HA_ENTITY_PREFIX_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?:person|sensor|binary_sensor|device_tracker|switch|light|climate|"
    r"cover|media_player|notify|input_boolean|input_text|input_number|input_select|"
    r"input_datetime|automation|script|scene|zone|group|camera|lock|vacuum|fan|"
    r"button|number|select|calendar|weather|update|todo)\.(?:[A-Za-z0-9_]*_)?$",
    re.IGNORECASE,
)


def harvest_literal_pattern(lit: str) -> str:
    """Return boundary-guarded regex for alphanumeric literals."""
    escaped = re.escape(lit)
    if _SHORT_WORD_RE.fullmatch(lit):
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
            prefix = text[max(0, start - 48) : start]
            if _HA_ENTITY_PREFIX_RE.search(prefix):
                continue
            line_start = text.rfind("\n", 0, start) + 1
            line_prefix = text[line_start:start].strip()
            if text[end : end + 2].startswith(":") and line_prefix in ("", "-"):
                continue
            return True
        return False
    return lit in text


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

    public_lower = public_exclusion_fn(entry_domains)
    expanded: dict[str, str] = {}
    for item, src in collected.items():
        if item.lower() in public_lower:
            continue
        expanded[item] = src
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
