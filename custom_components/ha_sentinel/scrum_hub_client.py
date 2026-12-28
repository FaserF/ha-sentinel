"""Client & native HA auto-discovery helpers for the centralized Cevlon Scrum Hub."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_SCRUM_HUB_TOKEN,
    CONF_SCRUM_HUB_URL,
    DEFAULT_SCRUM_HUB_TOKEN,
    DEFAULT_SCRUM_HUB_URL,
    LOGGER,
)

CEVLON_DOMAIN = "cevlon"
AGY_DOMAIN = "agy_headless"


def _sanitize_base_url(raw: str) -> str:
    """Strip query/fragment/credentials from discovered URLs before storing or linking."""
    text = str(raw or "").strip().rstrip("/")
    if not text:
        return ""
    parsed = urlsplit(text)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return ""
    netloc = parsed.hostname
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    return urlunsplit((parsed.scheme, netloc, parsed.path.rstrip("/"), "", ""))


def discover_cevlon_scrum_url(hass: HomeAssistant, config: dict[str, Any]) -> str:
    """Discover Cevlon Scrum Hub URL via explicit config or HA native config entries."""
    explicit = _sanitize_base_url(str(config.get(CONF_SCRUM_HUB_URL, DEFAULT_SCRUM_HUB_URL) or ""))
    if explicit:
        return explicit
    entries_fn = getattr(getattr(hass, "config_entries", None), "async_entries", None)
    if not callable(entries_fn):
        return ""
    try:
        for entry in entries_fn(CEVLON_DOMAIN):
            data = {**(getattr(entry, "data", {}) or {}), **(getattr(entry, "options", {}) or {})}
            for key in ("scrum_hub_url", "hub_url", "url", "host_url"):
                sanitized = _sanitize_base_url(str(data.get(key) or ""))
                if sanitized:
                    return sanitized
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("HA native cevlon entry discovery skipped: %s", exc)
    return ""


def discover_agy_panel_url(hass: HomeAssistant) -> str:
    """Discover AGY Headless panel deep-link base via HA native config entries."""
    entries_fn = getattr(getattr(hass, "config_entries", None), "async_entries", None)
    if not callable(entries_fn):
        return ""
    try:
        entries = list(entries_fn(AGY_DOMAIN))
        if entries:
            data = {**(getattr(entries[0], "data", {}) or {}), **(getattr(entries[0], "options", {}) or {})}
            custom = str(data.get("panel_url") or "").strip().rstrip("/")
            if custom.startswith("/"):
                return custom
            return "/agy-headless"
    except Exception as exc:  # noqa: BLE001
        LOGGER.debug("HA native agy_headless discovery skipped: %s", exc)
    return ""


def build_scrum_issue_url(base_url: str, issue_key: str) -> str:
    """Build sanitized deep link to a specific card on Cevlon Hub Scrum board."""
    clean = _sanitize_base_url(base_url)
    key = quote(str(issue_key or "").strip().upper(), safe="-")
    if not clean or not key:
        return ""
    return f"{clean}/#/scrum/{key}"


def _auth_headers(config: dict[str, Any]) -> dict[str, str]:
    token = str(config.get(CONF_SCRUM_HUB_TOKEN, DEFAULT_SCRUM_HUB_TOKEN) or "").strip()
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _get_session(hass: HomeAssistant, session: aiohttp.ClientSession | None) -> aiohttp.ClientSession:
    return session if session is not None else async_get_clientsession(hass)


async def async_report_internal_issue_to_scrum(
    hass: HomeAssistant,
    config: dict[str, Any],
    *,
    title: str,
    body: str,
    repo_full_name: str,
    labels: list[str] | None = None,
    severity: str = "error",
    dedup_key: str = "",
    affected_version: str = "",
    internal_only: bool = True,
    session: aiohttp.ClientSession | None = None,
) -> dict[str, Any]:
    """Report an issue directly to Cevlon Hub Scrum (/api/scrum/issues/report)."""
    base_url = discover_cevlon_scrum_url(hass, config)
    if not base_url:
        return {"ok": False, "error": "scrum_hub_not_configured"}
    payload = {
        "title": str(title)[:200],
        "body": str(body),
        "repo": str(repo_full_name),
        "labels": [str(lb) for lb in (labels or []) if str(lb).strip()],
        "severity": str(severity or "error"),
        "dedup_key": str(dedup_key or ""),
        "affected_version": str(affected_version or ""),
        "internal_only": bool(internal_only),
        "source": "ha_sentinel",
    }
    client = _get_session(hass, session)
    try:
        async with client.post(
            f"{base_url}/api/scrum/issues/report",
            json=payload,
            headers=_auth_headers(config),
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            if resp.status >= 400:
                text = await resp.text()
                LOGGER.warning("Scrum Hub issue report HTTP %s: %s", resp.status, text[:200])
                return {"ok": False, "status": resp.status, "error": text[:200]}
            data = await resp.json()
            if isinstance(data, dict):
                key = str(data.get("issue_key") or data.get("key") or "")
                if key and not data.get("issue_url"):
                    data["issue_url"] = build_scrum_issue_url(base_url, key)
                data.setdefault("ok", True)
                return data
            return {"ok": True}
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as exc:
        LOGGER.warning("Failed reporting internal issue to Scrum Hub: %s", exc)
        return {"ok": False, "error": str(exc)}


async def async_forward_commits_to_scrum(
    hass: HomeAssistant,
    config: dict[str, Any],
    *,
    repo_full_name: str,
    commits: list[dict[str, Any]],
    branch: str,
    repo_version: str = "",
    session: aiohttp.ClientSession | None = None,
) -> bool:
    """Forward push commit metadata to Cevlon Hub (/api/scrum/events/commits)."""
    base_url = discover_cevlon_scrum_url(hass, config)
    if not base_url or not commits:
        return False
    client = _get_session(hass, session)
    try:
        async with client.post(
            f"{base_url}/api/scrum/events/commits",
            json={
                "repo": str(repo_full_name),
                "branch": str(branch),
                "version": str(repo_version),
                "commits": list(commits),
            },
            headers=_auth_headers(config),
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            return resp.status < 400
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        LOGGER.debug("Scrum commit forward failed (fail-open): %s", exc)
        return False


async def async_forward_release_to_scrum(
    hass: HomeAssistant,
    config: dict[str, Any],
    *,
    repo_full_name: str,
    version: str,
    channel: str = "",
    tag: str = "",
    release_url: str = "",
    prerelease: bool = False,
    session: aiohttp.ClientSession | None = None,
) -> bool:
    """Forward published release event to Cevlon Hub (/api/scrum/events/release)."""
    base_url = discover_cevlon_scrum_url(hass, config)
    if not base_url or not version:
        return False
    client = _get_session(hass, session)
    try:
        async with client.post(
            f"{base_url}/api/scrum/events/release",
            json={
                "repo": str(repo_full_name),
                "version": str(version),
                "channel": str(channel),
                "tag": str(tag),
                "release_url": str(release_url),
                "prerelease": bool(prerelease),
            },
            headers=_auth_headers(config),
            timeout=aiohttp.ClientTimeout(total=10),
        ) as resp:
            return resp.status < 400
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        LOGGER.debug("Scrum release forward failed (fail-open): %s", exc)
        return False
