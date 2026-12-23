"""HACS-style remote catalog loader with ETag caching and local fallback."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp

from .const import CATALOG_RAW_BASE_URL, LOGGER, OFFICIAL_OWNER

_FALLBACK_DIR = Path(__file__).resolve().parent / "catalog_fallback"
_CATALOG_FILES = ("integrations.json", "addons.json", "analytics.json")
_DEFAULT_TTL = timedelta(hours=6)


@dataclass
class _CachedCatalog:
    """In-memory ETag cache entry for a catalog JSON file."""

    items: list[dict[str, Any]] = field(default_factory=list)
    etag: str | None = None
    fetched_at: datetime | None = None


class CatalogLoader:
    """Loads official integration, add-on, and analytics catalogs via ETag HTTP."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        *,
        base_url: str = CATALOG_RAW_BASE_URL,
        fallback_dir: Path | None = None,
        ttl: timedelta = _DEFAULT_TTL,
    ) -> None:
        """Initialize catalog loader with HA ClientSession and local fallback."""
        self._session = session
        self._base_url = base_url.rstrip("/")
        self._fallback_dir = fallback_dir or _FALLBACK_DIR
        self._ttl = ttl
        self._cache: dict[str, _CachedCatalog] = {
            name: _CachedCatalog() for name in _CATALOG_FILES
        }

    def _load_local_fallback(self, filename: str) -> list[dict[str, Any]]:
        """Read bundled JSON fallback catalog synchronously."""
        path = self._fallback_dir / filename
        if not path.is_file():
            return []
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            LOGGER.debug("Failed loading local fallback catalog %s: %s", filename, err)
            return []
        return _extract_items(raw)

    def load_local_fallbacks(self) -> None:
        """Populate catalog cache synchronously from bundled local JSON fallbacks."""
        now = datetime.now(UTC)
        for filename in _CATALOG_FILES:
            entry = self._cache.setdefault(filename, _CachedCatalog())
            if not entry.items:
                entry.items = self._load_local_fallback(filename)
                entry.fetched_at = now

    async def async_refresh(self, *, force: bool = False) -> None:
        """Refresh all catalog files from GitHub with ETag conditional requests."""
        for filename in _CATALOG_FILES:
            await self.async_get_catalog(filename, force=force)

    async def async_get_catalog(
        self, filename: str, *, force: bool = False
    ) -> list[dict[str, Any]]:
        """Fetch a catalog file with ETag caching and local fallback on error."""
        entry = self._cache.setdefault(filename, _CachedCatalog())
        now = datetime.now(UTC)
        if (
            not force
            and entry.fetched_at is not None
            and (now - entry.fetched_at) < self._ttl
            and entry.items
        ):
            return list(entry.items)

        url = f"{self._base_url}/{filename}"
        headers = {"User-Agent": "ha-sentinel", "Accept": "application/json"}
        if entry.etag:
            headers["If-None-Match"] = entry.etag

        try:
            async with self._session.get(
                url,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status == 304 and entry.items:
                    entry.fetched_at = now
                    return list(entry.items)
                if resp.status == 200:
                    payload = await resp.json(content_type=None)
                    entry.items = _extract_items(payload)
                    entry.etag = resp.headers.get("ETag")
                    entry.fetched_at = now
                    return list(entry.items)
                LOGGER.debug(
                    "Remote catalog %s returned HTTP %s", filename, resp.status
                )
        except Exception as err:
            LOGGER.debug("Remote catalog fetch failed for %s: %s", filename, err)

        if not entry.items:
            entry.items = await asyncio.to_thread(self._load_local_fallback, filename)
            entry.fetched_at = now
        return list(entry.items)

    @staticmethod
    def is_faserf_repo(owner: str | None) -> bool:
        """Return True if repo owner is FaserF (100% automatic official support)."""
        return bool(owner and owner.strip().lower() == OFFICIAL_OWNER.lower())

    def get_integrations(self) -> list[dict[str, Any]]:
        """Return currently loaded integration catalog items."""
        return list(self._cache["integrations.json"].items)

    def get_addons(self) -> list[dict[str, Any]]:
        """Return currently loaded add-on catalog items."""
        return list(self._cache["addons.json"].items)

    def get_analytics(self) -> list[dict[str, Any]]:
        """Return currently loaded analytics catalog items."""
        return list(self._cache["analytics.json"].items)

    def find_integration(
        self, domain: str | None = None, full_repo: str | None = None
    ) -> dict[str, Any] | None:
        """Look up an integration catalog entry by domain or owner/repo."""
        dom_low = (domain or "").strip().lower()
        repo_low = (full_repo or "").strip().lower()
        for item in self._cache["integrations.json"].items:
            if repo_low and str(item.get("repository", "")).strip().lower() == repo_low:
                return item
            if dom_low and str(item.get("domain", "")).strip().lower() == dom_low:
                return item
        return None

    def find_addon(self, full_repo: str | None) -> dict[str, Any] | None:
        """Look up an add-on catalog entry by owner/repo."""
        repo_low = (full_repo or "").strip().lower()
        if not repo_low:
            return None
        for item in self._cache["addons.json"].items:
            if str(item.get("repository", "")).strip().lower() == repo_low:
                return item
        return None

    def find_analytics(
        self, domain: str | None = None, full_repo: str | None = None
    ) -> dict[str, Any] | None:
        """Look up an analytics catalog entry by domain or owner/repo."""
        dom_low = (domain or "").strip().lower()
        repo_low = (full_repo or "").strip().lower()
        for item in self._cache["analytics.json"].items:
            if repo_low and str(item.get("repository", "")).strip().lower() == repo_low:
                return item
            if dom_low and str(item.get("domain", "")).strip().lower() == dom_low:
                return item
        return None

    def is_official_repo(
        self,
        owner: str | None,
        repo: str | None,
        *,
        domain: str | None = None,
        kind: str = "integration",
    ) -> bool:
        """Return True if repo is FaserF/* or listed in the official catalog."""
        if self.is_faserf_repo(owner):
            return True
        full_repo = f"{owner}/{repo}" if owner and repo else None
        if kind == "addon":
            return self.find_addon(full_repo) is not None
        return self.find_integration(domain=domain, full_repo=full_repo) is not None


def _extract_items(raw: Any) -> list[dict[str, Any]]:
    """Extract normalized list of catalog records from JSON payload."""
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    if isinstance(raw, dict):
        items = raw.get("items") or raw.get("entries") or raw.get("repositories") or []
        if isinstance(items, list):
            return [item for item in items if isinstance(item, dict)]
    return []
