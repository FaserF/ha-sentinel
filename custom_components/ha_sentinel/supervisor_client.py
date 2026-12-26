"""Bounded-timeout Supervisor client helpers with failure backoff and clear error formatting."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from typing import Any

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.core import HomeAssistant
from homeassistant.helpers.hassio import is_hassio

from .const import DOMAIN, LOGGER

SUPERVISOR_TIMEOUT_SECONDS = 8.0
SUPERVISOR_BACKOFF_SECONDS = 180.0
_BACKOFF_KEY = f"{DOMAIN}_supervisor_backoff_until"


def format_exception(err: BaseException) -> str:
    """Return a non-empty, human-readable exception summary."""
    msg = str(err).strip()
    name = type(err).__name__
    if msg:
        return f"{name}: {msg}" if name not in msg else msg
    return name


def _is_backed_off(hass: HomeAssistant) -> bool:
    data = getattr(hass, "data", None)
    if not isinstance(data, dict):
        return False
    until = float(data.get(_BACKOFF_KEY, 0.0) or 0.0)
    return time.monotonic() < until


def _set_backoff(hass: HomeAssistant, seconds: float) -> None:
    data = getattr(hass, "data", None)
    if isinstance(data, dict):
        data[_BACKOFF_KEY] = time.monotonic() + max(0.0, seconds)


def reset_supervisor_backoff(hass: HomeAssistant) -> None:
    """Clear any active Supervisor query backoff (e.g. on manual scan)."""
    data = getattr(hass, "data", None)
    if isinstance(data, dict):
        data.pop(_BACKOFF_KEY, None)


async def async_list_addons_and_repos(
    hass: HomeAssistant,
    *,
    timeout: float = SUPERVISOR_TIMEOUT_SECONDS,
    backoff_seconds: float = SUPERVISOR_BACKOFF_SECONDS,
    is_hassio_fn: Callable[[HomeAssistant], bool] = is_hassio,
    get_supervisor_fn: Callable[[HomeAssistant], Any] = get_supervisor_client,
) -> tuple[list[Any], list[Any]] | None:
    """Query Supervisor store repositories and add-ons with bounded timeout and backoff."""
    if not is_hassio_fn(hass):
        return None
    if _is_backed_off(hass):
        LOGGER.debug("Skipping Supervisor add-on/repo query during timeout backoff")
        return None
    supervisor = get_supervisor_fn(hass)
    if supervisor is None:
        LOGGER.debug("Supervisor client unavailable despite is_hassio=True")
        return None
    try:
        async with asyncio.timeout(timeout):
            repositories = await supervisor.store.repositories_list()
            addons = await supervisor.addons.list()
        reset_supervisor_backoff(hass)
        return list(repositories), list(addons)
    except Exception as err:
        _set_backoff(hass, backoff_seconds)
        LOGGER.warning(
            "Failed to query Supervisor add-ons/repositories (%s); backing off %ds",
            format_exception(err),
            int(backoff_seconds),
        )
        return None


async def async_list_addons(
    hass: HomeAssistant,
    *,
    timeout: float = SUPERVISOR_TIMEOUT_SECONDS,
    backoff_seconds: float = SUPERVISOR_BACKOFF_SECONDS,
    is_hassio_fn: Callable[[HomeAssistant], bool] = is_hassio,
    get_supervisor_fn: Callable[[HomeAssistant], Any] = get_supervisor_client,
) -> list[Any] | None:
    """Query Supervisor add-ons with bounded timeout and backoff."""
    if not is_hassio_fn(hass):
        return None
    if _is_backed_off(hass):
        LOGGER.debug("Skipping Supervisor add-on list during timeout backoff")
        return None
    supervisor = get_supervisor_fn(hass)
    if supervisor is None:
        return None
    try:
        async with asyncio.timeout(timeout):
            addons = await supervisor.addons.list()
        reset_supervisor_backoff(hass)
        return list(addons)
    except Exception as err:
        _set_backoff(hass, backoff_seconds)
        LOGGER.debug(
            "Failed fetching Supervisor add-on list (%s); backing off %ds",
            format_exception(err),
            int(backoff_seconds),
        )
        return None


async def async_get_addon_info(
    supervisor: Any,
    slug: str,
    *,
    timeout: float = SUPERVISOR_TIMEOUT_SECONDS,
) -> Any:
    """Fetch Supervisor add-on info with a bounded timeout."""
    async with asyncio.timeout(timeout):
        return await supervisor.addons.addon_info(slug)
