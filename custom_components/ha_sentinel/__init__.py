"""The HA Sentinel helper integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

from .backup import async_notify_backup_listeners
from .const import DOMAIN
from .coordinator import HaSentinelCoordinator
from .frontend import async_setup_frontend
from .llm_api import async_setup_llm_api
from .notifications import async_register_draft_action_handlers
from .services import async_register_services
from .ws_api import async_setup_ws_api

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.SWITCH,
]

type HaSentinelConfigEntry = ConfigEntry[HaSentinelCoordinator]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up global HA Sentinel services."""
    async_register_services(hass)
    async_register_draft_action_handlers(hass)
    async_setup_ws_api(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: HaSentinelConfigEntry) -> bool:
    """Set up HA Sentinel from a config entry."""
    coordinator = HaSentinelCoordinator(hass, entry)
    await coordinator.async_setup()

    entry.runtime_data = coordinator
    entry.async_on_unload(entry.add_update_listener(_async_reload_entry))
    show_sidebar = bool({**entry.data, **entry.options}.get("sidebar_panel", True))
    entry.async_on_unload(
        await async_setup_frontend(hass, show_in_sidebar=show_sidebar)
    )
    if (remove_llm := await async_setup_llm_api(hass, entry)) is not None:
        entry.async_on_unload(remove_llm)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    async_notify_backup_listeners(hass)
    entry.async_create_background_task(
        hass,
        coordinator.async_refresh(),
        f"{DOMAIN}_first_refresh_{entry.entry_id}",
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: HaSentinelConfigEntry) -> bool:
    """Unload HA Sentinel config entry and detach log handler."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    coordinator: HaSentinelCoordinator | None = getattr(entry, "runtime_data", None)
    if coordinator is not None:
        await coordinator.async_shutdown()
    async_notify_backup_listeners(hass)
    return unload_ok


async def _async_reload_entry(
    hass: HomeAssistant, entry: HaSentinelConfigEntry
) -> None:
    """Reload config entry when options are updated."""
    await hass.config_entries.async_reload(entry.entry_id)
