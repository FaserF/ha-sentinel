"""The HA Sentinel helper integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.typing import ConfigType

from .backup import async_notify_backup_listeners
from .const import DOMAIN, SENTINEL_GITHUB_PROVIDER_KEY, SENTINEL_WEBHOOK_MANAGER_KEY
from .coordinator import HaSentinelCoordinator
from .frontend import async_setup_frontend
from .github_proxy import HaSentinelGitHubProvider, HaSentinelGitHubProxyView
from .github_webhook import HaSentinelGitHubWebhookManager
from .llm_api import async_setup_llm_api
from .notifications import async_register_draft_action_handlers
from .pii_migration import async_sanitize_entry_and_registry
from .services import async_register_services
from .ws_api import async_setup_ws_api

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)
_PROXY_VIEW_KEY = f"{DOMAIN}_github_proxy_view_registered"
PLATFORMS: list[Platform] = [
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.SWITCH,
    Platform.UPDATE,
]

type HaSentinelConfigEntry = ConfigEntry[HaSentinelCoordinator]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up global HA Sentinel services."""
    async_register_services(hass)
    async_register_draft_action_handlers(hass)
    async_setup_ws_api(hass)
    if getattr(hass, "http", None) is not None and not hass.data.get(_PROXY_VIEW_KEY):
        hass.http.register_view(HaSentinelGitHubProxyView())
        hass.data[_PROXY_VIEW_KEY] = True
    return True


async def async_setup_entry(hass: HomeAssistant, entry: HaSentinelConfigEntry) -> bool:
    """Set up HA Sentinel from a config entry."""
    await async_sanitize_entry_and_registry(hass, entry, "HA Sentinel")
    coordinator = HaSentinelCoordinator(hass, entry)
    await coordinator.async_setup()

    entry.runtime_data = coordinator
    hass.data[SENTINEL_GITHUB_PROVIDER_KEY] = HaSentinelGitHubProvider(coordinator)
    webhook_mgr = HaSentinelGitHubWebhookManager(hass, coordinator)
    webhook_mgr.register()
    hass.data[SENTINEL_WEBHOOK_MANAGER_KEY] = webhook_mgr
    entry.async_on_unload(webhook_mgr.unregister)
    show_sidebar = bool({**entry.data, **entry.options}.get("sidebar_panel", True))
    entry.async_on_unload(
        await async_setup_frontend(hass, show_in_sidebar=show_sidebar)
    )
    if (remove_llm := await async_setup_llm_api(hass, entry)) is not None:
        entry.async_on_unload(remove_llm)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    async_notify_backup_listeners(hass)
    if hass.is_running:
        entry.async_create_background_task(
            hass,
            coordinator.async_refresh(),
            f"{DOMAIN}_first_refresh_{entry.entry_id}",
            eager_start=False,
        )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: HaSentinelConfigEntry) -> bool:
    """Unload HA Sentinel config entry and detach log handler."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    coordinator: HaSentinelCoordinator | None = getattr(entry, "runtime_data", None)
    provider = hass.data.get(SENTINEL_GITHUB_PROVIDER_KEY)
    if (
        coordinator is not None
        and provider is not None
        and getattr(provider, "coordinator", None) is coordinator
    ):
        hass.data.pop(SENTINEL_GITHUB_PROVIDER_KEY, None)
    webhook_mgr = hass.data.get(SENTINEL_WEBHOOK_MANAGER_KEY)
    if webhook_mgr is not None:
        webhook_mgr.unregister()
        hass.data.pop(SENTINEL_WEBHOOK_MANAGER_KEY, None)
    if coordinator is not None:
        await coordinator.async_shutdown()
    async_notify_backup_listeners(hass)
    return unload_ok
