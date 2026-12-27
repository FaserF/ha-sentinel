"""Switch entities for HA Sentinel (Config Backup auto-pull toggle)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import HaSentinelConfigEntry
from .const import (
    CONF_BACKUP_PULL_MODE,
    CONF_UPDATE_MANAGER_ENABLED,
    DEFAULT_BACKUP_PULL_MODE,
    DOMAIN,
    INTEGRATION_NAME,
)
from .coordinator import HaSentinelCoordinator

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HaSentinelConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up HA Sentinel switch entities for a config entry."""
    coordinator = entry.runtime_data
    async_add_entities(
        [
            HaSentinelAutoPullSwitch(coordinator, entry),
            HaSentinelAutoUpdatesSwitch(coordinator, entry),
        ]
    )


class HaSentinelAutoPullSwitch(CoordinatorEntity[HaSentinelCoordinator], SwitchEntity):
    """Toggle automatic pulling of validated GitHub config updates into HA."""

    _attr_has_entity_name = True
    _attr_translation_key = "config_auto_pull"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:source-pull"

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: HaSentinelConfigEntry,
    ) -> None:
        super().__init__(coordinator)
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_config_auto_pull"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=INTEGRATION_NAME,
            manufacturer="FaserF",
            model="Guardian, Reporter & Security Analyzer",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def is_on(self) -> bool:
        """Return True when pull_mode is set to auto."""
        mode = str(
            self.coordinator.config.get(CONF_BACKUP_PULL_MODE)
            or DEFAULT_BACKUP_PULL_MODE
        )
        return mode == "auto"

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Enable automatic validated pull of remote GitHub commits."""
        new_opts = dict(self._entry.options)
        new_opts[CONF_BACKUP_PULL_MODE] = "auto"
        self.hass.config_entries.async_update_entry(self._entry, options=new_opts)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Switch remote config updates back to approval mode."""
        new_opts = dict(self._entry.options)
        new_opts[CONF_BACKUP_PULL_MODE] = "approval"
        self.hass.config_entries.async_update_entry(self._entry, options=new_opts)


class HaSentinelAutoUpdatesSwitch(CoordinatorEntity[HaSentinelCoordinator], SwitchEntity):
    """Toggle opt-in Autonomous Update Manager on or off."""

    _attr_has_entity_name = True
    _attr_translation_key = "auto_updates"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:update"

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: HaSentinelConfigEntry,
    ) -> None:
        super().__init__(coordinator)
        self._entry = entry
        self._attr_unique_id = f"{entry.entry_id}_auto_updates"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=INTEGRATION_NAME,
            manufacturer="FaserF",
            model="Guardian, Reporter & Security Analyzer",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def is_on(self) -> bool:
        return bool(self.coordinator.config.get(CONF_UPDATE_MANAGER_ENABLED, False))

    async def async_turn_on(self, **kwargs: Any) -> None:
        new_opts = dict(self._entry.options)
        new_opts[CONF_UPDATE_MANAGER_ENABLED] = True
        self.hass.config_entries.async_update_entry(self._entry, options=new_opts)

    async def async_turn_off(self, **kwargs: Any) -> None:
        new_opts = dict(self._entry.options)
        new_opts[CONF_UPDATE_MANAGER_ENABLED] = False
        self.hass.config_entries.async_update_entry(self._entry, options=new_opts)
