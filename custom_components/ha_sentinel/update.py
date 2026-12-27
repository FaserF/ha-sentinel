"""Native self-update entity for this Home Assistant integration."""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .dependency_pr_entity import async_setup_dependency_pr_entities
from .self_update_base import async_setup_self_update


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the native self-update entity and dynamic dependency PR entities."""
    await async_setup_self_update(hass, entry, async_add_entities)
    await async_setup_dependency_pr_entities(hass, entry, async_add_entities)
