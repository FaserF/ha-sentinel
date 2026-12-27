"""Action buttons for HA Sentinel (draft approval, scan, cooldown reset)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from homeassistant.components.button import ButtonEntity, ButtonEntityDescription
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import HaSentinelConfigEntry
from .const import DOMAIN
from .coordinator import HaSentinelCoordinator

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class ReporterButtonDescription(ButtonEntityDescription):
    """Describes an HA Sentinel action button."""

    press_fn: Callable[[HaSentinelCoordinator], Awaitable[None]]


async def _approve_latest(coord: HaSentinelCoordinator) -> None:
    """Approve and publish the most recent pending non-dry-run draft."""
    for draft in reversed(list(coord.pending_drafts.values())):
        if not draft.dry_run_only:
            await coord.async_approve_draft(draft.draft_id)
            return


async def _approve_all(coord: HaSentinelCoordinator) -> None:
    """Approve and publish all pending non-dry-run drafts."""
    for draft in list(coord.pending_drafts.values()):
        if not draft.dry_run_only:
            await coord.async_approve_draft(draft.draft_id)


async def _scan_now(coord: HaSentinelCoordinator) -> None:
    """Refresh discovery and poll Supervisor add-ons immediately."""
    await coord.async_request_refresh()


async def _clear_cooldowns(coord: HaSentinelCoordinator) -> None:
    """Clear all local deduplication cooldowns."""
    await coord.async_clear_cooldowns()


async def _backup_config_now(coord: HaSentinelCoordinator) -> None:
    """Push sanitized HA configuration backup to GitHub immediately."""
    await coord.config_backup.async_backup_config(reason="button")
    coord.async_set_updated_data(coord._build_snapshot())


async def _pull_config_now(coord: HaSentinelCoordinator) -> None:
    """Pull validated HA configuration from GitHub immediately."""
    await coord.config_backup.async_pull_config()
    coord.async_set_updated_data(coord._build_snapshot())


async def _evaluate_updates_now(coord: HaSentinelCoordinator) -> None:
    """Evaluate all pending update.* entities immediately."""
    await coord.update_manager.async_evaluate_all(execute=True)


async def _offload_backups_now(coord: HaSentinelCoordinator) -> None:
    """Sync local integration backups to Rclone immediately."""
    await coord.update_manager.async_offload_all_backups()


BUTTONS: tuple[ReporterButtonDescription, ...] = (
    ReporterButtonDescription(
        key="approve_latest_draft",
        translation_key="approve_latest_draft",
        icon="mdi:check-circle-outline",
        press_fn=_approve_latest,
    ),
    ReporterButtonDescription(
        key="approve_all_drafts",
        translation_key="approve_all_drafts",
        icon="mdi:check-all",
        press_fn=_approve_all,
    ),
    ReporterButtonDescription(
        key="scan_now",
        translation_key="scan_now",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:refresh",
        press_fn=_scan_now,
    ),
    ReporterButtonDescription(
        key="clear_cooldowns",
        translation_key="clear_cooldowns",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:broom",
        press_fn=_clear_cooldowns,
    ),
    ReporterButtonDescription(
        key="backup_config_now",
        translation_key="backup_config_now",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:cloud-upload",
        press_fn=_backup_config_now,
    ),
    ReporterButtonDescription(
        key="pull_config_now",
        translation_key="pull_config_now",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:cloud-download",
        press_fn=_pull_config_now,
    ),
    ReporterButtonDescription(
        key="evaluate_updates_now",
        translation_key="evaluate_updates_now",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:update",
        press_fn=_evaluate_updates_now,
    ),
    ReporterButtonDescription(
        key="offload_backups_now",
        translation_key="offload_backups_now",
        entity_category=EntityCategory.CONFIG,
        icon="mdi:cloud-sync",
        press_fn=_offload_backups_now,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HaSentinelConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up HA Sentinel buttons for a config entry."""
    coordinator = entry.runtime_data
    async_add_entities(HaSentinelButton(coordinator, entry, desc) for desc in BUTTONS)


class HaSentinelButton(CoordinatorEntity[HaSentinelCoordinator], ButtonEntity):
    """Action button for HA Sentinel."""

    entity_description: ReporterButtonDescription
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: HaSentinelConfigEntry,
        description: ReporterButtonDescription,
    ) -> None:
        """Initialize the button."""
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name="HA Sentinel",
            manufacturer="FaserF",
            model="Log Monitor & GitHub Reporter",
            entry_type=DeviceEntryType.SERVICE,
        )

    async def async_press(self) -> None:
        """Execute the button action."""
        await self.entity_description.press_fn(self.coordinator)
