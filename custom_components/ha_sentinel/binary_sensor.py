"""Binary sensor exposing dynamic security advisory alert state for HA Sentinel."""

from __future__ import annotations

from typing import Any

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import HaSentinelConfigEntry
from .const import DOMAIN, INTEGRATION_NAME
from .coordinator import HaSentinelCoordinator

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HaSentinelConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up HA Sentinel security advisory binary sensor."""
    async_add_entities([HaSentinelSecurityAlertSensor(entry.runtime_data, entry)])


class HaSentinelSecurityAlertSensor(
    CoordinatorEntity[HaSentinelCoordinator], BinarySensorEntity
):
    """Indicates whether critical or high custom integration security advisories exist."""

    _attr_has_entity_name = True
    _attr_translation_key = "security_advisory_alert"
    _attr_device_class = BinarySensorDeviceClass.PROBLEM
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: HaSentinelConfigEntry,
    ) -> None:
        """Initialize the security alert binary sensor."""
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_security_advisory_alert"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=INTEGRATION_NAME,
            manufacturer="FaserF",
            model="Guardian, Reporter & Security Analyzer",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def is_on(self) -> bool:
        """Return True if any non-snoozed critical or high security findings are present."""
        snoozed = set(
            getattr(self.coordinator.store, "snoozed_security_findings", {}).keys()
        )
        return any(
            f.severity in ("critical", "high") and f.finding_id not in snoozed
            for f in self.coordinator.security_analyzer.findings
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Expose summary of active critical/high advisories."""
        snoozed = set(
            getattr(self.coordinator.store, "snoozed_security_findings", {}).keys()
        )
        all_severe = [
            f
            for f in self.coordinator.security_analyzer.findings
            if f.severity in ("critical", "high")
        ]
        severe = [f.to_dict() for f in all_severe if f.finding_id not in snoozed]
        return {
            "critical_or_high_count": len(severe),
            "snoozed_count": len(all_severe) - len(severe),
            "advisories": severe[:20],
            "last_scan_at": self.coordinator.stats.last_security_scan_at,
        }
