"""Minimal diagnostic & operational sensors for HA Sentinel."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import HaSentinelConfigEntry
from .const import (
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_REPO,
    CONF_DRY_RUN,
    CONF_OWNER_FILTER_MODE,
    DEFAULT_BACKUP_BRANCH,
    DEFAULT_DRY_RUN,
    DOMAIN,
    INTEGRATION_NAME,
    OWNER_FILTER_SELF,
)
from .coordinator import HaSentinelCoordinator

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class SentinelSensorDescription(SensorEntityDescription):
    """Describes an HA Sentinel status or diagnostic sensor."""

    value_fn: Callable[[HaSentinelCoordinator], int | str | None]
    attrs_fn: Callable[[HaSentinelCoordinator], dict[str, Any]] | None = None


def _monitored_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    data = coord.data or {}
    return {
        "integrations_enabled": data.get("integrations_enabled", 0),
        "integrations_total": data.get("integrations_total", 0),
        "addons_enabled": data.get("addons_enabled", 0),
        "addons_total": data.get("addons_total", 0),
        "dry_run": bool(coord.config.get(CONF_DRY_RUN, DEFAULT_DRY_RUN)),
        "owner_filter_mode": coord.config.get(
            CONF_OWNER_FILTER_MODE, OWNER_FILTER_SELF
        ),
        "active_profiles": coord.active_profiles,
        "auth_actor": coord.auth.get_actor_label(),
        "instance_id": coord.instance_id,
    }


def _drafts_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    return {
        "drafts": [
            {
                "draft_id": d.draft_id,
                "target": d.target_key,
                "repo": d.repo,
                "title": d.title,
                "severity": d.severity,
                "dry_run_only": d.dry_run_only,
            }
            for d in list(coord.pending_drafts.values())[:20]
        ]
    }


def _issues_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    return {
        "last_issue_url": coord.stats.last_issue_url,
        "comments_posted": coord.stats.comments_posted,
        "last_scan_at": coord.stats.last_scan_at,
    }


def _suppressed_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    return {
        "duplicates": coord.stats.duplicates_suppressed,
        "outdated": coord.stats.outdated_suppressed,
        "filtered_local": coord.stats.filtered_local,
        "rate_limited": coord.stats.rate_limited_suppressed,
    }


def _security_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    snoozed = set(getattr(coord.store, "snoozed_security_findings", {}).keys())
    active = [
        f for f in coord.security_analyzer.findings if f.finding_id not in snoozed
    ]
    return {
        "critical_or_high": sum(
            1 for f in active if f.severity in ("critical", "high")
        ),
        "snoozed_count": len(coord.security_analyzer.findings) - len(active),
        "last_scan_at": coord.stats.last_security_scan_at,
        "findings": [f.to_dict() for f in active[:25]],
    }


def _redact_backup_repo(raw: str) -> str:
    """Redact GitHub owner from backup repository identifier."""
    val = raw.strip()
    if not val:
        return ""
    if val.lower().startswith("https://github.com/"):
        val = val[19:].strip("/")
    if "/" in val:
        _, repo_name = val.rsplit("/", 1)
        return f"[REDACTED]/{repo_name}"
    return "[REDACTED]"


def _backup_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    bm = coord.config_backup
    raw_error = bm.last_error or ""
    safe_error = coord.redactor.redact(raw_error).text if raw_error else None
    return {
        "repo": _redact_backup_repo(str(coord.config.get(CONF_BACKUP_REPO) or "")),
        "branch": str(coord.config.get(CONF_BACKUP_BRANCH) or DEFAULT_BACKUP_BRANCH),
        "commit_sha": bm.last_backup_sha,
        "synced_sha": bm.last_synced_sha,
        "files_count": bm.last_backup_files,
        "last_error": safe_error,
        "rate_limit_reset_at": getattr(bm, "rate_limit_reset_at", None),
    }


def _retry_outbox_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    return coord.retry_outbox.sensor_attributes()


def _pending_updates_attrs(coord: HaSentinelCoordinator) -> dict[str, Any]:
    snap = coord.update_manager.snapshot()
    return {
        "enabled": snap["enabled"],
        "paused": snap["paused"],
        "dry_run": snap["dry_run"],
        "preset": snap["preset"],
        "next_window": snap["next_window"],
        "presence_guard_active": snap["presence_guard_active"],
        "approvals_needed": len(snap["pending_approvals"]),
        "quarantined_count": len(snap["quarantined"]),
        "pending_restart_domains": snap["pending_restart_domains"],
        "rclone_offload_enabled": snap["rclone"]["enabled"],
        "rclone_mode": snap["rclone"]["mode"],
        "candidates": [
            {
                "entity_id": c["entity_id"],
                "category": c["category"],
                "severity": c["severity"],
                "latest_version": c["latest_version"],
            }
            for c in snap["candidates"][:25]
        ],
    }


SENSORS: tuple[SentinelSensorDescription, ...] = (
    SentinelSensorDescription(
        key="monitored_targets",
        translation_key="monitored_targets",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda c: sum(1 for t in c.targets.values() if t.enabled),
        attrs_fn=_monitored_attrs,
    ),
    SentinelSensorDescription(
        key="pending_drafts",
        translation_key="pending_drafts",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda c: len(c.pending_drafts),
        attrs_fn=_drafts_attrs,
    ),
    SentinelSensorDescription(
        key="issues_created",
        translation_key="issues_created",
        state_class=SensorStateClass.TOTAL_INCREASING,
        value_fn=lambda c: c.stats.issues_created,
        attrs_fn=_issues_attrs,
    ),
    SentinelSensorDescription(
        key="duplicates_suppressed",
        translation_key="duplicates_suppressed",
        state_class=SensorStateClass.TOTAL_INCREASING,
        value_fn=lambda c: (
            c.stats.duplicates_suppressed
            + c.stats.outdated_suppressed
            + c.stats.filtered_local
            + c.stats.rate_limited_suppressed
        ),
        attrs_fn=_suppressed_attrs,
    ),
    SentinelSensorDescription(
        key="security_findings",
        translation_key="security_findings",
        entity_category=EntityCategory.DIAGNOSTIC,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda c: len(c.security_analyzer.findings),
        attrs_fn=_security_attrs,
    ),
    SentinelSensorDescription(
        key="instance_id",
        translation_key="instance_id",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda c: c.instance_id or "initializing",
    ),
    SentinelSensorDescription(
        key="leak_guard_blocks",
        translation_key="leak_guard_blocks",
        entity_category=EntityCategory.DIAGNOSTIC,
        state_class=SensorStateClass.TOTAL_INCREASING,
        value_fn=lambda c: c.stats.leak_guard_blocks,
    ),
    SentinelSensorDescription(
        key="github_api_remaining",
        translation_key="github_api_remaining",
        entity_category=EntityCategory.DIAGNOSTIC,
        state_class=SensorStateClass.MEASUREMENT,
        entity_registry_enabled_default=False,
        value_fn=lambda c: c.github.rate_limit_remaining,
    ),
    SentinelSensorDescription(
        key="last_config_backup",
        translation_key="last_config_backup",
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:backup-restore",
        value_fn=lambda c: c.config_backup.last_backup_at or "never",
        attrs_fn=_backup_attrs,
    ),
    SentinelSensorDescription(
        key="config_sync_status",
        translation_key="config_sync_status",
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:source-branch-sync",
        value_fn=lambda c: c.config_backup.sync_status,
        attrs_fn=_backup_attrs,
    ),
    SentinelSensorDescription(
        key="retry_queue_depth",
        translation_key="retry_queue_depth",
        entity_category=EntityCategory.DIAGNOSTIC,
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:tray-arrow-up",
        value_fn=lambda c: c.retry_outbox.pending_count,
        attrs_fn=_retry_outbox_attrs,
    ),
    SentinelSensorDescription(
        key="pending_updates",
        translation_key="pending_updates",
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:update",
        value_fn=lambda c: len(c.update_manager.last_candidates),
        attrs_fn=_pending_updates_attrs,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HaSentinelConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up HA Sentinel sensors for a config entry."""
    coordinator = entry.runtime_data
    async_add_entities(HaSentinelSensor(coordinator, entry, desc) for desc in SENSORS)


class HaSentinelSensor(CoordinatorEntity[HaSentinelCoordinator], SensorEntity):
    """Status or diagnostic sensor for HA Sentinel."""

    entity_description: SentinelSensorDescription
    _attr_has_entity_name = True
    _unrecorded_attributes = frozenset(
        {"repo", "branch", "commit_sha", "synced_sha", "drafts", "findings", "last_error"}
    )

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: HaSentinelConfigEntry,
        description: SentinelSensorDescription,
    ) -> None:
        """Initialize the sensor."""
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=INTEGRATION_NAME,
            manufacturer="FaserF",
            model="Guardian, Reporter & Security Analyzer",
            entry_type=DeviceEntryType.SERVICE,
        )

    @property
    def native_value(self) -> int | str | None:
        """Return current sensor value."""
        return self.entity_description.value_fn(self.coordinator)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return optional summary attributes."""
        if self.entity_description.attrs_fn is None:
            return None
        return self.entity_description.attrs_fn(self.coordinator)
