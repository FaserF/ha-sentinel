"""Dynamic Home Assistant UpdateEntity platform for open GitHub dependency PRs."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from homeassistant.components.update import UpdateEntity, UpdateEntityFeature
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import DEP_PR_MANAGED_SOURCE, DOMAIN, INTEGRATION_NAME, LOGGER
from .dependency_prs import DependencyPR

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator


class HaSentinelDependencyPRUpdateEntity(UpdateEntity):
    """Represents a single open dependency PR as a native HA update entity."""

    _attr_has_entity_name = True
    _attr_should_poll = False
    _attr_icon = "mdi:source-pull"

    def __init__(
        self,
        coordinator: HaSentinelCoordinator,
        entry: ConfigEntry,
        pr: DependencyPR,
    ) -> None:
        self._coord = coordinator
        self._entry = entry
        self._pr = pr
        self._attr_unique_id = f"{entry.entry_id}_{pr.slug}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=INTEGRATION_NAME,
            manufacturer="FaserF",
            model="Guardian, Reporter & Security Analyzer",
            entry_type=DeviceEntryType.SERVICE,
        )
        self._apply_pr(pr)

    def _apply_pr(self, pr: DependencyPR) -> None:
        self._pr = pr
        repo_short = pr.repo.split("/", 1)[-1]
        title_short = pr.title[:70].strip()
        self._attr_name = f"{repo_short} PR #{pr.number}: {title_short}"
        self._attr_installed_version = pr.installed_version
        self._attr_latest_version = pr.latest_version or f"#{pr.number}"
        self._attr_release_url = pr.url or None
        self._attr_release_summary = (
            f"CI: {pr.ci_status} · mergeable: {pr.mergeable_state}"
            + (" (draft)" if pr.draft else "")
        )
        features = UpdateEntityFeature.RELEASE_NOTES
        if pr.can_merge:
            features |= UpdateEntityFeature.INSTALL
        self._attr_supported_features = features

    def update_from_pr(self, pr: DependencyPR) -> None:
        """Refresh entity state from an updated DependencyPR snapshot."""
        self._apply_pr(pr)
        if self.hass is not None:
            self.async_write_ha_state()

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Expose PR metadata, CI/mergeability state, and Update Manager exclusion tag."""
        pr = self._pr
        return {
            "managed_source": DEP_PR_MANAGED_SOURCE,
            "dependency_pr": True,
            "repo": pr.repo,
            "pr_number": pr.number,
            "pr_title": pr.title,
            "author": pr.author,
            "head_ref": pr.head_ref,
            "base_ref": pr.base_ref,
            "labels": list(pr.labels),
            "draft": pr.draft,
            "mergeable": pr.mergeable,
            "mergeable_state": pr.mergeable_state,
            "ci_status": pr.ci_status,
            "can_merge": pr.can_merge,
            "merge_method": self._coord.dependency_prs.merge_method,
            "updatable_via_ha": pr.can_merge,
        }

    async def async_release_notes(self) -> str | None:
        """Render markdown details for the open dependency PR."""
        pr = self._pr
        lines = [
            f"### {pr.repo} PR #{pr.number}: {pr.title}",
            "",
            f"- **Author:** `{pr.author}`",
            f"- **Branch:** `{pr.head_ref}` → `{pr.base_ref}`",
            f"- **CI status:** `{pr.ci_status}`",
            f"- **Mergeable:** `{pr.mergeable}` (`{pr.mergeable_state}`)",
            f"- **Merge method:** `{self._coord.dependency_prs.merge_method}`",
        ]
        if pr.url:
            lines.append(f"- **Link:** [Open on GitHub]({pr.url})")
        if pr.body:
            lines.extend(["", "---", "", pr.body.strip()[:1200]])
        return "\n".join(lines)

    async def async_install(
        self, version: str | None, backup: bool, **kwargs: Any
    ) -> None:
        """Merge the dependency PR via GitHub API if mergeable and CI is clean."""
        pr = self._pr
        try:
            await self._coord.dependency_prs.async_merge_pr(pr.repo, pr.number)
        except Exception as err:
            raise HomeAssistantError(
                f"Failed to merge {pr.repo} PR #{pr.number}: {err}"
            ) from err


async def async_setup_dependency_pr_entities(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Attach dynamic add/remove syncing for dependency PR update entities."""
    coord: HaSentinelCoordinator | None = getattr(entry, "runtime_data", None)
    if coord is None or getattr(coord, "dependency_prs", None) is None:
        return

    active: dict[str, HaSentinelDependencyPRUpdateEntity] = {}
    prefix = f"{entry.entry_id}_dep_pr_"

    @callback
    def _sync_entities() -> None:
        current = coord.dependency_prs.open_prs
        to_add: list[HaSentinelDependencyPRUpdateEntity] = []
        for key, pr in current.items():
            existing = active.get(key)
            if existing is not None:
                existing.update_from_pr(pr)
            else:
                ent = HaSentinelDependencyPRUpdateEntity(coord, entry, pr)
                active[key] = ent
                to_add.append(ent)

        if to_add:
            async_add_entities(to_add)

        ent_reg = er.async_get(hass)
        for key in list(active):
            if key not in current:
                ent = active.pop(key)
                if ent.entity_id:
                    ent_reg.async_remove(ent.entity_id)
                hass.async_create_task(ent.async_remove())

        # Clean up orphaned registry entries from prior runs when PRs closed offline
        valid_uids = {f"{entry.entry_id}_{pr.slug}" for pr in current.values()}
        for reg_entry in er.async_entries_for_config_entry(ent_reg, entry.entry_id):
            if (
                reg_entry.domain == "update"
                and reg_entry.unique_id.startswith(prefix)
                and reg_entry.unique_id not in valid_uids
            ):
                LOGGER.debug("Removing stale dependency PR entity %s", reg_entry.entity_id)
                ent_reg.async_remove(reg_entry.entity_id)

    unsub = coord.dependency_prs.register_sync_callback(_sync_entities)
    entry.async_on_unload(unsub)
    _sync_entities()
