"""Options flow schema builders for HA Sentinel Update Manager & Rclone Backup Synergy."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .const import (
    CONF_DEP_PRS_ENABLED,
    CONF_DEP_PRS_MERGE_METHOD,
    CONF_DEP_PRS_POLL_HOURS,
    CONF_DEP_PRS_REPOS,
    CONF_RCLONE_CONFIG_ENTRY_ID,
    CONF_RCLONE_LOCAL_KEEP_COUNT,
    CONF_RCLONE_MIRROR_HA_CONFIG,
    CONF_RCLONE_OFFLOAD_ENABLED,
    CONF_RCLONE_OFFLOAD_MODE,
    CONF_RCLONE_PRE_UPDATE_HA_BACKUP,
    CONF_RCLONE_REMOTE_RETENTION_DAYS,
    CONF_RCLONE_REMOTE_SUBPATH,
    CONF_UPDATE_AUTO_RESTART,
    CONF_UPDATE_MANAGER_DRY_RUN,
    CONF_UPDATE_MANAGER_ENABLED,
    CONF_UPDATE_MANAGER_PRESET,
    CONF_UPDATE_NIGHTLY_END,
    CONF_UPDATE_NIGHTLY_START,
    CONF_UPDATE_NOTIFY_SERVICES,
    CONF_UPDATE_NOTIFY_VERBOSITY,
    CONF_UPDATE_PRESENCE_GUARD_ENTITY,
    CONF_UPDATE_SOAK_MAJOR_HOURS,
    CONF_UPDATE_SOAK_MINOR_HOURS,
    CONF_UPDATE_SOAK_PATCH_HOURS,
    CONF_UPDATE_WEEKEND_END,
    CONF_UPDATE_WEEKEND_START,
    DEFAULT_DEP_PRS_ENABLED,
    DEFAULT_DEP_PRS_MERGE_METHOD,
    DEFAULT_DEP_PRS_POLL_HOURS,
    DEFAULT_RCLONE_LOCAL_KEEP_COUNT,
    DEFAULT_RCLONE_OFFLOAD_MODE,
    DEFAULT_RCLONE_REMOTE_RETENTION_DAYS,
    DEFAULT_RCLONE_REMOTE_SUBPATH,
    DEFAULT_UPDATE_MANAGER_PRESET,
    DEFAULT_UPDATE_NOTIFY_VERBOSITY,
)


def build_update_manager_schema(cfg: dict[str, Any]) -> vol.Schema:
    """Return voluptuous schema for Autonomous Update Manager options."""
    notify_raw = cfg.get(CONF_UPDATE_NOTIFY_SERVICES) or []
    notify_str = "\n".join(notify_raw) if isinstance(notify_raw, list) else str(notify_raw)
    return vol.Schema(
        {
            vol.Optional(
                CONF_UPDATE_MANAGER_ENABLED,
                default=bool(cfg.get(CONF_UPDATE_MANAGER_ENABLED, False)),
            ): bool,
            vol.Optional(
                CONF_UPDATE_MANAGER_PRESET,
                default=str(cfg.get(CONF_UPDATE_MANAGER_PRESET) or DEFAULT_UPDATE_MANAGER_PRESET),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value="smart_autonomous", label="Smart Autonomous"),
                        SelectOptionDict(value="full_autonomous", label="Full Autonomous"),
                        SelectOptionDict(value="approval_first", label="Approval First"),
                        SelectOptionDict(value="dry_run_shadow", label="Dry-Run / Shadow"),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(
                CONF_UPDATE_MANAGER_DRY_RUN,
                default=bool(cfg.get(CONF_UPDATE_MANAGER_DRY_RUN, False)),
            ): bool,
            vol.Optional(
                CONF_UPDATE_NOTIFY_SERVICES,
                default=notify_str,
            ): TextSelector(TextSelectorConfig(multiline=True)),
            vol.Optional(
                CONF_UPDATE_NOTIFY_VERBOSITY,
                default=str(cfg.get(CONF_UPDATE_NOTIFY_VERBOSITY) or DEFAULT_UPDATE_NOTIFY_VERBOSITY),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value="balanced", label="Balanced"),
                        SelectOptionDict(value="all", label="All Events"),
                        SelectOptionDict(value="errors_only", label="Approvals & Errors Only"),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(
                CONF_UPDATE_NIGHTLY_START,
                default=str(cfg.get(CONF_UPDATE_NIGHTLY_START) or "02:30"),
            ): str,
            vol.Optional(
                CONF_UPDATE_NIGHTLY_END,
                default=str(cfg.get(CONF_UPDATE_NIGHTLY_END) or "05:00"),
            ): str,
            vol.Optional(
                CONF_UPDATE_WEEKEND_START,
                default=str(cfg.get(CONF_UPDATE_WEEKEND_START) or "03:00"),
            ): str,
            vol.Optional(
                CONF_UPDATE_WEEKEND_END,
                default=str(cfg.get(CONF_UPDATE_WEEKEND_END) or "06:00"),
            ): str,
            vol.Optional(
                CONF_UPDATE_SOAK_PATCH_HOURS,
                default=int(cfg.get(CONF_UPDATE_SOAK_PATCH_HOURS, 24)),
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=336)),
            vol.Optional(
                CONF_UPDATE_SOAK_MINOR_HOURS,
                default=int(cfg.get(CONF_UPDATE_SOAK_MINOR_HOURS, 24)),
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=336)),
            vol.Optional(
                CONF_UPDATE_SOAK_MAJOR_HOURS,
                default=int(cfg.get(CONF_UPDATE_SOAK_MAJOR_HOURS, 72)),
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=720)),
            vol.Optional(
                CONF_UPDATE_PRESENCE_GUARD_ENTITY,
                default=str(cfg.get(CONF_UPDATE_PRESENCE_GUARD_ENTITY) or ""),
            ): TextSelector(TextSelectorConfig(type=TextSelectorType.TEXT)),
            vol.Optional(
                CONF_UPDATE_AUTO_RESTART,
                default=bool(cfg.get(CONF_UPDATE_AUTO_RESTART, True)),
            ): bool,
        }
    )


def apply_update_manager_options(
    existing_options: dict[str, Any], user_input: dict[str, Any], split_fn: Any
) -> dict[str, Any]:
    """Merge validated Update Manager form input into entry options."""
    updated = dict(existing_options)
    updated.update(
        {
            CONF_UPDATE_MANAGER_ENABLED: bool(user_input.get(CONF_UPDATE_MANAGER_ENABLED, False)),
            CONF_UPDATE_MANAGER_PRESET: str(user_input.get(CONF_UPDATE_MANAGER_PRESET) or DEFAULT_UPDATE_MANAGER_PRESET),
            CONF_UPDATE_MANAGER_DRY_RUN: bool(user_input.get(CONF_UPDATE_MANAGER_DRY_RUN, False)),
            CONF_UPDATE_NOTIFY_SERVICES: split_fn(user_input.get(CONF_UPDATE_NOTIFY_SERVICES)),
            CONF_UPDATE_NOTIFY_VERBOSITY: str(user_input.get(CONF_UPDATE_NOTIFY_VERBOSITY) or DEFAULT_UPDATE_NOTIFY_VERBOSITY),
            CONF_UPDATE_NIGHTLY_START: str(user_input.get(CONF_UPDATE_NIGHTLY_START) or "02:30").strip(),
            CONF_UPDATE_NIGHTLY_END: str(user_input.get(CONF_UPDATE_NIGHTLY_END) or "05:00").strip(),
            CONF_UPDATE_WEEKEND_START: str(user_input.get(CONF_UPDATE_WEEKEND_START) or "03:00").strip(),
            CONF_UPDATE_WEEKEND_END: str(user_input.get(CONF_UPDATE_WEEKEND_END) or "06:00").strip(),
            CONF_UPDATE_SOAK_PATCH_HOURS: int(user_input.get(CONF_UPDATE_SOAK_PATCH_HOURS, 24)),
            CONF_UPDATE_SOAK_MINOR_HOURS: int(user_input.get(CONF_UPDATE_SOAK_MINOR_HOURS, 24)),
            CONF_UPDATE_SOAK_MAJOR_HOURS: int(user_input.get(CONF_UPDATE_SOAK_MAJOR_HOURS, 72)),
            CONF_UPDATE_PRESENCE_GUARD_ENTITY: str(user_input.get(CONF_UPDATE_PRESENCE_GUARD_ENTITY) or "").strip(),
            CONF_UPDATE_AUTO_RESTART: bool(user_input.get(CONF_UPDATE_AUTO_RESTART, True)),
        }
    )
    return updated


def build_rclone_backups_schema(hass: Any, cfg: dict[str, Any]) -> vol.Schema:
    """Return voluptuous schema for opt-in ha-rclone-backup synergy."""
    rclone_opts = [SelectOptionDict(value="", label="Auto (first loaded entry)")]
    for entry in hass.config_entries.async_entries("rclone_backup"):
        rclone_opts.append(SelectOptionDict(value=entry.entry_id, label=entry.title))
    return vol.Schema(
        {
            vol.Optional(
                CONF_RCLONE_OFFLOAD_ENABLED,
                default=bool(cfg.get(CONF_RCLONE_OFFLOAD_ENABLED, False)),
            ): bool,
            vol.Optional(
                CONF_RCLONE_CONFIG_ENTRY_ID,
                default=str(cfg.get(CONF_RCLONE_CONFIG_ENTRY_ID) or ""),
            ): SelectSelector(
                SelectSelectorConfig(options=rclone_opts, mode=SelectSelectorMode.DROPDOWN)
            ),
            vol.Optional(
                CONF_RCLONE_REMOTE_SUBPATH,
                default=str(cfg.get(CONF_RCLONE_REMOTE_SUBPATH) or DEFAULT_RCLONE_REMOTE_SUBPATH),
            ): str,
            vol.Optional(
                CONF_RCLONE_OFFLOAD_MODE,
                default=str(cfg.get(CONF_RCLONE_OFFLOAD_MODE) or DEFAULT_RCLONE_OFFLOAD_MODE),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value="smart_offload", label="Smart Offload (Keep Latest N Local)"),
                        SelectOptionDict(value="mirror", label="Mirror (Keep All Local & Remote)"),
                        SelectOptionDict(value="full_offload", label="Full Offload (Delete Local After Upload)"),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(
                CONF_RCLONE_LOCAL_KEEP_COUNT,
                default=int(cfg.get(CONF_RCLONE_LOCAL_KEEP_COUNT, DEFAULT_RCLONE_LOCAL_KEEP_COUNT)),
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=50)),
            vol.Optional(
                CONF_RCLONE_REMOTE_RETENTION_DAYS,
                default=int(cfg.get(CONF_RCLONE_REMOTE_RETENTION_DAYS, DEFAULT_RCLONE_REMOTE_RETENTION_DAYS)),
            ): vol.All(vol.Coerce(int), vol.Range(min=0, max=3650)),
            vol.Optional(
                CONF_RCLONE_MIRROR_HA_CONFIG,
                default=bool(cfg.get(CONF_RCLONE_MIRROR_HA_CONFIG, True)),
            ): bool,
            vol.Optional(
                CONF_RCLONE_PRE_UPDATE_HA_BACKUP,
                default=bool(cfg.get(CONF_RCLONE_PRE_UPDATE_HA_BACKUP, True)),
            ): bool,
        }
    )


def apply_rclone_backups_options(
    existing_options: dict[str, Any], user_input: dict[str, Any]
) -> dict[str, Any]:
    """Merge Rclone backup offload form input into entry options."""
    updated = dict(existing_options)
    updated.update(
        {
            CONF_RCLONE_OFFLOAD_ENABLED: bool(user_input.get(CONF_RCLONE_OFFLOAD_ENABLED, False)),
            CONF_RCLONE_CONFIG_ENTRY_ID: str(user_input.get(CONF_RCLONE_CONFIG_ENTRY_ID) or "").strip(),
            CONF_RCLONE_REMOTE_SUBPATH: str(user_input.get(CONF_RCLONE_REMOTE_SUBPATH) or DEFAULT_RCLONE_REMOTE_SUBPATH).strip(),
            CONF_RCLONE_OFFLOAD_MODE: str(user_input.get(CONF_RCLONE_OFFLOAD_MODE) or DEFAULT_RCLONE_OFFLOAD_MODE),
            CONF_RCLONE_LOCAL_KEEP_COUNT: int(user_input.get(CONF_RCLONE_LOCAL_KEEP_COUNT, DEFAULT_RCLONE_LOCAL_KEEP_COUNT)),
            CONF_RCLONE_REMOTE_RETENTION_DAYS: int(user_input.get(CONF_RCLONE_REMOTE_RETENTION_DAYS, DEFAULT_RCLONE_REMOTE_RETENTION_DAYS)),
            CONF_RCLONE_MIRROR_HA_CONFIG: bool(user_input.get(CONF_RCLONE_MIRROR_HA_CONFIG, True)),
            CONF_RCLONE_PRE_UPDATE_HA_BACKUP: bool(user_input.get(CONF_RCLONE_PRE_UPDATE_HA_BACKUP, True)),
        }
    )
    return updated


def build_dependency_prs_schema(cfg: dict[str, Any]) -> vol.Schema:
    """Return voluptuous schema for opt-in GitHub Dependency PR update entities."""
    repos_raw = cfg.get(CONF_DEP_PRS_REPOS) or []
    repos_str = "\n".join(repos_raw) if isinstance(repos_raw, list) else str(repos_raw)
    return vol.Schema(
        {
            vol.Optional(
                CONF_DEP_PRS_ENABLED,
                default=bool(cfg.get(CONF_DEP_PRS_ENABLED, DEFAULT_DEP_PRS_ENABLED)),
            ): bool,
            vol.Optional(
                CONF_DEP_PRS_REPOS,
                default=repos_str,
            ): TextSelector(TextSelectorConfig(multiline=True)),
            vol.Optional(
                CONF_DEP_PRS_POLL_HOURS,
                default=int(cfg.get(CONF_DEP_PRS_POLL_HOURS, DEFAULT_DEP_PRS_POLL_HOURS)),
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=168)),
            vol.Optional(
                CONF_DEP_PRS_MERGE_METHOD,
                default=str(cfg.get(CONF_DEP_PRS_MERGE_METHOD) or DEFAULT_DEP_PRS_MERGE_METHOD),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value="squash", label="Squash and merge"),
                        SelectOptionDict(value="merge", label="Create a merge commit"),
                        SelectOptionDict(value="rebase", label="Rebase and merge"),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
        }
    )


def apply_dependency_prs_options(
    existing_options: dict[str, Any], user_input: dict[str, Any], split_fn: Any
) -> dict[str, Any]:
    """Merge validated Dependency PR options into entry options."""
    updated = dict(existing_options)
    method = str(user_input.get(CONF_DEP_PRS_MERGE_METHOD) or DEFAULT_DEP_PRS_MERGE_METHOD).strip().lower()
    if method not in ("squash", "merge", "rebase"):
        method = DEFAULT_DEP_PRS_MERGE_METHOD
    updated.update(
        {
            CONF_DEP_PRS_ENABLED: bool(user_input.get(CONF_DEP_PRS_ENABLED, DEFAULT_DEP_PRS_ENABLED)),
            CONF_DEP_PRS_REPOS: split_fn(user_input.get(CONF_DEP_PRS_REPOS)),
            CONF_DEP_PRS_POLL_HOURS: max(1, min(168, int(user_input.get(CONF_DEP_PRS_POLL_HOURS, DEFAULT_DEP_PRS_POLL_HOURS)))),
            CONF_DEP_PRS_MERGE_METHOD: method,
        }
    )
    return updated
