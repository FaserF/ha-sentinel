"""Extracted methods (part 2) for HaSentinelOptionsFlow."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from homeassistant.config_entries import ConfigFlowResult

from .config_backup_flow import apply_config_backup_options, build_config_backup_schema
from .const import (
    CONF_ADDON_POLL_MINUTES,
    CONF_ALLOW_DEV_EDGE,
    CONF_ANALYTICS_COOLDOWN_DAYS,
    CONF_COMMENT_ON_NEWER_VERSION,
    CONF_COOLDOWN_HOURS,
    CONF_DIAGNOSTIC_REPORTING,
    CONF_DRAFT_NOTIFICATION_MODE,
    CONF_DRAFT_NOTIFY_SERVICE,
    CONF_DRY_RUN,
    CONF_INCLUDE_CORE_ADDONS,
    CONF_MAX_ISSUES_PER_HOUR,
    CONF_MAX_ISSUES_PER_REPO_DAY,
    CONF_MIN_OCCURRENCES_ERROR,
    CONF_MIN_OCCURRENCES_WARNING,
    CONF_MIN_SEVERITY,
    CONF_NOTIFY_ISSUE_CREATED,
    CONF_NOTIFY_ISSUE_RESOLVED,
    CONF_OCCURRENCE_WINDOW_MINUTES,
    CONF_OWNER_ALLOWLIST,
    CONF_OWNER_FILTER_MODE,
    CONF_PROFILES,
    CONF_REQUIRE_APPROVAL,
    CONF_SECURITY_SCAN_ENABLED,
    CONF_SECURITY_SCAN_INTERVAL_HOURS,
    CONF_SHARE_GITHUB_API,
    CONF_SKIP_OUTDATED,
    DEFAULT_DRAFT_NOTIFICATION_MODE,
    DEFAULT_SHARE_GITHUB_API,
)
from .flow_schemas import (
    build_analytics_security_schema,
    build_general_schema,
    build_profiles_schema,
)
from .options_flow import split_csv_or_lines
from .profiles import DEFAULT_PROFILES
from .update_flow import (
    apply_dependency_prs_options,
    apply_rclone_backups_options,
    apply_update_manager_options,
    build_dependency_prs_schema,
    build_rclone_backups_schema,
    build_update_manager_schema,
)


class _HaSentinelOptionsFlowPart2Mixin:
    """Mixin part 2 for HaSentinelOptionsFlow."""

    if TYPE_CHECKING:
        async_create_entry: Any
        async_show_form: Any
        async_show_menu: Any
        config_entry: Any
        hass: Any

    def _merged(self) -> dict[str, Any]:
        return {**self.config_entry.data, **self.config_entry.options}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Display Options Flow main menu."""
        return self.async_show_menu(
            step_id="init",
            menu_options=[
                "profiles",
                "general",
                "analytics_security",
                "filters",
                "redaction",
                "integrations",
                "addons",
                "accounts",
                "auth",
                "config_backup",
                "update_manager",
                "dependency_prs",
                "rclone_backups",
            ],
        )

    async def async_step_dependency_prs(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure opt-in GitHub Dependency PR update entities."""
        if user_input is not None:
            updated = apply_dependency_prs_options(
                self.config_entry.options, user_input, split_csv_or_lines
            )
            coord = getattr(self.config_entry, "runtime_data", None)
            if coord is not None and getattr(coord, "dependency_prs", None) is not None:
                coord.config.update(updated)
                coord.dependency_prs.reconfigure()
            return self.async_create_entry(title="", data=updated)
        return self.async_show_form(
            step_id="dependency_prs",
            data_schema=build_dependency_prs_schema(self._merged()),
        )

    async def async_step_update_manager(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure opt-in Autonomous Update Manager policies & windows."""
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data=apply_update_manager_options(
                    self.config_entry.options, user_input, split_csv_or_lines
                ),
            )
        return self.async_show_form(
            step_id="update_manager",
            data_schema=build_update_manager_schema(self._merged()),
        )

    async def async_step_rclone_backups(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure opt-in ha-rclone-backup integration artifact offload."""
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data=apply_rclone_backups_options(
                    self.config_entry.options, user_input
                ),
            )
        return self.async_show_form(
            step_id="rclone_backups",
            data_schema=build_rclone_backups_schema(self.hass, self._merged()),
        )

    async def async_step_config_backup(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure sanitized GitHub Config Backup & Auto-Sync settings."""
        if user_input is not None:
            return self.async_create_entry(
                title="",
                data=apply_config_backup_options(
                    self.config_entry.options, user_input, split_csv_or_lines
                ),
            )
        return self.async_show_form(
            step_id="config_backup",
            data_schema=build_config_backup_schema(self._merged()),
        )

    async def async_step_profiles(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Select active operational profiles."""
        cfg = self._merged()
        if user_input is not None:
            updated = dict(self.config_entry.options)
            updated[CONF_PROFILES] = list(
                user_input.get(CONF_PROFILES) or DEFAULT_PROFILES
            )
            return self.async_create_entry(title="", data=updated)
        return self.async_show_form(
            step_id="profiles",
            data_schema=build_profiles_schema(cfg),
        )

    async def async_step_analytics_security(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure GitHub analytics cooldown and dynamic security scan interval."""
        cfg = self._merged()
        if user_input is not None:
            updated = dict(self.config_entry.options)
            updated.update(
                {
                    CONF_ANALYTICS_COOLDOWN_DAYS: int(
                        user_input[CONF_ANALYTICS_COOLDOWN_DAYS]
                    ),
                    CONF_SECURITY_SCAN_ENABLED: bool(
                        user_input[CONF_SECURITY_SCAN_ENABLED]
                    ),
                    CONF_SECURITY_SCAN_INTERVAL_HOURS: int(
                        user_input[CONF_SECURITY_SCAN_INTERVAL_HOURS]
                    ),
                }
            )
            return self.async_create_entry(title="", data=updated)
        return self.async_show_form(
            step_id="analytics_security",
            data_schema=build_analytics_security_schema(cfg),
        )

    async def async_step_general(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure owner filter, notifications, global dry-run, and limits."""
        cfg = self._merged()
        if user_input is not None:
            updated = dict(self.config_entry.options)
            updated.update(
                {
                    CONF_OWNER_FILTER_MODE: user_input[CONF_OWNER_FILTER_MODE],
                    CONF_OWNER_ALLOWLIST: split_csv_or_lines(
                        user_input.get(CONF_OWNER_ALLOWLIST)
                    ),
                    CONF_DRY_RUN: bool(user_input[CONF_DRY_RUN]),
                    CONF_REQUIRE_APPROVAL: bool(user_input[CONF_REQUIRE_APPROVAL]),
                    CONF_DIAGNOSTIC_REPORTING: bool(
                        user_input[CONF_DIAGNOSTIC_REPORTING]
                    ),
                    CONF_NOTIFY_ISSUE_CREATED: bool(
                        user_input[CONF_NOTIFY_ISSUE_CREATED]
                    ),
                    CONF_NOTIFY_ISSUE_RESOLVED: bool(
                        user_input[CONF_NOTIFY_ISSUE_RESOLVED]
                    ),
                    CONF_DRAFT_NOTIFICATION_MODE: str(
                        user_input.get(
                            CONF_DRAFT_NOTIFICATION_MODE,
                            DEFAULT_DRAFT_NOTIFICATION_MODE,
                        )
                    ),
                    CONF_DRAFT_NOTIFY_SERVICE: str(
                        user_input.get(CONF_DRAFT_NOTIFY_SERVICE) or ""
                    ).strip(),
                    CONF_MIN_SEVERITY: user_input[CONF_MIN_SEVERITY],
                    CONF_MIN_OCCURRENCES_ERROR: int(
                        user_input[CONF_MIN_OCCURRENCES_ERROR]
                    ),
                    CONF_MIN_OCCURRENCES_WARNING: int(
                        user_input[CONF_MIN_OCCURRENCES_WARNING]
                    ),
                    CONF_OCCURRENCE_WINDOW_MINUTES: int(
                        user_input[CONF_OCCURRENCE_WINDOW_MINUTES]
                    ),
                    CONF_COOLDOWN_HOURS: int(user_input[CONF_COOLDOWN_HOURS]),
                    CONF_MAX_ISSUES_PER_HOUR: int(user_input[CONF_MAX_ISSUES_PER_HOUR]),
                    CONF_MAX_ISSUES_PER_REPO_DAY: int(
                        user_input[CONF_MAX_ISSUES_PER_REPO_DAY]
                    ),
                    CONF_SKIP_OUTDATED: bool(user_input[CONF_SKIP_OUTDATED]),
                    CONF_ALLOW_DEV_EDGE: bool(user_input[CONF_ALLOW_DEV_EDGE]),
                    CONF_COMMENT_ON_NEWER_VERSION: bool(
                        user_input[CONF_COMMENT_ON_NEWER_VERSION]
                    ),
                    CONF_ADDON_POLL_MINUTES: int(user_input[CONF_ADDON_POLL_MINUTES]),
                    CONF_INCLUDE_CORE_ADDONS: bool(
                        user_input[CONF_INCLUDE_CORE_ADDONS]
                    ),
                    CONF_SHARE_GITHUB_API: bool(
                        user_input.get(CONF_SHARE_GITHUB_API, DEFAULT_SHARE_GITHUB_API)
                    ),
                }
            )
            return self.async_create_entry(title="", data=updated)

        return self.async_show_form(
            step_id="general",
            data_schema=build_general_schema(cfg),
        )
