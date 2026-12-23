"""Voluptuous schema builders for HA Sentinel config and options flows."""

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
)

from .const import (
    ANALYTICS_COOLDOWN_OPTIONS,
    CONF_ADDON_POLL_MINUTES,
    CONF_ALLOW_DEV_EDGE,
    CONF_ANALYTICS_COOLDOWN_DAYS,
    CONF_COMMENT_ON_NEWER_VERSION,
    CONF_COOLDOWN_HOURS,
    CONF_CUSTOM_REDACTIONS,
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
    CONF_SUBENTRY_ACCOUNT_ID,
    CONF_SUBENTRY_UNTESTED_CONFIRMED,
    DEFAULT_ADDON_POLL_MINUTES,
    DEFAULT_ALLOW_DEV_EDGE,
    DEFAULT_ANALYTICS_COOLDOWN_DAYS,
    DEFAULT_COMMENT_ON_NEWER_VERSION,
    DEFAULT_COOLDOWN_HOURS,
    DEFAULT_DIAGNOSTIC_REPORTING,
    DEFAULT_DRAFT_NOTIFICATION_MODE,
    DEFAULT_DRAFT_NOTIFY_SERVICE,
    DEFAULT_DRY_RUN,
    DEFAULT_INCLUDE_CORE_ADDONS,
    DEFAULT_MAX_ISSUES_PER_HOUR,
    DEFAULT_MAX_ISSUES_PER_REPO_DAY,
    DEFAULT_MIN_OCCURRENCES_ERROR,
    DEFAULT_MIN_OCCURRENCES_WARNING,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_NOTIFY_ISSUE_CREATED,
    DEFAULT_NOTIFY_ISSUE_RESOLVED,
    DEFAULT_OCCURRENCE_WINDOW_MINUTES,
    DEFAULT_OWNER_FILTER_MODE,
    DEFAULT_REQUIRE_APPROVAL,
    DEFAULT_SECURITY_SCAN_ENABLED,
    DEFAULT_SECURITY_SCAN_INTERVAL_HOURS,
    DEFAULT_SHARE_GITHUB_API,
    DEFAULT_SKIP_OUTDATED,
    DRAFT_ALERT_NOTIFICATION,
    DRAFT_ALERT_REPAIR,
    MODE_APPROVAL,
    MODE_AUTO,
    MODE_DRY_RUN,
    OWNER_FILTER_CUSTOM,
    OWNER_FILTER_MANUAL,
    OWNER_FILTER_OFFICIAL_AND_SELF,
    OWNER_FILTER_SELF,
    SEVERITY_CRITICAL,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
)
from .models import TargetInfo, TargetOverride
from .profiles import DEFAULT_PROFILES, PROFILE_REGISTRY


def build_profiles_schema(cfg: dict[str, Any]) -> vol.Schema:
    """Build multi-select profile schema from registered profiles."""
    active = list(cfg.get(CONF_PROFILES) or DEFAULT_PROFILES)
    options = [
        SelectOptionDict(value=p.profile_id, label=p.metadata.name)
        for p in PROFILE_REGISTRY.list_profiles()
    ]
    return vol.Schema(
        {
            vol.Required(CONF_PROFILES, default=active): SelectSelector(
                SelectSelectorConfig(
                    options=options,
                    multiple=True,
                    mode=SelectSelectorMode.LIST,
                )
            )
        }
    )


def build_general_schema(cfg: dict[str, Any]) -> vol.Schema:
    """Build schema for the general options step."""
    owners_str = ", ".join(cfg.get(CONF_OWNER_ALLOWLIST) or [])
    return vol.Schema(
        {
            vol.Required(
                CONF_OWNER_FILTER_MODE,
                default=cfg.get(CONF_OWNER_FILTER_MODE, DEFAULT_OWNER_FILTER_MODE),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value=OWNER_FILTER_OFFICIAL_AND_SELF,
                            label="FaserF & officially supported + my repos",
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_SELF,
                            label="Only authenticated owner",
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_CUSTOM,
                            label="Custom owner allowlist",
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_MANUAL,
                            label="Manual opt-in only",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(CONF_OWNER_ALLOWLIST, default=owners_str): str,
            vol.Required(
                CONF_DRY_RUN,
                default=bool(cfg.get(CONF_DRY_RUN, DEFAULT_DRY_RUN)),
            ): bool,
            vol.Required(
                CONF_REQUIRE_APPROVAL,
                default=bool(cfg.get(CONF_REQUIRE_APPROVAL, DEFAULT_REQUIRE_APPROVAL)),
            ): bool,
            vol.Required(
                CONF_DIAGNOSTIC_REPORTING,
                default=bool(
                    cfg.get(CONF_DIAGNOSTIC_REPORTING, DEFAULT_DIAGNOSTIC_REPORTING)
                ),
            ): bool,
            vol.Required(
                CONF_NOTIFY_ISSUE_CREATED,
                default=bool(
                    cfg.get(CONF_NOTIFY_ISSUE_CREATED, DEFAULT_NOTIFY_ISSUE_CREATED)
                ),
            ): bool,
            vol.Required(
                CONF_NOTIFY_ISSUE_RESOLVED,
                default=bool(
                    cfg.get(CONF_NOTIFY_ISSUE_RESOLVED, DEFAULT_NOTIFY_ISSUE_RESOLVED)
                ),
            ): bool,
            vol.Required(
                CONF_DRAFT_NOTIFICATION_MODE,
                default=str(
                    cfg.get(
                        CONF_DRAFT_NOTIFICATION_MODE,
                        DEFAULT_DRAFT_NOTIFICATION_MODE,
                    )
                ),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value=DRAFT_ALERT_REPAIR,
                            label="Home Assistant Repair (default)",
                        ),
                        SelectOptionDict(
                            value=DRAFT_ALERT_NOTIFICATION,
                            label="Interactive Notification",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(
                CONF_DRAFT_NOTIFY_SERVICE,
                default=str(
                    cfg.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE)
                    or ""
                ),
            ): str,
            vol.Required(
                CONF_MIN_SEVERITY,
                default=cfg.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_CRITICAL],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_MIN_OCCURRENCES_ERROR,
                default=int(
                    cfg.get(CONF_MIN_OCCURRENCES_ERROR, DEFAULT_MIN_OCCURRENCES_ERROR)
                ),
            ): vol.All(int, vol.Range(min=1, max=50)),
            vol.Required(
                CONF_MIN_OCCURRENCES_WARNING,
                default=int(
                    cfg.get(
                        CONF_MIN_OCCURRENCES_WARNING, DEFAULT_MIN_OCCURRENCES_WARNING
                    )
                ),
            ): vol.All(int, vol.Range(min=1, max=50)),
            vol.Required(
                CONF_OCCURRENCE_WINDOW_MINUTES,
                default=int(
                    cfg.get(
                        CONF_OCCURRENCE_WINDOW_MINUTES,
                        DEFAULT_OCCURRENCE_WINDOW_MINUTES,
                    )
                ),
            ): vol.All(int, vol.Range(min=1, max=240)),
            vol.Required(
                CONF_COOLDOWN_HOURS,
                default=int(cfg.get(CONF_COOLDOWN_HOURS, DEFAULT_COOLDOWN_HOURS)),
            ): vol.All(int, vol.Range(min=1, max=720)),
            vol.Required(
                CONF_MAX_ISSUES_PER_HOUR,
                default=int(
                    cfg.get(CONF_MAX_ISSUES_PER_HOUR, DEFAULT_MAX_ISSUES_PER_HOUR)
                ),
            ): vol.All(int, vol.Range(min=1, max=50)),
            vol.Required(
                CONF_MAX_ISSUES_PER_REPO_DAY,
                default=int(
                    cfg.get(
                        CONF_MAX_ISSUES_PER_REPO_DAY, DEFAULT_MAX_ISSUES_PER_REPO_DAY
                    )
                ),
            ): vol.All(int, vol.Range(min=1, max=20)),
            vol.Required(
                CONF_SKIP_OUTDATED,
                default=bool(cfg.get(CONF_SKIP_OUTDATED, DEFAULT_SKIP_OUTDATED)),
            ): bool,
            vol.Required(
                CONF_ALLOW_DEV_EDGE,
                default=bool(cfg.get(CONF_ALLOW_DEV_EDGE, DEFAULT_ALLOW_DEV_EDGE)),
            ): bool,
            vol.Required(
                CONF_COMMENT_ON_NEWER_VERSION,
                default=bool(
                    cfg.get(
                        CONF_COMMENT_ON_NEWER_VERSION,
                        DEFAULT_COMMENT_ON_NEWER_VERSION,
                    )
                ),
            ): bool,
            vol.Required(
                CONF_ADDON_POLL_MINUTES,
                default=int(
                    cfg.get(CONF_ADDON_POLL_MINUTES, DEFAULT_ADDON_POLL_MINUTES)
                ),
            ): vol.All(int, vol.Range(min=1, max=120)),
            vol.Required(
                CONF_INCLUDE_CORE_ADDONS,
                default=bool(
                    cfg.get(CONF_INCLUDE_CORE_ADDONS, DEFAULT_INCLUDE_CORE_ADDONS)
                ),
            ): bool,
            vol.Required(
                CONF_SHARE_GITHUB_API,
                default=bool(cfg.get(CONF_SHARE_GITHUB_API, DEFAULT_SHARE_GITHUB_API)),
            ): bool,
        }
    )


def build_analytics_security_schema(cfg: dict[str, Any]) -> vol.Schema:
    """Build schema for GitHub analytics cooldown and dynamic security scan interval."""
    cooldown = int(
        cfg.get(CONF_ANALYTICS_COOLDOWN_DAYS, DEFAULT_ANALYTICS_COOLDOWN_DAYS)
    )
    cooldown_opts = [
        SelectOptionDict(value=str(d), label=f"Every {d} days")
        for d in ANALYTICS_COOLDOWN_OPTIONS
    ]
    return vol.Schema(
        {
            vol.Required(
                CONF_ANALYTICS_COOLDOWN_DAYS,
                default=str(cooldown if cooldown in ANALYTICS_COOLDOWN_OPTIONS else 14),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=cooldown_opts, mode=SelectSelectorMode.DROPDOWN
                )
            ),
            vol.Required(
                CONF_SECURITY_SCAN_ENABLED,
                default=bool(
                    cfg.get(CONF_SECURITY_SCAN_ENABLED, DEFAULT_SECURITY_SCAN_ENABLED)
                ),
            ): bool,
            vol.Required(
                CONF_SECURITY_SCAN_INTERVAL_HOURS,
                default=int(
                    cfg.get(
                        CONF_SECURITY_SCAN_INTERVAL_HOURS,
                        DEFAULT_SECURITY_SCAN_INTERVAL_HOURS,
                    )
                ),
            ): vol.All(int, vol.Range(min=1, max=168)),
        }
    )


def build_target_schema(
    target: TargetInfo,
    current_ov: TargetOverride,
    *,
    account_options: list[SelectOptionDict] | None = None,
) -> vol.Schema:
    """Build schema for per-target overrides (hiding account picker if <2 accounts)."""
    fields: dict[Any, Any] = {
        vol.Required(
            "enabled",
            default=(
                current_ov.enabled if current_ov.enabled is not None else target.enabled
            ),
        ): bool,
        vol.Required("mode", default=current_ov.mode or target.mode): SelectSelector(
            SelectSelectorConfig(
                options=[
                    SelectOptionDict(value=MODE_AUTO, label="Auto-Create"),
                    SelectOptionDict(value=MODE_APPROVAL, label="Approval Queue"),
                    SelectOptionDict(value=MODE_DRY_RUN, label="Dry-Run / Log Only"),
                ],
                mode=SelectSelectorMode.DROPDOWN,
            )
        ),
        vol.Required(
            "min_severity",
            default=current_ov.min_severity or target.min_severity,
        ): SelectSelector(
            SelectSelectorConfig(
                options=[SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_CRITICAL],
                mode=SelectSelectorMode.DROPDOWN,
            )
        ),
        vol.Required(
            CONF_DIAGNOSTIC_REPORTING,
            default=(
                current_ov.diagnostic_reporting
                if current_ov.diagnostic_reporting is not None
                else target.diagnostic_reporting
            ),
        ): bool,
        vol.Required(
            CONF_NOTIFY_ISSUE_CREATED,
            default=(
                current_ov.notify_issue_created
                if current_ov.notify_issue_created is not None
                else target.notify_issue_created
            ),
        ): bool,
        vol.Required(
            CONF_NOTIFY_ISSUE_RESOLVED,
            default=(
                current_ov.notify_issue_resolved
                if current_ov.notify_issue_resolved is not None
                else target.notify_issue_resolved
            ),
        ): bool,
        vol.Required(
            "analytics_enabled",
            default=(
                current_ov.analytics_enabled
                if current_ov.analytics_enabled is not None
                else target.analytics_enabled
            ),
        ): bool,
        vol.Optional(
            "repo_override",
            default=current_ov.repo_override or (target.full_repo or ""),
        ): str,
        vol.Optional(
            "ignore_patterns",
            default="\n".join(current_ov.ignore_patterns),
        ): TextSelector(TextSelectorConfig(multiline=True)),
    }
    if account_options:
        default_acct = (
            current_ov.account_id or target.account_id or account_options[0]["value"]
        )
        fields[vol.Required(CONF_SUBENTRY_ACCOUNT_ID, default=default_acct)] = (
            SelectSelector(
                SelectSelectorConfig(
                    options=account_options, mode=SelectSelectorMode.DROPDOWN
                )
            )
        )
    if not target.is_official and not target.is_faserf:
        fields[
            vol.Required(
                CONF_SUBENTRY_UNTESTED_CONFIRMED,
                default=bool(
                    current_ov.untested_confirmed or target.untested_confirmed
                ),
            )
        ] = bool
    return vol.Schema(fields)


def build_scope_schema(owner: str) -> vol.Schema:
    """Build initial Config Flow scope & profile selection schema."""
    profile_opts = [
        SelectOptionDict(value=p.profile_id, label=p.metadata.name)
        for p in PROFILE_REGISTRY.list_profiles()
    ]
    return vol.Schema(
        {
            vol.Required(CONF_PROFILES, default=list(DEFAULT_PROFILES)): SelectSelector(
                SelectSelectorConfig(
                    options=profile_opts, multiple=True, mode=SelectSelectorMode.LIST
                )
            ),
            vol.Required(
                CONF_OWNER_FILTER_MODE, default=DEFAULT_OWNER_FILTER_MODE
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value=OWNER_FILTER_OFFICIAL_AND_SELF,
                            label=f"FaserF & supported + my repos ({owner})",
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_SELF, label=f"Only my repos ({owner})"
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_CUSTOM, label="Custom owner allowlist"
                        ),
                        SelectOptionDict(
                            value=OWNER_FILTER_MANUAL,
                            label="Manual / Opt-In per integration",
                        ),
                    ],
                    mode=SelectSelectorMode.LIST,
                )
            ),
            vol.Optional(CONF_OWNER_ALLOWLIST, default=""): str,
            vol.Required(
                CONF_MIN_SEVERITY, default=DEFAULT_MIN_SEVERITY
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_CRITICAL],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(CONF_DRY_RUN, default=False): bool,
            vol.Required(CONF_REQUIRE_APPROVAL, default=DEFAULT_REQUIRE_APPROVAL): bool,
            vol.Required(
                CONF_DRAFT_NOTIFICATION_MODE, default=DEFAULT_DRAFT_NOTIFICATION_MODE
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value=DRAFT_ALERT_REPAIR,
                            label="Home Assistant Repair (default)",
                        ),
                        SelectOptionDict(
                            value=DRAFT_ALERT_NOTIFICATION,
                            label="Interactive Notification",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Optional(
                CONF_DRAFT_NOTIFY_SERVICE, default=DEFAULT_DRAFT_NOTIFY_SERVICE
            ): str,
            vol.Optional(CONF_CUSTOM_REDACTIONS, default=""): str,
        }
    )
