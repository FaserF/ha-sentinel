"""Extracted methods (part 2) for HaSentinelConfigFlow."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlowResult,
    ConfigSubentryFlow,
    OptionsFlow,
)
from homeassistant.core import callback

from .const import (
    CONF_SUBENTRY_ANALYTICS,
    CONF_SUBENTRY_AUTO_REPORTING,
    CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
    CONF_SUBENTRY_UNTESTED_CONFIRMED,
    DOCS_PRIVACY_URL,
    DOCS_SUPPORTED_URL,
    DOMAIN,
    SUBENTRY_TYPE_REPOSITORY,
    TARGET_INTEGRATION,
)
from .discovery import is_faserf_owner, parse_github_repo
from .options_flow import HaSentinelOptionsFlow
from .subentry_flow import RepositorySubentryFlow


class _HaSentinelConfigFlowPart2Mixin:
    """Mixin part 2 for HaSentinelConfigFlow."""

    if TYPE_CHECKING:
        _abort_if_unique_id_configured: Any
        _async_current_entries: Any
        _discovery_info: Any
        _options: Any
        async_abort: Any
        async_set_unique_id: Any
        async_show_form: Any
        async_step_user: Any
        context: Any

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        """Create OptionsFlow handler."""
        return HaSentinelOptionsFlow()

    @classmethod
    @callback
    def async_get_supported_subentry_types(
        cls, config_entry: ConfigEntry
    ) -> dict[str, type[ConfigSubentryFlow]]:
        """Expose native HA 2026.12 per-repository ConfigSubentryFlow."""
        return {SUBENTRY_TYPE_REPOSITORY: RepositorySubentryFlow}

    async def async_step_integration_discovery(
        self, discovery_info: dict[str, Any]
    ) -> ConfigFlowResult:
        """Handle universal SOURCE_INTEGRATION_DISCOVERY from external custom integrations."""
        domain = str(discovery_info.get("domain") or "").strip().lower()
        name = str(discovery_info.get("name") or domain or "Unknown Integration")
        repo_raw = str(
            discovery_info.get("repository") or discovery_info.get("repo") or ""
        ).strip()
        parsed = (
            parse_github_repo(
                repo_raw
                if "github.com" in repo_raw.lower()
                else f"https://github.com/{repo_raw.strip('/')}"
            )
            if repo_raw
            else None
        )
        full_repo = f"{parsed[0]}/{parsed[1]}" if parsed else repo_raw
        is_faserf = is_faserf_owner(parsed[0]) if parsed else False

        existing_entries = self._async_current_entries()
        coord = existing_entries[0].runtime_data if existing_entries else None
        is_official = bool(
            is_faserf
            or (
                parsed
                and coord is not None
                and coord.catalog.is_official_repo(parsed[0], parsed[1], domain=domain)
            )
        )
        self._discovery_info = {
            "domain": domain,
            "name": name,
            "repo": full_repo,
            "target_key": f"{TARGET_INTEGRATION}:{domain}" if domain else "",
            "is_official": is_official,
            "supports_analytics": bool(
                discovery_info.get("supports_analytics", is_faserf)
            ),
        }

        raw_issues_opt = discovery_info.get("user_opted_in_issues")
        raw_analytics_opt = discovery_info.get("user_opted_in_analytics")
        if not existing_entries:
            await self.async_set_unique_id(DOMAIN)
            self._abort_if_unique_id_configured()
        else:
            unique_disc = f"discovery_{domain or full_repo.lower()}"
            await self.async_set_unique_id(unique_disc)
            target_key = self._discovery_info["target_key"]
            if (
                coord is not None
                and target_key
                and coord.store.has_opt_in_decision(target_key)
            ):
                return self.async_abort(reason="already_decided")
            if (
                isinstance(raw_issues_opt, bool)
                and coord is not None
                and target_key
                and (is_official or not raw_issues_opt)
            ):
                await coord.async_apply_opt_in_decision(
                    target_key,
                    auto_reporting=raw_issues_opt,
                    diagnostic_reporting=raw_issues_opt,
                    analytics_enabled=bool(raw_analytics_opt)
                    if isinstance(raw_analytics_opt, bool)
                    else False,
                    untested_confirmed=is_official,
                )
                return self.async_abort(reason="opt_in_saved")

        self.context["title_placeholders"] = {"name": name}
        return await self.async_step_discovery_opt_in()

    async def async_step_discovery_opt_in(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Present opt-in prompt (and untested-repo warning gate if applicable)."""
        info = self._discovery_info or {}
        is_official = bool(info.get("is_official", False))
        supports_analytics = bool(info.get("supports_analytics", False))
        errors: dict[str, str] = {}

        if user_input is not None:
            auto_report = bool(user_input.get(CONF_SUBENTRY_AUTO_REPORTING, False))
            diag_report = bool(
                user_input.get(CONF_SUBENTRY_DIAGNOSTIC_REPORTING, False)
            )
            analytics_opt = bool(user_input.get(CONF_SUBENTRY_ANALYTICS, False))
            untested_ok = bool(user_input.get(CONF_SUBENTRY_UNTESTED_CONFIRMED, False))
            if auto_report and not is_official and not untested_ok:
                errors["base"] = "untested_repo_confirmation_required"
            else:
                existing_entries = self._async_current_entries()
                if existing_entries:
                    coord = getattr(existing_entries[0], "runtime_data", None)
                    tkey = str(info.get("target_key") or "")
                    if coord is not None and tkey:
                        await coord.async_apply_opt_in_decision(
                            tkey,
                            auto_reporting=auto_report,
                            diagnostic_reporting=diag_report,
                            analytics_enabled=analytics_opt,
                            untested_confirmed=is_official or untested_ok,
                        )
                    return self.async_abort(reason="opt_in_saved")

                self._options["pending_discovery_opt_in"] = {
                    "target_key": str(info.get("target_key") or ""),
                    "auto_reporting": auto_report,
                    "diagnostic_reporting": diag_report,
                    "analytics_enabled": analytics_opt,
                    "untested_confirmed": is_official or untested_ok,
                }
                return await self.async_step_user()

        fields: dict[Any, Any] = {
            vol.Required(CONF_SUBENTRY_AUTO_REPORTING, default=True): bool,
            vol.Required(CONF_SUBENTRY_DIAGNOSTIC_REPORTING, default=True): bool,
        }
        if supports_analytics:
            fields[vol.Required(CONF_SUBENTRY_ANALYTICS, default=False)] = bool
        if not is_official:
            fields[vol.Required(CONF_SUBENTRY_UNTESTED_CONFIRMED, default=False)] = bool

        return self.async_show_form(
            step_id="discovery_opt_in",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={
                "target": str(info.get("name") or "Integration"),
                "repo": str(info.get("repo") or ""),
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )
