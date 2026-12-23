# mypy: ignore-errors
"""Bulk opt-in discovery step mixin for HaSentinelConfigFlow."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)

from .catalog_loader import CatalogLoader
from .const import (
    CONF_GITHUB_USER,
    DOCS_PRIVACY_URL,
    DOCS_SUPPORTED_URL,
    DOMAIN,
    INTEGRATION_NAME,
)
from .discovery import async_discover_integrations


class _HaSentinelConfigFlowBulkMixin:
    """Provides bulk opt-in selection for installed FaserF & catalog-supported repos."""

    async def async_step_bulk_opt_in(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Pre-select installed official/FaserF integrations for one-click opt-in."""
        owner = str(self._data.get(CONF_GITHUB_USER) or "your account")
        candidates: list[dict[str, str]] = getattr(self, "_bulk_candidates", None) or []

        if user_input is not None:
            selected = set(user_input.get("enabled_targets") or [])
            diag_opt = bool(user_input.get("diagnostic_reporting", True))
            analytics_opt = bool(user_input.get("analytics_enabled", False))
            decisions: dict[str, dict[str, bool]] = {}
            for cand in candidates:
                tkey = cand["value"]
                enabled = tkey in selected
                decisions[tkey] = {
                    "auto_reporting": enabled,
                    "diagnostic_reporting": diag_opt if enabled else False,
                    "analytics_enabled": analytics_opt if enabled else False,
                }
            if decisions:
                self._options["bulk_opt_in_decisions"] = decisions
            return await self.async_finish_with_privacy(
                title=f"{INTEGRATION_NAME} ({owner})",
                data=self._data,
                options=self._options,
            )

        if not candidates:
            discovered = await async_discover_integrations(self.hass)
            catalog = CatalogLoader(async_get_clientsession(self.hass))
            await self.hass.async_add_executor_job(catalog.load_local_fallbacks)
            candidates = []
            for target in discovered:
                if target.short_name == DOMAIN or not target.full_repo:
                    continue
                is_official = target.is_faserf or catalog.is_official_repo(
                    target.repo_owner,
                    target.repo_name,
                    domain=target.short_name,
                    kind=target.kind,
                )
                if is_official:
                    candidates.append(
                        {
                            "value": target.target_key,
                            "label": f"{target.name} ({target.full_repo})",
                        }
                    )
            self._bulk_candidates = candidates

        if not candidates:
            return await self.async_finish_with_privacy(
                title=f"{INTEGRATION_NAME} ({owner})",
                data=self._data,
                options=self._options,
            )

        all_keys = [c["value"] for c in candidates]
        schema = vol.Schema(
            {
                vol.Optional("enabled_targets", default=all_keys): SelectSelector(
                    SelectSelectorConfig(
                        options=[
                            SelectOptionDict(value=c["value"], label=c["label"])
                            for c in candidates
                        ],
                        multiple=True,
                        mode=SelectSelectorMode.LIST,
                    )
                ),
                vol.Optional("diagnostic_reporting", default=True): bool,
                vol.Optional("analytics_enabled", default=False): bool,
            }
        )
        return self.async_show_form(
            step_id="bulk_opt_in",
            data_schema=schema,
            description_placeholders={
                "count": str(len(candidates)),
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )
