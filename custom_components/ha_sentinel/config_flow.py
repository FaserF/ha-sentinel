"""Config flow for HA Sentinel (Device Flow default, Integration Discovery, Subentries)."""

from __future__ import annotations

import asyncio
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlowResult,
    ConfigSubentryFlow,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .auth import (
    GitHubAuthError,
    async_poll_device_token,
    async_request_device_code,
    async_validate_github_app,
    async_validate_pat,
)
from .config_flow_base import BaseConfigFlow
from .const import (
    AUTH_DEVICE_FLOW,
    AUTH_GITHUB_APP,
    AUTH_NONE,
    AUTH_PAT,
    CONF_APP_ID,
    CONF_AUTH_METHOD,
    CONF_CUSTOM_REDACTIONS,
    CONF_DRAFT_NOTIFICATION_MODE,
    CONF_DRAFT_NOTIFY_SERVICE,
    CONF_DRY_RUN,
    CONF_FALLBACK_AUTH_METHOD,
    CONF_FALLBACK_TOKEN,
    CONF_FALLBACK_USER,
    CONF_GITHUB_TOKEN,
    CONF_GITHUB_USER,
    CONF_INSTALLATION_ID,
    CONF_MIN_SEVERITY,
    CONF_OAUTH_CLIENT_ID,
    CONF_OWNER_ALLOWLIST,
    CONF_OWNER_FILTER_MODE,
    CONF_PRIVATE_KEY,
    CONF_PROFILES,
    CONF_REQUIRE_APPROVAL,
    CONF_SUBENTRY_ANALYTICS,
    CONF_SUBENTRY_AUTO_REPORTING,
    CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
    CONF_SUBENTRY_UNTESTED_CONFIRMED,
    DEFAULT_AUTH_METHOD,
    DEFAULT_DRAFT_NOTIFICATION_MODE,
    DEFAULT_OAUTH_CLIENT_ID,
    DEFAULT_REQUIRE_APPROVAL,
    DOCS_PRIVACY_URL,
    DOCS_SUPPORTED_URL,
    DOMAIN,
    INTEGRATION_NAME,
    SUBENTRY_TYPE_REPOSITORY,
    TARGET_INTEGRATION,
)
from .discovery import is_faserf_owner, parse_github_repo
from .flow_schemas import build_scope_schema
from .options_flow import HaSentinelOptionsFlow, split_csv_or_lines
from .profiles import DEFAULT_PROFILES
from .subentry_flow import RepositorySubentryFlow


class HaSentinelConfigFlow(BaseConfigFlow, domain=DOMAIN):
    """Handle initial setup, universal integration discovery, reauth, and subentries."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize transient flow state."""
        self._data: dict[str, Any] = {}
        self._options: dict[str, Any] = {}
        self._device_info: dict[str, Any] = {}
        self._device_for_fallback: bool = False
        self._device_task: asyncio.Task[None] | None = None
        self._device_error: str | None = None
        self._device_error_code: str = "device_flow_error"
        self._discovery_info: dict[str, Any] | None = None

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

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Select primary GitHub authentication method (Device Code Flow default)."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()

        if user_input is not None:
            method = user_input[CONF_AUTH_METHOD]
            self._data[CONF_AUTH_METHOD] = method
            if method == AUTH_DEVICE_FLOW:
                self._device_for_fallback = False
                return await self.async_step_auth_device_flow()
            if method == AUTH_GITHUB_APP:
                return await self.async_step_auth_github_app()
            return await self.async_step_auth_pat()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_AUTH_METHOD, default=DEFAULT_AUTH_METHOD
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=[
                                SelectOptionDict(
                                    value=AUTH_DEVICE_FLOW,
                                    label="GitHub OAuth Device Flow (Recommended)",
                                ),
                                SelectOptionDict(
                                    value=AUTH_PAT,
                                    label="Personal Access Token (PAT — private repos / dev)",
                                ),
                                SelectOptionDict(
                                    value=AUTH_GITHUB_APP,
                                    label="GitHub App / Bot (PEM — developer setups)",
                                ),
                            ],
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
        )

    async def async_step_auth_pat(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure Personal Access Token."""
        errors: dict[str, str] = {}
        if user_input is not None:
            token = user_input[CONF_GITHUB_TOKEN].strip()
            session = async_get_clientsession(self.hass)
            try:
                info = await async_validate_pat(session, token)
            except GitHubAuthError:
                errors["base"] = "invalid_auth"
            else:
                self._data[CONF_GITHUB_TOKEN] = token
                self._data[CONF_GITHUB_USER] = info.get("login", "")
                return await self.async_step_scope()

        return self.async_show_form(
            step_id="auth_pat",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_GITHUB_TOKEN): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    )
                }
            ),
            errors=errors,
        )

    async def async_step_auth_github_app(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure GitHub App credentials."""
        errors: dict[str, str] = {}
        if user_input is not None:
            app_id = str(user_input[CONF_APP_ID]).strip()
            inst_id = str(user_input.get(CONF_INSTALLATION_ID) or "").strip()
            pem = str(user_input[CONF_PRIVATE_KEY]).strip()
            session = async_get_clientsession(self.hass)
            try:
                meta = await async_validate_github_app(
                    session, app_id, pem, inst_id or None
                )
            except GitHubAuthError:
                errors["base"] = "invalid_app_auth"
            else:
                self._data[CONF_APP_ID] = app_id
                self._data[CONF_INSTALLATION_ID] = meta["installation_id"]
                self._data[CONF_PRIVATE_KEY] = pem
                self._data[CONF_GITHUB_USER] = meta.get("account_login", "")
                return await self.async_step_fallback_auth()

        return self.async_show_form(
            step_id="auth_github_app",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_APP_ID): str,
                    vol.Optional(CONF_INSTALLATION_ID, default=""): str,
                    vol.Required(CONF_PRIVATE_KEY): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_auth_device_flow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Start GitHub OAuth Device Flow using default or custom OAuth Client ID."""
        errors: dict[str, str] = {}
        if user_input is not None:
            client_id = str(
                user_input.get(CONF_OAUTH_CLIENT_ID) or DEFAULT_OAUTH_CLIENT_ID
            ).strip()
            session = async_get_clientsession(self.hass)
            try:
                self._device_info = await async_request_device_code(session, client_id)
                self._data[CONF_OAUTH_CLIENT_ID] = client_id
            except GitHubAuthError:
                errors["base"] = "device_flow_error"
            else:
                self._device_task = None
                self._device_error = None
                self._device_error_code = "device_flow_error"
                return await self.async_step_device_flow_wait()

        return self.async_show_form(
            step_id="auth_device_flow",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_OAUTH_CLIENT_ID, default=DEFAULT_OAUTH_CLIENT_ID
                    ): str
                }
            ),
            errors=errors,
        )

    async def async_step_device_flow_wait(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Display Device Flow verification URL + user code while polling GitHub."""
        if self._device_task is None:
            self._device_task = self.hass.async_create_task(
                self._async_run_device_poll()
            )

        if not self._device_task.done():
            return self.async_show_progress(
                step_id="device_flow_wait",
                progress_action="wait_device_flow",
                progress_task=self._device_task,
                description_placeholders={
                    "verification_uri": str(
                        self._device_info.get("verification_uri", "")
                    ),
                    "user_code": str(self._device_info.get("user_code", "")),
                },
            )

        has_token = bool(
            self._data.get(
                CONF_FALLBACK_TOKEN if self._device_for_fallback else CONF_GITHUB_TOKEN
            )
        )
        if self._device_error or not has_token:
            return self.async_show_progress_done(next_step_id="device_flow_failed")
        return self.async_show_progress_done(next_step_id="scope")

    async def _async_run_device_poll(self) -> None:
        """Background task polling GitHub OAuth token endpoint."""
        session = async_get_clientsession(self.hass)
        try:
            token = await async_poll_device_token(
                session,
                str(self._data.get(CONF_OAUTH_CLIENT_ID, "")),
                str(self._device_info.get("device_code", "")),
                interval=int(self._device_info.get("interval", 5)),
            )
            info = await async_validate_pat(session, token)
            if self._device_for_fallback:
                self._data[CONF_FALLBACK_AUTH_METHOD] = AUTH_DEVICE_FLOW
                self._data[CONF_FALLBACK_TOKEN] = token
                self._data[CONF_FALLBACK_USER] = info.get("login", "")
            else:
                self._data[CONF_GITHUB_TOKEN] = token
                self._data[CONF_GITHUB_USER] = info.get("login", "")
        except GitHubAuthError as err:
            self._device_error = str(err)
            self._device_error_code = err.error_code
        except Exception as err:  # noqa: BLE001
            self._device_error = str(err)
            self._device_error_code = "device_flow_error"

    async def async_step_device_flow_failed(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Abort with specific reason when OAuth Device Flow fails."""
        reason = (
            self._device_error_code
            if self._device_error_code in ("expired_token", "access_denied")
            else "device_flow_error"
        )
        return self.async_abort(reason=reason)

    async def async_step_fallback_auth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Optional fallback user token for GitHub App setups."""
        errors: dict[str, str] = {}
        if user_input is not None:
            fb_method = user_input[CONF_FALLBACK_AUTH_METHOD]
            fb_token = str(user_input.get(CONF_FALLBACK_TOKEN) or "").strip()
            self._data[CONF_FALLBACK_AUTH_METHOD] = fb_method
            if fb_method == AUTH_NONE:
                return await self.async_step_scope()
            if fb_method == AUTH_DEVICE_FLOW:
                self._device_for_fallback = True
                return await self.async_step_auth_device_flow()
            session = async_get_clientsession(self.hass)
            try:
                info = await async_validate_pat(session, fb_token)
            except GitHubAuthError:
                errors["base"] = "invalid_auth"
            else:
                self._data[CONF_FALLBACK_TOKEN] = fb_token
                self._data[CONF_FALLBACK_USER] = info.get("login", "")
                return await self.async_step_scope()

        return self.async_show_form(
            step_id="fallback_auth",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_FALLBACK_AUTH_METHOD, default=AUTH_NONE
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=[
                                SelectOptionDict(
                                    value=AUTH_NONE,
                                    label="None (only repos with GitHub App installed)",
                                ),
                                SelectOptionDict(
                                    value=AUTH_PAT,
                                    label="Fallback Personal Access Token (PAT)",
                                ),
                                SelectOptionDict(
                                    value=AUTH_DEVICE_FLOW,
                                    label="Fallback GitHub OAuth Device Flow",
                                ),
                            ],
                            mode=SelectSelectorMode.LIST,
                        )
                    ),
                    vol.Optional(CONF_FALLBACK_TOKEN, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                }
            ),
            errors=errors,
        )

    async def async_step_scope(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Configure operational profiles, owner filter, severity, and redaction defaults."""
        owner = str(self._data.get(CONF_GITHUB_USER) or "your account")
        if user_input is not None and CONF_OWNER_FILTER_MODE in user_input:
            profiles = list(user_input.get(CONF_PROFILES) or DEFAULT_PROFILES)
            self._options.update(
                {
                    CONF_PROFILES: profiles,
                    CONF_OWNER_FILTER_MODE: user_input[CONF_OWNER_FILTER_MODE],
                    CONF_OWNER_ALLOWLIST: split_csv_or_lines(
                        user_input.get(CONF_OWNER_ALLOWLIST)
                    ),
                    CONF_MIN_SEVERITY: user_input[CONF_MIN_SEVERITY],
                    CONF_DRY_RUN: bool(user_input[CONF_DRY_RUN]),
                    CONF_REQUIRE_APPROVAL: bool(
                        user_input.get(CONF_REQUIRE_APPROVAL, DEFAULT_REQUIRE_APPROVAL)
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
                    CONF_CUSTOM_REDACTIONS: split_csv_or_lines(
                        user_input.get(CONF_CUSTOM_REDACTIONS)
                    ),
                }
            )
            return await self.async_finish_with_privacy(
                title=f"{INTEGRATION_NAME} ({owner})",
                data=self._data,
                options=self._options,
            )

        return self.async_show_form(
            step_id="scope",
            data_schema=build_scope_schema(owner),
            description_placeholders={"owner": owner},
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]) -> ConfigFlowResult:
        """Handle reauthentication request when GitHub credentials fail."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Re-enter token or PEM credentials on reauthentication."""
        errors: dict[str, str] = {}
        entry = self._get_reauth_entry()
        method = entry.data.get(CONF_AUTH_METHOD, AUTH_PAT)
        session = async_get_clientsession(self.hass)

        if user_input is not None:
            updates = dict(entry.data)
            try:
                if method == AUTH_GITHUB_APP:
                    meta = await async_validate_github_app(
                        session,
                        str(entry.data.get(CONF_APP_ID, "")),
                        str(user_input[CONF_PRIVATE_KEY]),
                        entry.data.get(CONF_INSTALLATION_ID),
                    )
                    updates[CONF_PRIVATE_KEY] = str(
                        user_input[CONF_PRIVATE_KEY]
                    ).strip()
                    updates[CONF_INSTALLATION_ID] = meta["installation_id"]
                else:
                    token = str(user_input[CONF_GITHUB_TOKEN]).strip()
                    info = await async_validate_pat(session, token)
                    updates[CONF_GITHUB_TOKEN] = token
                    updates[CONF_GITHUB_USER] = info.get("login", "")
            except GitHubAuthError:
                errors["base"] = "invalid_auth"
            else:
                return self.async_update_reload_and_abort(entry, data=updates)

        schema = (
            vol.Schema(
                {
                    vol.Required(CONF_PRIVATE_KEY): TextSelector(
                        TextSelectorConfig(multiline=True)
                    )
                }
            )
            if method == AUTH_GITHUB_APP
            else vol.Schema(
                {
                    vol.Required(CONF_GITHUB_TOKEN): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    )
                }
            )
        )
        return self.async_show_form(
            step_id="reauth_confirm", data_schema=schema, errors=errors
        )
