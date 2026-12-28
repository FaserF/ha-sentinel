"""Native HA 2026.12 ConfigSubentryFlow for per-repository granular configuration."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.config_entries import ConfigSubentryFlow, SubentryFlowResult
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)

from .const import (
    CONF_MIN_SEVERITY,
    CONF_SUBENTRY_ACCOUNT_ID,
    CONF_SUBENTRY_ANALYTICS,
    CONF_SUBENTRY_AUTO_REPORTING,
    CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
    CONF_SUBENTRY_DOMAIN,
    CONF_SUBENTRY_NOTIFY_CREATED,
    CONF_SUBENTRY_NOTIFY_RESOLVED,
    CONF_SUBENTRY_REPO,
    CONF_SUBENTRY_TARGET_KEY,
    CONF_SUBENTRY_UNTESTED_CONFIRMED,
    DEFAULT_DIAGNOSTIC_REPORTING,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_NOTIFY_ISSUE_CREATED,
    DEFAULT_NOTIFY_ISSUE_RESOLVED,
    DOCS_PRIVACY_URL,
    DOCS_SUPPORTED_URL,
    SEVERITY_CRITICAL,
    SEVERITY_ERROR,
    SEVERITY_WARNING,
)
from .discovery import is_faserf_owner, parse_github_repo
from .models import TargetInfo


class RepositorySubentryFlow(ConfigSubentryFlow):
    """Per-repository ConfigSubentryFlow with untested-repo warning & multi-account routing."""

    def __init__(self) -> None:
        """Initialize transient subentry flow state."""
        self._selected_target_key: str | None = None
        self._pending_repo: str = ""
        self._pending_domain: str = ""
        self._pending_is_official: bool = False

    def _get_coordinator(self) -> Any:
        entry = self._get_entry()
        return getattr(entry, "runtime_data", None)

    def _account_options(self) -> list[SelectOptionDict]:
        """Return GitHub account options ONLY when 2+ accounts exist."""
        coord = self._get_coordinator()
        if coord is None or not coord.auth.has_multiple_accounts:
            return []
        return [
            SelectOptionDict(value=aid, label=acct.display_name())
            for aid, acct in coord.auth.accounts.items()
        ]

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Select a discovered integration/add-on repository to configure."""
        coord = self._get_coordinator()
        targets: dict[str, TargetInfo] = coord.targets if coord else {}

        if user_input is not None:
            tkey = str(user_input.get(CONF_SUBENTRY_TARGET_KEY) or "").strip()
            target = targets.get(tkey)
            if target is not None and target.full_repo:
                self._selected_target_key = tkey
                self._pending_repo = target.full_repo
                self._pending_domain = target.short_name
                self._pending_is_official = bool(target.is_official or target.is_faserf)
                return await self.async_step_configure()
            raw_repo = str(user_input.get(CONF_SUBENTRY_REPO) or "").strip()
            parsed = parse_github_repo(raw_repo, allow_shorthand=True)
            if parsed:
                self._pending_repo = f"{parsed[0]}/{parsed[1]}"
                self._pending_domain = parsed[1].lower()
                self._selected_target_key = f"integration:{self._pending_domain}"
                self._pending_is_official = bool(
                    is_faserf_owner(parsed[0])
                    or (
                        coord is not None
                        and coord.catalog.is_official_repo(parsed[0], parsed[1])
                    )
                )
                return await self.async_step_configure()

        opts = [
            SelectOptionDict(
                value=t.target_key,
                label=(
                    f"{t.name} ({t.full_repo})"
                    f"{' [Official]' if (t.is_official or t.is_faserf) else ' [Untested]'}"
                ),
            )
            for t in sorted(targets.values(), key=lambda x: x.name.lower())
            if t.full_repo
        ]

        fields: dict[Any, Any] = {}
        if opts:
            fields[vol.Required(CONF_SUBENTRY_TARGET_KEY, default=opts[0]["value"])] = (
                SelectSelector(
                    SelectSelectorConfig(options=opts, mode=SelectSelectorMode.DROPDOWN)
                )
            )
        else:
            fields[vol.Required(CONF_SUBENTRY_REPO)] = str

        return self.async_show_form(step_id="user", data_schema=vol.Schema(fields))

    async def async_step_configure(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Configure per-repository reporting, notifications, analytics, and warning gate."""
        errors: dict[str, str] = {}
        account_opts = self._account_options()

        if user_input is not None:
            auto_report = bool(user_input.get(CONF_SUBENTRY_AUTO_REPORTING, True))
            untested_ok = bool(user_input.get(CONF_SUBENTRY_UNTESTED_CONFIRMED, False))
            if auto_report and not self._pending_is_official and not untested_ok:
                errors["base"] = "untested_repo_confirmation_required"
            else:
                data: dict[str, Any] = {
                    CONF_SUBENTRY_TARGET_KEY: self._selected_target_key or "",
                    CONF_SUBENTRY_DOMAIN: self._pending_domain,
                    CONF_SUBENTRY_REPO: self._pending_repo,
                    CONF_SUBENTRY_AUTO_REPORTING: auto_report,
                    CONF_SUBENTRY_DIAGNOSTIC_REPORTING: bool(
                        user_input.get(
                            CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
                            DEFAULT_DIAGNOSTIC_REPORTING,
                        )
                    ),
                    CONF_SUBENTRY_NOTIFY_CREATED: bool(
                        user_input.get(
                            CONF_SUBENTRY_NOTIFY_CREATED,
                            DEFAULT_NOTIFY_ISSUE_CREATED,
                        )
                    ),
                    CONF_SUBENTRY_NOTIFY_RESOLVED: bool(
                        user_input.get(
                            CONF_SUBENTRY_NOTIFY_RESOLVED,
                            DEFAULT_NOTIFY_ISSUE_RESOLVED,
                        )
                    ),
                    CONF_SUBENTRY_ANALYTICS: bool(
                        user_input.get(CONF_SUBENTRY_ANALYTICS, False)
                    ),
                    CONF_MIN_SEVERITY: str(
                        user_input.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY)
                    ),
                    CONF_SUBENTRY_UNTESTED_CONFIRMED: (
                        True if self._pending_is_official else untested_ok
                    ),
                }
                if account_opts and user_input.get(CONF_SUBENTRY_ACCOUNT_ID):
                    data[CONF_SUBENTRY_ACCOUNT_ID] = str(
                        user_input[CONF_SUBENTRY_ACCOUNT_ID]
                    )
                return self.async_create_entry(
                    title=self._pending_repo,
                    data=data,
                    unique_id=self._pending_repo.lower(),
                )

        return self.async_show_form(
            step_id="configure",
            data_schema=self._build_repo_schema(
                defaults={},
                is_official=self._pending_is_official,
                account_opts=account_opts,
            ),
            errors=errors,
            description_placeholders={
                "repo": self._pending_repo,
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> SubentryFlowResult:
        """Reconfigure an existing per-repository subentry."""
        subentry = self._get_reconfigure_subentry()
        current = dict(subentry.data)
        repo = str(current.get(CONF_SUBENTRY_REPO) or subentry.title)
        parsed = parse_github_repo(f"https://github.com/{repo}")
        coord = self._get_coordinator()
        is_official = bool(
            parsed
            and (
                is_faserf_owner(parsed[0])
                or (
                    coord is not None
                    and coord.catalog.is_official_repo(parsed[0], parsed[1])
                )
            )
        )
        account_opts = self._account_options()
        errors: dict[str, str] = {}

        if user_input is not None:
            auto_report = bool(user_input.get(CONF_SUBENTRY_AUTO_REPORTING, True))
            untested_ok = bool(
                user_input.get(
                    CONF_SUBENTRY_UNTESTED_CONFIRMED,
                    current.get(CONF_SUBENTRY_UNTESTED_CONFIRMED, False),
                )
            )
            if auto_report and not is_official and not untested_ok:
                errors["base"] = "untested_repo_confirmation_required"
            else:
                updated = {
                    **current,
                    CONF_SUBENTRY_AUTO_REPORTING: auto_report,
                    CONF_SUBENTRY_DIAGNOSTIC_REPORTING: bool(
                        user_input.get(
                            CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
                            DEFAULT_DIAGNOSTIC_REPORTING,
                        )
                    ),
                    CONF_SUBENTRY_NOTIFY_CREATED: bool(
                        user_input.get(
                            CONF_SUBENTRY_NOTIFY_CREATED,
                            DEFAULT_NOTIFY_ISSUE_CREATED,
                        )
                    ),
                    CONF_SUBENTRY_NOTIFY_RESOLVED: bool(
                        user_input.get(
                            CONF_SUBENTRY_NOTIFY_RESOLVED,
                            DEFAULT_NOTIFY_ISSUE_RESOLVED,
                        )
                    ),
                    CONF_SUBENTRY_ANALYTICS: bool(
                        user_input.get(CONF_SUBENTRY_ANALYTICS, False)
                    ),
                    CONF_MIN_SEVERITY: str(
                        user_input.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY)
                    ),
                    CONF_SUBENTRY_UNTESTED_CONFIRMED: (
                        True if is_official else untested_ok
                    ),
                }
                if account_opts and user_input.get(CONF_SUBENTRY_ACCOUNT_ID):
                    updated[CONF_SUBENTRY_ACCOUNT_ID] = str(
                        user_input[CONF_SUBENTRY_ACCOUNT_ID]
                    )
                return self.async_update_and_abort(
                    self._get_entry(), subentry, data=updated
                )

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self._build_repo_schema(
                defaults=current,
                is_official=is_official,
                account_opts=account_opts,
            ),
            errors=errors,
            description_placeholders={
                "repo": repo,
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )

    @staticmethod
    def _build_repo_schema(
        *,
        defaults: dict[str, Any],
        is_official: bool,
        account_opts: list[SelectOptionDict],
    ) -> vol.Schema:
        """Build per-repository options schema (hiding account picker when <2 accounts)."""
        fields: dict[Any, Any] = {
            vol.Required(
                CONF_SUBENTRY_AUTO_REPORTING,
                default=bool(defaults.get(CONF_SUBENTRY_AUTO_REPORTING, True)),
            ): bool,
            vol.Required(
                CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
                default=bool(
                    defaults.get(
                        CONF_SUBENTRY_DIAGNOSTIC_REPORTING,
                        DEFAULT_DIAGNOSTIC_REPORTING,
                    )
                ),
            ): bool,
            vol.Required(
                CONF_SUBENTRY_NOTIFY_CREATED,
                default=bool(
                    defaults.get(
                        CONF_SUBENTRY_NOTIFY_CREATED, DEFAULT_NOTIFY_ISSUE_CREATED
                    )
                ),
            ): bool,
            vol.Required(
                CONF_SUBENTRY_NOTIFY_RESOLVED,
                default=bool(
                    defaults.get(
                        CONF_SUBENTRY_NOTIFY_RESOLVED, DEFAULT_NOTIFY_ISSUE_RESOLVED
                    )
                ),
            ): bool,
            vol.Required(
                CONF_SUBENTRY_ANALYTICS,
                default=bool(defaults.get(CONF_SUBENTRY_ANALYTICS, False)),
            ): bool,
            vol.Required(
                CONF_MIN_SEVERITY,
                default=str(defaults.get(CONF_MIN_SEVERITY, DEFAULT_MIN_SEVERITY)),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[SEVERITY_ERROR, SEVERITY_WARNING, SEVERITY_CRITICAL],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
        }
        if account_opts:
            default_acct = str(
                defaults.get(CONF_SUBENTRY_ACCOUNT_ID) or account_opts[0]["value"]
            )
            fields[vol.Required(CONF_SUBENTRY_ACCOUNT_ID, default=default_acct)] = (
                SelectSelector(
                    SelectSelectorConfig(
                        options=account_opts, mode=SelectSelectorMode.DROPDOWN
                    )
                )
            )
        if not is_official:
            fields[
                vol.Required(
                    CONF_SUBENTRY_UNTESTED_CONFIRMED,
                    default=bool(defaults.get(CONF_SUBENTRY_UNTESTED_CONFIRMED, False)),
                )
            ] = bool
        return vol.Schema(fields)
