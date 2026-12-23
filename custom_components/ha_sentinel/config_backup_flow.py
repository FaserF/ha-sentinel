"""Schema builder for the HA Sentinel Config Backup options flow step."""

from __future__ import annotations

from collections.abc import Callable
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
    AUTH_DEVICE_FLOW,
    AUTH_OFFICIAL_GITHUB,
    CONF_BACKUP_AUTH_SOURCE,
    CONF_BACKUP_AUTO_PUSH,
    CONF_BACKUP_AUTO_RELOAD,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_EXCLUDE_PATTERNS,
    CONF_BACKUP_INCLUDE_PATTERNS,
    CONF_BACKUP_PRIVATE_REPO,
    CONF_BACKUP_PULL_EXCLUDE_PATTERNS,
    CONF_BACKUP_PULL_MODE,
    CONF_BACKUP_REPO,
    CONF_BACKUP_SECRET_ACTION,
    CONF_BACKUP_USE_GITIGNORE,
    DEFAULT_BACKUP_AUTO_PUSH,
    DEFAULT_BACKUP_AUTO_RELOAD,
    DEFAULT_BACKUP_BRANCH,
    DEFAULT_BACKUP_PULL_MODE,
    DEFAULT_BACKUP_SECRET_ACTION,
    DEFAULT_BACKUP_USE_GITIGNORE,
)


def build_config_backup_schema(merged: dict[str, Any]) -> vol.Schema:
    """Build Voluptuous schema for Config Backup & Auto-Sync options."""
    inc_val = merged.get(CONF_BACKUP_INCLUDE_PATTERNS) or []
    exc_val = merged.get(CONF_BACKUP_EXCLUDE_PATTERNS) or []
    pull_exc_val = merged.get(CONF_BACKUP_PULL_EXCLUDE_PATTERNS) or []
    inc_str = "\n".join(inc_val) if isinstance(inc_val, list) else str(inc_val)
    exc_str = "\n".join(exc_val) if isinstance(exc_val, list) else str(exc_val)
    pull_exc_str = (
        "\n".join(pull_exc_val) if isinstance(pull_exc_val, list) else str(pull_exc_val)
    )
    return vol.Schema(
        {
            vol.Optional(
                CONF_BACKUP_REPO,
                default=str(merged.get(CONF_BACKUP_REPO) or ""),
            ): str,
            vol.Optional(
                CONF_BACKUP_BRANCH,
                default=str(merged.get(CONF_BACKUP_BRANCH) or DEFAULT_BACKUP_BRANCH),
            ): str,
            vol.Required(
                CONF_BACKUP_AUTH_SOURCE,
                default=str(merged.get(CONF_BACKUP_AUTH_SOURCE) or AUTH_DEVICE_FLOW),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value=AUTH_DEVICE_FLOW,
                            label="GitHub Device Flow (HA Sentinel)",
                        ),
                        SelectOptionDict(
                            value=AUTH_OFFICIAL_GITHUB,
                            label="Official Home Assistant GitHub Integration",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_BACKUP_PRIVATE_REPO,
                default=bool(merged.get(CONF_BACKUP_PRIVATE_REPO, False)),
            ): bool,
            vol.Required(
                CONF_BACKUP_USE_GITIGNORE,
                default=bool(
                    merged.get(CONF_BACKUP_USE_GITIGNORE, DEFAULT_BACKUP_USE_GITIGNORE)
                ),
            ): bool,
            vol.Required(
                CONF_BACKUP_SECRET_ACTION,
                default=str(
                    merged.get(CONF_BACKUP_SECRET_ACTION)
                    or DEFAULT_BACKUP_SECRET_ACTION
                ),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(
                            value="block",
                            label="Block upload if secret detected (Recommended)",
                        ),
                        SelectOptionDict(
                            value="redact",
                            label="Redact secrets in uploaded copy",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_BACKUP_PULL_MODE,
                default=str(
                    merged.get(CONF_BACKUP_PULL_MODE) or DEFAULT_BACKUP_PULL_MODE
                ),
            ): SelectSelector(
                SelectSelectorConfig(
                    options=[
                        SelectOptionDict(value="off", label="Off (backup only)"),
                        SelectOptionDict(
                            value="approval",
                            label="Approval (Repair notification)",
                        ),
                        SelectOptionDict(
                            value="auto",
                            label="Auto-pull (remote wins + validate/rollback)",
                        ),
                    ],
                    mode=SelectSelectorMode.DROPDOWN,
                )
            ),
            vol.Required(
                CONF_BACKUP_AUTO_PUSH,
                default=bool(
                    merged.get(CONF_BACKUP_AUTO_PUSH, DEFAULT_BACKUP_AUTO_PUSH)
                ),
            ): bool,
            vol.Required(
                CONF_BACKUP_AUTO_RELOAD,
                default=bool(
                    merged.get(CONF_BACKUP_AUTO_RELOAD, DEFAULT_BACKUP_AUTO_RELOAD)
                ),
            ): bool,
            vol.Optional(CONF_BACKUP_INCLUDE_PATTERNS, default=inc_str): TextSelector(
                TextSelectorConfig(type=TextSelectorType.TEXT, multiline=True)
            ),
            vol.Optional(CONF_BACKUP_EXCLUDE_PATTERNS, default=exc_str): TextSelector(
                TextSelectorConfig(type=TextSelectorType.TEXT, multiline=True)
            ),
            vol.Optional(
                CONF_BACKUP_PULL_EXCLUDE_PATTERNS, default=pull_exc_str
            ): TextSelector(
                TextSelectorConfig(type=TextSelectorType.TEXT, multiline=True)
            ),
        }
    )


def apply_config_backup_options(
    existing_options: dict[str, Any],
    user_input: dict[str, Any],
    split_fn: Callable[[Any], list[str]],
) -> dict[str, Any]:
    """Merge validated Config Backup options into an entry options dict."""
    updated = dict(existing_options)
    updated[CONF_BACKUP_REPO] = str(user_input.get(CONF_BACKUP_REPO) or "").strip()
    updated[CONF_BACKUP_BRANCH] = str(
        user_input.get(CONF_BACKUP_BRANCH) or DEFAULT_BACKUP_BRANCH
    ).strip()
    updated[CONF_BACKUP_AUTH_SOURCE] = str(user_input[CONF_BACKUP_AUTH_SOURCE])
    updated[CONF_BACKUP_PRIVATE_REPO] = bool(
        user_input.get(CONF_BACKUP_PRIVATE_REPO, False)
    )
    updated[CONF_BACKUP_USE_GITIGNORE] = bool(
        user_input.get(CONF_BACKUP_USE_GITIGNORE, DEFAULT_BACKUP_USE_GITIGNORE)
    )
    updated[CONF_BACKUP_SECRET_ACTION] = str(user_input[CONF_BACKUP_SECRET_ACTION])
    updated[CONF_BACKUP_PULL_MODE] = str(user_input[CONF_BACKUP_PULL_MODE])
    updated[CONF_BACKUP_AUTO_PUSH] = bool(
        user_input.get(CONF_BACKUP_AUTO_PUSH, DEFAULT_BACKUP_AUTO_PUSH)
    )
    updated[CONF_BACKUP_AUTO_RELOAD] = bool(
        user_input.get(CONF_BACKUP_AUTO_RELOAD, DEFAULT_BACKUP_AUTO_RELOAD)
    )
    updated[CONF_BACKUP_INCLUDE_PATTERNS] = split_fn(
        user_input.get(CONF_BACKUP_INCLUDE_PATTERNS)
    )
    updated[CONF_BACKUP_EXCLUDE_PATTERNS] = split_fn(
        user_input.get(CONF_BACKUP_EXCLUDE_PATTERNS)
    )
    updated[CONF_BACKUP_PULL_EXCLUDE_PATTERNS] = split_fn(
        user_input.get(CONF_BACKUP_PULL_EXCLUDE_PATTERNS)
    )
    return updated
