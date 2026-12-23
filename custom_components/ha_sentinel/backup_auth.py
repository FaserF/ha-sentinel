"""Strict authentication resolver for Home Assistant Config Backup."""

from __future__ import annotations

from typing import Any

import aiohttp
from homeassistant.core import HomeAssistant

from .auth import (
    GitHubAuthError,
    GitHubAuthManager,
    GitHubReauthRequiredError,
    async_validate_pat,
)
from .const import (
    AUTH_DEVICE_FLOW,
    AUTH_OFFICIAL_GITHUB,
)
from .github_client_cache import GitHubTokenCache

ALLOWED_BACKUP_AUTH_METHODS = frozenset({AUTH_DEVICE_FLOW, AUTH_OFFICIAL_GITHUB})
_FALLBACK_TOKEN_CACHE = GitHubTokenCache()


async def async_get_official_github_token(
    hass: HomeAssistant,
) -> tuple[str, str] | None:
    """Return (access_token, actor_label) from the official HA github integration."""
    for entry in hass.config_entries.async_entries("github"):
        data: dict[str, Any] = dict(entry.data or {})
        token = str(data.get("access_token") or data.get("token") or "").strip()
        if token:
            label = str(entry.title or "github").strip()
            return token, f"{AUTH_OFFICIAL_GITHUB}:{label}"
    return None


def _get_device_flow_token(auth_manager: GitHubAuthManager) -> tuple[str, str] | None:
    """Return (token, actor_label) strictly from an authenticated Device Flow account."""
    for acct in auth_manager.accounts.values():
        if acct.method == AUTH_DEVICE_FLOW and acct.token.strip():
            return (
                acct.token.strip(),
                f"{AUTH_DEVICE_FLOW}:{acct.user or acct.account_id}",
            )
    return None


async def async_get_backup_token(
    hass: HomeAssistant,
    auth_manager: GitHubAuthManager,
    session: aiohttp.ClientSession,
    *,
    auth_source: str,
    private_repo: bool = False,
    require_write: bool = True,
    token_cache: GitHubTokenCache | None = None,
) -> tuple[str, str]:
    """Resolve backup auth strictly via Device Flow or Official HA GitHub integration.

    PAT and GitHub App credentials are unconditionally rejected for Config Backup.
    """
    source = (auth_source or AUTH_DEVICE_FLOW).strip()
    if source not in ALLOWED_BACKUP_AUTH_METHODS:
        raise GitHubAuthError(
            "Config backup only permits GitHub Device Flow or Official Home Assistant "
            "GitHub integration authentication.",
            error_code="backup_auth_method_forbidden",
        )

    resolved: tuple[str, str] | None = None
    if source == AUTH_OFFICIAL_GITHUB:
        resolved = await async_get_official_github_token(hass)
        if resolved is None:
            raise GitHubReauthRequiredError(
                "Official Home Assistant GitHub integration is not configured with an "
                "OAuth token. Install/configure it or switch Config Backup to Device Flow.",
                error_code="official_github_missing",
            )
    else:
        resolved = _get_device_flow_token(auth_manager)
        if resolved is None:
            raise GitHubReauthRequiredError(
                "GitHub Device Flow authentication is required for Config Backup. "
                "PAT and GitHub App tokens are not permitted.",
                error_code="device_flow_required",
            )

    token, actor = resolved
    if require_write:
        cache = token_cache if token_cache is not None else _FALLBACK_TOKEN_CACHE
        info = cache.get(token)
        if info is None:
            info = await async_validate_pat(session, token)
            cache.set(token, info)
        scopes = {s.strip() for s in (info.get("scopes") or []) if s.strip()}
        if scopes:
            has_write = "repo" in scopes or (
                not private_repo and "public_repo" in scopes
            )
            if not has_write:
                needed = "repo" if private_repo else "public_repo or repo"
                if source == AUTH_OFFICIAL_GITHUB:
                    raise GitHubReauthRequiredError(
                        f"Official Home Assistant GitHub token is missing write scope "
                        f"({needed}). Authorize via HA Sentinel Device Flow instead.",
                        error_code="backup_write_scope_missing",
                    )
                raise GitHubReauthRequiredError(
                    f"GitHub Device Flow token is missing write scope ({needed}). "
                    "Re-authorize Config Backup via Device Flow.",
                    error_code="backup_write_scope_missing",
                )
    return token, actor
