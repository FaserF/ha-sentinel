"""Multi-mode & multi-account GitHub authentication manager for HA Sentinel."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp

from .auth_helpers import (
    DEVICE_CODE_URL,
    DEVICE_TOKEN_URL,
    GitHubAuthError,
    GitHubReauthRequiredError,
    RepoNotAuthorizedError,
    _github_headers,
    async_poll_device_token,
    async_request_device_code,
    async_validate_github_app,
    async_validate_pat,
    build_app_jwt,
    extract_accounts_from_config,
)
from .const import (
    AUTH_DEVICE_FLOW,
    AUTH_GITHUB_APP,
    AUTH_PAT,
    CONF_DEFAULT_ACCOUNT_ID,
    CONF_GITHUB_USER,
    CONF_REPO_ACCOUNT_MAP,
    GITHUB_API_BASE,
    LOGGER,
)
from .models import GitHubAccount

__all__ = [
    "DEVICE_CODE_URL",
    "DEVICE_TOKEN_URL",
    "GitHubAuthError",
    "GitHubAuthManager",
    "GitHubReauthRequiredError",
    "RepoNotAuthorizedError",
    "_github_headers",
    "async_poll_device_token",
    "async_request_device_code",
    "async_validate_github_app",
    "async_validate_pat",
    "build_app_jwt",
    "extract_accounts_from_config",
]


class GitHubAuthManager:
    """Manages Device Flow, PAT, and GitHub App tokens with multi-account routing."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        config: dict[str, Any],
    ) -> None:
        """Initialize auth manager from config entry data/options."""
        self._session = session
        self._config = dict(config)
        self._accounts: dict[str, GitHubAccount] = extract_accounts_from_config(config)
        self._app_tokens: dict[str, tuple[str, datetime]] = {}
        self._app_meta: dict[str, dict[str, Any]] = {}
        self._app_installed_repos: dict[str, set[str]] = {}
        self._app_scope_loaded_at: dict[str, datetime] = {}
        self._lock = asyncio.Lock()

    def update_config(self, config: dict[str, Any]) -> None:
        """Update credential configuration and clear cached installation tokens."""
        self._config = dict(config)
        self._accounts = extract_accounts_from_config(config)
        self._app_tokens.clear()
        self._app_meta.clear()
        self._app_installed_repos.clear()
        self._app_scope_loaded_at.clear()

    @property
    def accounts(self) -> dict[str, GitHubAccount]:
        """Return configured accounts keyed by account_id."""
        return dict(self._accounts)

    @property
    def has_multiple_accounts(self) -> bool:
        """Return True only when 2+ GitHub accounts are configured."""
        return len(self._accounts) >= 2

    @property
    def default_account_id(self) -> str:
        """Return default account ID."""
        configured = str(self._config.get(CONF_DEFAULT_ACCOUNT_ID) or "").strip()
        if configured and configured in self._accounts:
            return configured
        return next(iter(self._accounts), "primary")

    @property
    def primary_account(self) -> GitHubAccount:
        """Return primary/default GitHub account."""
        return self._accounts[self.default_account_id]

    @property
    def primary_method(self) -> str:
        """Return configured primary authentication method."""
        return self.primary_account.method

    @property
    def has_fallback(self) -> bool:
        """Return True if a secondary user token account is available."""
        return any(
            aid != self.default_account_id
            and acct.method in (AUTH_PAT, AUTH_DEVICE_FLOW)
            and bool(acct.token.strip())
            for aid, acct in self._accounts.items()
        )

    def get_authenticated_owner(self) -> str | None:
        """Return primary authenticated GitHub owner login."""
        primary = self.primary_account
        if primary.method == AUTH_GITHUB_APP:
            meta = self._app_meta.get(primary.account_id) or {}
            return meta.get("account_login") or primary.user or None
        return primary.user or None

    def get_actor_label(self) -> str:
        """Return human-readable label of primary actor (without secrets)."""
        primary = self.primary_account
        if primary.method == AUTH_GITHUB_APP:
            owner = self.get_authenticated_owner() or "app"
            return f"github-app ({owner})"
        return f"{primary.method} ({primary.user or 'user'})"

    def invalidate_app_token(self, account_id: str | None = None) -> None:
        """Force regeneration of cached GitHub App installation token(s)."""
        if account_id:
            self._app_tokens.pop(account_id, None)
        else:
            self._app_tokens.clear()

    def resolve_account_id_for_repo(
        self, owner: str, repo: str, *, explicit_account_id: str | None = None
    ) -> str:
        """Resolve which account ID should serve owner/repo (implicit when 1 account)."""
        if not self.has_multiple_accounts:
            return self.default_account_id
        if explicit_account_id and explicit_account_id in self._accounts:
            return explicit_account_id
        repo_map = self._config.get(CONF_REPO_ACCOUNT_MAP) or {}
        if isinstance(repo_map, dict):
            key = f"{owner}/{repo}".lower()
            for mapped_repo, acct_id in repo_map.items():
                if (
                    str(mapped_repo).strip().lower() == key
                    and str(acct_id) in self._accounts
                ):
                    return str(acct_id)
        return self.default_account_id

    async def async_initialize(self) -> None:
        """Validate primary credentials on startup."""
        primary = self.primary_account
        if primary.method == AUTH_GITHUB_APP:
            await self._async_ensure_app_token(primary, refresh_scope=True)
        else:
            token = primary.token.strip()
            info = await async_validate_pat(self._session, token)
            if not primary.user and info.get("login"):
                primary.user = info["login"]
                self._config[CONF_GITHUB_USER] = info["login"]

    async def async_get_any_read_token(self) -> str | None:
        """Return a valid token for read-only public GitHub API calls if available."""
        for acct in self._accounts.values():
            try:
                if acct.method == AUTH_GITHUB_APP:
                    return await self._async_ensure_app_token(acct, refresh_scope=False)
                if acct.token.strip():
                    return acct.token.strip()
            except GitHubAuthError as err:
                LOGGER.debug(
                    "Account %s read token unavailable: %s", acct.account_id, err
                )
        return None

    async def async_get_token_for_repo(
        self,
        owner: str,
        repo: str,
        *,
        account_id: str | None = None,
    ) -> tuple[str, str]:
        """Return (token, actor_description) authorized for owner/repo."""
        full_repo = f"{owner}/{repo}".lower()
        chosen_id = self.resolve_account_id_for_repo(
            owner, repo, explicit_account_id=account_id
        )
        acct = self._accounts[chosen_id]

        if acct.method == AUTH_GITHUB_APP:
            app_token = await self._async_ensure_app_token(acct, refresh_scope=False)
            if self._app_covers_repo(acct.account_id, owner, full_repo):
                login = (self._app_meta.get(acct.account_id) or {}).get(
                    "account_login"
                ) or "bot"
                return app_token, f"github_app:{login}"
            for alt_id, alt in self._accounts.items():
                if (
                    alt_id != chosen_id
                    and alt.method in (AUTH_PAT, AUTH_DEVICE_FLOW)
                    and alt.token.strip()
                ):
                    return alt.token.strip(), f"fallback:{alt.user or alt.account_id}"
            raise RepoNotAuthorizedError(
                f"GitHub App is not installed on {owner}/{repo} and no fallback auth is configured"
            )

        token = acct.token.strip()
        if not token:
            raise GitHubReauthRequiredError(
                f"Missing GitHub authentication token for account {acct.account_id}"
            )
        return token, f"{acct.method}:{acct.user or acct.account_id}"

    def _app_covers_repo(
        self, account_id: str, owner: str, full_repo_lower: str
    ) -> bool:
        """Check whether the GitHub App installation covers owner/repo."""
        meta = self._app_meta.get(account_id) or {}
        if (
            meta.get("repository_selection") == "all"
            and meta.get("account_login")
            and owner.lower() == str(meta["account_login"]).lower()
        ):
            return True
        return full_repo_lower in self._app_installed_repos.get(account_id, set())

    async def _async_ensure_app_token(
        self, acct: GitHubAccount, *, refresh_scope: bool
    ) -> str:
        """Mint or return cached GitHub App installation token for an account."""
        async with self._lock:
            now = datetime.now(UTC)
            cached = self._app_tokens.get(acct.account_id)
            if (
                cached
                and now < (cached[1] - timedelta(minutes=5))
                and not refresh_scope
            ):
                return cached[0]

            meta = await async_validate_github_app(
                self._session,
                acct.app_id,
                acct.private_key,
                acct.installation_id or None,
            )
            self._app_meta[acct.account_id] = meta
            if meta.get("account_login"):
                acct.user = meta["account_login"]

            app_jwt = build_app_jwt(acct.app_id, acct.private_key)
            async with self._session.post(
                f"{GITHUB_API_BASE}/app/installations/{meta['installation_id']}/access_tokens",
                headers=_github_headers(app_jwt, bearer_jwt=True),
                json={},
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status in (401, 403):
                    raise GitHubReauthRequiredError(
                        "GitHub App failed to mint installation token"
                    )
                if resp.status >= 400:
                    raise GitHubAuthError(
                        f"Installation token creation failed with HTTP {resp.status}"
                    )
                data: dict[str, Any] = await resp.json()

            token = str(data.get("token", ""))
            if not token:
                raise GitHubAuthError("GitHub App returned empty installation token")
            self._app_tokens[acct.account_id] = (token, now + timedelta(minutes=58))

            loaded_at = self._app_scope_loaded_at.get(acct.account_id)
            should_load_scope = (
                refresh_scope
                or loaded_at is None
                or (now - loaded_at) > timedelta(hours=1)
            )
            if should_load_scope and meta["repository_selection"] != "all":
                await self._async_refresh_installed_repos(acct.account_id, token)
            elif should_load_scope:
                self._app_scope_loaded_at[acct.account_id] = now
            return token

    async def _async_refresh_installed_repos(self, account_id: str, token: str) -> None:
        """Fetch paginated list of repositories accessible to the installation."""
        repos: set[str] = set()
        page = 1
        while page <= 10:
            async with self._session.get(
                f"{GITHUB_API_BASE}/installation/repositories",
                headers=_github_headers(token),
                params={"per_page": 100, "page": page},
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status >= 400:
                    break
                payload: dict[str, Any] = await resp.json()
                items = payload.get("repositories") or []
                for item in items:
                    full_name = item.get("full_name")
                    if full_name:
                        repos.add(str(full_name).lower())
                if len(items) < 100:
                    break
                page += 1
        self._app_installed_repos[account_id] = repos
        self._app_scope_loaded_at[account_id] = datetime.now(UTC)
