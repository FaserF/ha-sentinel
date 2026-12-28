"""GitHub OAuth Device Flow, PAT, App JWT, and account config helpers."""

from __future__ import annotations

import asyncio
import time
from typing import Any

import aiohttp
import jwt

from .const import (
    AUTH_DEVICE_FLOW,
    AUTH_NONE,
    AUTH_PAT,
    CONF_ACCOUNTS,
    CONF_APP_ID,
    CONF_AUTH_METHOD,
    CONF_FALLBACK_AUTH_METHOD,
    CONF_FALLBACK_TOKEN,
    CONF_FALLBACK_USER,
    CONF_GITHUB_TOKEN,
    CONF_GITHUB_USER,
    CONF_INSTALLATION_ID,
    CONF_OAUTH_CLIENT_ID,
    CONF_PRIVATE_KEY,
    DEFAULT_AUTH_METHOD,
    DEFAULT_OAUTH_SCOPES,
    GITHUB_API_BASE,
)
from .models import GitHubAccount

DEVICE_CODE_URL = "https://github.com/login/device/code"
DEVICE_TOKEN_URL = "https://github.com/login/oauth/access_token"


class GitHubAuthError(Exception):
    """Base error for GitHub authentication failures."""

    def __init__(self, message: str, *, error_code: str = "auth_error") -> None:
        """Initialize auth error with optional machine-readable error code."""
        super().__init__(message)
        self.error_code = error_code


class GitHubReauthRequiredError(GitHubAuthError):
    """Raised when stored credentials are invalid or revoked."""


class RepoNotAuthorizedError(GitHubAuthError):
    """Raised when configured credentials have no permission for target repo."""


def _github_headers(
    token: str | None = None, *, bearer_jwt: bool = False
) -> dict[str, str]:
    """Build standard GitHub REST API headers."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ha-sentinel",
    }
    if token:
        scheme = "Bearer" if bearer_jwt else "token"
        headers["Authorization"] = f"{scheme} {token}"
    return headers


async def async_request_device_code(
    session: aiohttp.ClientSession,
    client_id: str,
    scope: str = DEFAULT_OAUTH_SCOPES,
) -> dict[str, Any]:
    """Initiate GitHub OAuth Device Flow and return verification details."""
    if not client_id.strip():
        raise GitHubAuthError(
            "OAuth Client ID is required for Device Flow",
            error_code="missing_client_id",
        )

    async with session.post(
        DEVICE_CODE_URL,
        headers={"Accept": "application/json", "User-Agent": "ha-sentinel"},
        data={"client_id": client_id.strip(), "scope": scope},
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        data: dict[str, Any] = await resp.json()
        if resp.status >= 400 or "error" in data:
            err = str(data.get("error") or f"http_{resp.status}")
            msg = data.get("error_description") or err
            raise GitHubAuthError(f"Device code request failed: {msg}", error_code=err)
        return data


async def async_poll_device_token(
    session: aiohttp.ClientSession,
    client_id: str,
    device_code: str,
    interval: int = 5,
    timeout_seconds: int = 900,
) -> str:
    """Poll GitHub OAuth Device Flow handling pending, slow_down, expired, and denied."""
    deadline = time.monotonic() + timeout_seconds
    wait_seconds = max(1, interval)
    while time.monotonic() < deadline:
        await asyncio.sleep(wait_seconds)
        try:
            async with session.post(
                DEVICE_TOKEN_URL,
                headers={"Accept": "application/json", "User-Agent": "ha-sentinel"},
                data={
                    "client_id": client_id.strip(),
                    "device_code": device_code,
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                },
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                data: dict[str, Any] = await resp.json()
        except (aiohttp.ClientError, TimeoutError):
            continue
        if "access_token" in data:
            return str(data["access_token"])
        err = str(data.get("error") or "")
        if err == "authorization_pending":
            continue
        if err == "slow_down":
            next_interval = data.get("interval")
            wait_seconds = (
                int(next_interval)
                if isinstance(next_interval, int) and next_interval > wait_seconds
                else wait_seconds + 5
            )
            continue
        if err == "expired_token":
            raise GitHubAuthError(
                "GitHub Device Flow code expired before authorization",
                error_code="expired_token",
            )
        if err == "access_denied":
            raise GitHubAuthError(
                "GitHub Device Flow authorization was denied by user",
                error_code="access_denied",
            )
        desc = data.get("error_description") or err or f"HTTP {resp.status}"
        raise GitHubAuthError(
            f"GitHub Device Flow failed: {desc}",
            error_code=err or "device_flow_error",
        )

    raise GitHubAuthError(
        "GitHub Device Flow timed out before user authorization",
        error_code="expired_token",
    )


async def async_validate_pat(
    session: aiohttp.ClientSession,
    token: str,
) -> dict[str, Any]:
    """Validate a GitHub PAT or OAuth token and return account metadata."""
    clean_token = token.strip()
    if not clean_token:
        raise GitHubAuthError("GitHub token cannot be empty")

    async with session.get(
        f"{GITHUB_API_BASE}/user",
        headers=_github_headers(clean_token),
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        if resp.status == 401:
            raise GitHubReauthRequiredError("GitHub token was rejected (unauthorized)")
        if resp.status == 403:
            remaining = resp.headers.get("X-RateLimit-Remaining", "")
            reset_at = resp.headers.get("X-RateLimit-Reset", "")
            if remaining == "0":
                raise GitHubAuthError(
                    f"GitHub API rate limit exceeded (reset_at={reset_at or 'unknown'})",
                    error_code="rate_limit",
                )
            raise GitHubReauthRequiredError("GitHub token was rejected (403 forbidden)")
        if resp.status >= 400:
            raise GitHubAuthError(f"GitHub token check failed with HTTP {resp.status}")
        data: dict[str, Any] = await resp.json()
        scopes_raw = resp.headers.get("X-OAuth-Scopes", "")
        scopes = [s.strip() for s in scopes_raw.split(",") if s.strip()]
        return {"login": str(data.get("login", "")), "scopes": scopes}


def build_app_jwt(app_id: str, private_key_pem: str) -> str:
    """Create a short-lived RS256 JWT for GitHub App authentication."""
    now = int(time.time())
    payload = {"iat": now - 60, "exp": now + 540, "iss": str(app_id).strip()}
    return str(jwt.encode(payload, private_key_pem.strip(), algorithm="RS256"))


async def async_validate_github_app(
    session: aiohttp.ClientSession,
    app_id: str,
    private_key_pem: str,
    installation_id: str | int | None = None,
) -> dict[str, Any]:
    """Validate GitHub App credentials and resolve installation details."""
    if not str(app_id).strip() or "BEGIN" not in private_key_pem:
        raise GitHubAuthError("Valid App ID and PEM private key are required")

    try:
        app_jwt = build_app_jwt(str(app_id), private_key_pem)
    except Exception as err:
        raise GitHubAuthError("Invalid GitHub App private key PEM") from err

    async with session.get(
        f"{GITHUB_API_BASE}/app",
        headers=_github_headers(app_jwt, bearer_jwt=True),
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        if resp.status in (401, 403):
            raise GitHubReauthRequiredError("GitHub App JWT rejected")
        if resp.status >= 400:
            raise GitHubAuthError(f"GitHub App lookup failed with HTTP {resp.status}")
        app_info: dict[str, Any] = await resp.json()

    async with session.get(
        f"{GITHUB_API_BASE}/app/installations",
        headers=_github_headers(app_jwt, bearer_jwt=True),
        timeout=aiohttp.ClientTimeout(total=15),
    ) as resp:
        if resp.status >= 400:
            raise GitHubAuthError(
                f"Failed to list GitHub App installations ({resp.status})"
            )
        installations: list[dict[str, Any]] = await resp.json()

    if not installations:
        raise GitHubAuthError("GitHub App has no active installations")

    chosen: dict[str, Any] | None = None
    wanted_id = str(installation_id).strip() if installation_id else ""
    if wanted_id:
        for inst in installations:
            if str(inst.get("id")) == wanted_id:
                chosen = inst
                break
        if chosen is None:
            raise GitHubAuthError(f"GitHub App installation {wanted_id} not found")
    else:
        chosen = installations[0]

    return {
        "app_slug": str(app_info.get("slug", "")),
        "app_name": str(app_info.get("name", "")),
        "installation_id": str(int(chosen["id"])),
        "account_login": str((chosen.get("account") or {}).get("login", "")),
        "repository_selection": str(chosen.get("repository_selection", "selected")),
    }


def extract_accounts_from_config(config: dict[str, Any]) -> dict[str, GitHubAccount]:
    """Normalize primary, fallback, and explicit multi-account config into a dict."""
    accounts: dict[str, GitHubAccount] = {}
    raw_accounts = config.get(CONF_ACCOUNTS)
    if isinstance(raw_accounts, list):
        for item in raw_accounts:
            if isinstance(item, dict):
                acct = GitHubAccount.from_dict(item)
                accounts[acct.account_id] = acct
    elif isinstance(raw_accounts, dict):
        for acct_id, item in raw_accounts.items():
            if isinstance(item, dict):
                acct = GitHubAccount.from_dict({"account_id": acct_id, **item})
                accounts[acct.account_id] = acct

    if not accounts:
        method = str(config.get(CONF_AUTH_METHOD, DEFAULT_AUTH_METHOD))
        primary = GitHubAccount(
            account_id="primary",
            method=method,
            user=str(config.get(CONF_GITHUB_USER) or ""),
            token=str(config.get(CONF_GITHUB_TOKEN) or ""),
            oauth_client_id=str(config.get(CONF_OAUTH_CLIENT_ID) or ""),
            app_id=str(config.get(CONF_APP_ID) or ""),
            installation_id=str(config.get(CONF_INSTALLATION_ID) or ""),
            private_key=str(config.get(CONF_PRIVATE_KEY) or ""),
        )
        accounts[primary.account_id] = primary
        fb_method = str(config.get(CONF_FALLBACK_AUTH_METHOD, AUTH_NONE))
        fb_token = str(config.get(CONF_FALLBACK_TOKEN, "")).strip()
        if fb_method in (AUTH_PAT, AUTH_DEVICE_FLOW) and fb_token:
            accounts["fallback"] = GitHubAccount(
                account_id="fallback",
                method=fb_method,
                user=str(config.get(CONF_FALLBACK_USER) or "fallback"),
                token=fb_token,
            )
    return accounts
