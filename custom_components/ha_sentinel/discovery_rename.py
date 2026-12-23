"""Repository rename/transfer resolution helper for HA Sentinel discovery."""

from __future__ import annotations

from typing import Any

from .const import (
    CONF_OWNER_ALLOWLIST,
    CONF_OWNER_FILTER_MODE,
    CONF_TARGET_OVERRIDES,
    DEFAULT_OWNER_FILTER_MODE,
    LOGGER,
    OFFICIAL_OWNER,
    OWNER_FILTER_MANUAL,
    OWNER_FILTER_OFFICIAL_AND_SELF,
    OWNER_FILTER_SELF,
)
from .github_client import GitHubClient
from .models import TargetInfo, TargetOverride


def _norm_owners(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x).strip().lower() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        return [part.strip().lower() for part in raw.split(",") if part.strip()]
    return []


async def async_resolve_renamed_repos(
    targets: dict[str, TargetInfo],
    github_client: GitHubClient,
    config: dict[str, Any],
    authenticated_owner: str | None,
) -> dict[str, tuple[str, str]]:
    """Resolve GitHub 301-renamed/transferred repositories to their canonical owner/repo."""
    filter_mode = str(config.get(CONF_OWNER_FILTER_MODE, DEFAULT_OWNER_FILTER_MODE))
    allowlist = set(_norm_owners(config.get(CONF_OWNER_ALLOWLIST)))
    if filter_mode in (OWNER_FILTER_SELF, OWNER_FILTER_OFFICIAL_AND_SELF):
        allowlist = (
            {authenticated_owner.strip().lower()} if authenticated_owner else set()
        )
    elif filter_mode == OWNER_FILTER_MANUAL:
        allowlist = set()
    raw_overrides = config.get(CONF_TARGET_OVERRIDES) or {}

    renamed: dict[str, tuple[str, str]] = {}
    for target in targets.values():
        if not target.repo_owner or not target.repo_name:
            continue
        old_full = f"{target.repo_owner}/{target.repo_name}"
        info = await github_client.async_get_repo_info(
            target.repo_owner, target.repo_name
        )
        if not isinstance(info, dict):
            continue
        canonical_full = str(info.get("full_name") or "").strip()
        if not canonical_full or "/" not in canonical_full:
            continue
        if canonical_full.lower() != old_full.lower():
            new_owner, new_repo = canonical_full.split("/", 1)
            target.repo_owner = new_owner
            target.repo_name = new_repo
            target.repo_url = str(
                info.get("html_url") or f"https://github.com/{new_owner}/{new_repo}"
            )
            target.is_faserf = new_owner.strip().lower() == OFFICIAL_OWNER.lower()
            if target.is_faserf:
                target.is_official = True
            owner_matched = bool(
                new_owner.lower() in allowlist
                or (
                    filter_mode == OWNER_FILTER_OFFICIAL_AND_SELF
                    and (target.is_faserf or target.is_official)
                )
            )
            target.owner_matched = owner_matched
            override = TargetOverride.from_dict(raw_overrides.get(target.target_key))
            if override.enabled is None and filter_mode != OWNER_FILTER_MANUAL:
                target.enabled = owner_matched
            renamed[target.target_key] = (old_full, f"{new_owner}/{new_repo}")
            LOGGER.info(
                "Auto-updated renamed GitHub repository for %s: %s -> %s",
                target.target_key,
                old_full,
                f"{new_owner}/{new_repo}",
            )
    return renamed
