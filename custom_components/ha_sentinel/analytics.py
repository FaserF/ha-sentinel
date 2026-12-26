"""Anonymous opt-in GitHub Discussions analytics collector & reporter."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import aiohttp
from homeassistant.const import EntityCategory
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.util.hass_dict import HassKey

from .auth import GitHubAuthError, GitHubAuthManager
from .catalog_loader import CatalogLoader
from .const import (
    ANALYTICS_DISCUSSION_CATEGORY,
    ANALYTICS_MARKER_PREFIX,
    DOMAIN,
    GITHUB_GRAPHQL_URL,
    LOGGER,
    OFFICIAL_OWNER,
    OFFICIAL_REPO_NAME,
    TARGET_INTEGRATION,
)
from .models import TargetInfo
from .state_store import ReporterStateStore

AnalyticsProviderFn = Callable[
    [HomeAssistant, list[Any]], Awaitable[dict[str, Any]] | dict[str, Any]
]
DATA_ANALYTICS_PROVIDERS: HassKey[dict[str, AnalyticsProviderFn]] = HassKey(
    f"{DOMAIN}_analytics_providers"
)

_QUERY_DISCUSSIONS = """
query($owner: String!, $repo: String!) {
  repository(owner: $owner, name: $repo) {
    id
    discussionCategories(first: 20) {
      nodes { id name }
    }
    discussions(first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      nodes {
        id
        number
        title
        category { name }
      }
    }
  }
}
"""

_QUERY_DISCUSSION_COMMENTS = """
query($owner: String!, $repo: String!, $number: Int!) {
  repository(owner: $owner, name: $repo) {
    discussion(number: $number) {
      id
      comments(first: 100) {
        nodes { id body }
      }
    }
  }
}
"""

_MUTATION_CREATE_DISCUSSION = """
mutation($repoId: ID!, $catId: ID!, $title: String!, $body: String!) {
  createDiscussion(input: {
    repositoryId: $repoId,
    categoryId: $catId,
    title: $title,
    body: $body
  }) {
    discussion { id number }
  }
}
"""

_MUTATION_ADD_COMMENT = """
mutation($discussionId: ID!, $body: String!) {
  addDiscussionComment(input: {discussionId: $discussionId, body: $body}) {
    comment { id }
  }
}
"""

_MUTATION_UPDATE_COMMENT = """
mutation($commentId: ID!, $body: String!) {
  updateDiscussionComment(input: {commentId: $commentId, body: $body}) {
    comment { id }
  }
}
"""


def async_register_analytics_provider(
    hass: HomeAssistant, domain: str, provider: AnalyticsProviderFn
) -> Callable[[], None]:
    """Universal hook allowing custom integrations to register safe anonymous counters."""
    providers = hass.data.setdefault(DATA_ANALYTICS_PROVIDERS, {})
    key = domain.strip().lower()
    providers[key] = provider

    def _unregister() -> None:
        current = hass.data.get(DATA_ANALYTICS_PROVIDERS)
        if isinstance(current, dict) and current.get(key) is provider:
            current.pop(key, None)

    return _unregister


def count_main_entities(hass: HomeAssistant, domain: str) -> int:
    """Count active primary (non-diagnostic, non-config, non-disabled) entities for domain."""
    try:
        entries = list(hass.config_entries.async_entries(domain))
    except (AttributeError, KeyError, RuntimeError, TypeError) as err:
        LOGGER.debug("Could not list config entries for %s: %s", domain, err)
        return 0
    if not entries:
        return 0
    entry_ids = {e.entry_id for e in entries if getattr(e, "entry_id", None)}
    try:
        ent_reg = er.async_get(hass)
    except (AttributeError, KeyError, RuntimeError, TypeError) as err:
        LOGGER.debug("Entity registry unavailable for %s count: %s", domain, err)
        return 0
    count = 0
    for eid in entry_ids:
        for entity in er.async_entries_for_config_entry(ent_reg, eid):
            if entity.disabled_by is not None:
                continue
            if entity.entity_category in (
                EntityCategory.DIAGNOSTIC,
                EntityCategory.CONFIG,
            ):
                continue
            count += 1
    return count


def _sanitize_custom_counters(raw: Any) -> dict[str, int | float | bool | str]:
    """Keep strictly safe primitive anonymous counters (max 20 keys, bounded strings)."""
    if not isinstance(raw, dict):
        return {}
    safe: dict[str, int | float | bool | str] = {}
    for idx, (k, v) in enumerate(raw.items()):
        if idx >= 20:
            break
        key = str(k).strip()[:64]
        if not key or any(
            secret_word in key.lower()
            for secret_word in (
                "token",
                "secret",
                "pass",
                "key",
                "email",
                "host",
                "ip",
                "url",
            )
        ):
            continue
        if isinstance(v, (bool, int, float)):
            safe[key] = v
        elif isinstance(v, str) and len(v.strip()) <= 64:
            safe[key] = v.strip()
    return safe


async def async_collect_anonymous_metrics(
    hass: HomeAssistant,
    target: TargetInfo,
    instance_id: str,
) -> dict[str, Any]:
    """Collect strictly anonymous default + optional integration-provided counters."""
    domain = target.short_name
    payload: dict[str, Any] = {
        "schema": "ha-sentinel-analytics-v1",
        "instance_id": instance_id,
        "domain": domain,
        "repository": target.full_repo or "",
        "integration_version": target.version,
        "ha_version": HA_VERSION,
        "main_entities_count": count_main_entities(hass, domain),
        "analytics_opt_in": True,
        "auto_issue_opt_in": bool(target.enabled),
        "reported_at": datetime.now(UTC).isoformat(),
    }

    providers = hass.data.get(DATA_ANALYTICS_PROVIDERS)
    if isinstance(providers, dict) and domain.lower() in providers:
        try:
            entries = list(hass.config_entries.async_entries(domain))
            res = providers[domain.lower()](hass, entries)
            if hasattr(res, "__await__"):
                res = await res
            custom = _sanitize_custom_counters(res)
            if custom:
                payload["custom_metrics"] = custom
        except Exception as err:
            LOGGER.debug("Optional analytics provider for %s failed: %s", domain, err)

    return payload


def format_analytics_comment(payload: dict[str, Any]) -> str:
    """Format an anonymous analytics payload as a machine-parseable Discussion comment."""
    instance_id = str(payload.get("instance_id") or "")
    domain = str(payload.get("domain") or "")
    marker = (
        f"<!-- {ANALYTICS_MARKER_PREFIX} instance={instance_id} domain={domain} -->"
    )
    body_json = json.dumps(payload, indent=2, sort_keys=True)
    return f"{marker}\n```json\n{body_json}\n```"


class GitHubAnalyticsReporter:
    """Submits deduplicated in-place analytics comments to GitHub Discussions."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        auth: GitHubAuthManager,
        catalog: CatalogLoader,
        store: ReporterStateStore,
        *,
        owner: str = OFFICIAL_OWNER,
        repo: str = OFFICIAL_REPO_NAME,
    ) -> None:
        """Initialize GitHub Discussions analytics reporter."""
        self._session = session
        self._auth = auth
        self._catalog = catalog
        self._store = store
        self._owner = owner
        self._repo = repo
        self._discussion_cache: dict[str, tuple[str, int]] = {}

    async def _async_graphql(
        self, query: str, variables: dict[str, Any]
    ) -> dict[str, Any]:
        """Execute an authenticated GitHub GraphQL request."""
        token = await self._auth.async_get_any_read_token()
        if not token:
            raise GitHubAuthError("No GitHub token available for analytics reporting")
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "ha-sentinel",
        }
        async with self._session.post(
            GITHUB_GRAPHQL_URL,
            headers=headers,
            json={"query": query, "variables": variables},
            timeout=aiohttp.ClientTimeout(total=20),
        ) as resp:
            if resp.status >= 400:
                text = await resp.text()
                raise GitHubAuthError(
                    f"GitHub GraphQL failed ({resp.status}): {text[:200]}"
                )
            data: dict[str, Any] = await resp.json()
            if data.get("errors"):
                raise GitHubAuthError(f"GitHub GraphQL error: {data['errors'][0]}")
            return dict(data.get("data") or {})

    async def _async_find_or_create_discussion(
        self, target: TargetInfo
    ) -> tuple[str, int] | None:
        """Find or create the per-integration Analytics Discussion in ha-sentinel."""
        full_repo = (target.full_repo or target.short_name).strip()
        cache_key = full_repo.lower()
        if cache_key in self._discussion_cache:
            return self._discussion_cache[cache_key]

        expected_title = f"Analytics: {full_repo}"
        data = await self._async_graphql(
            _QUERY_DISCUSSIONS, {"owner": self._owner, "repo": self._repo}
        )
        repo_node = data.get("repository") or {}
        repo_id = str(repo_node.get("id") or "")
        discussions = ((repo_node.get("discussions") or {}).get("nodes")) or []
        for disc in discussions:
            if not isinstance(disc, dict):
                continue
            title = str(disc.get("title") or "").strip()
            if title.lower() == expected_title.lower():
                pair = (str(disc["id"]), int(disc["number"]))
                self._discussion_cache[cache_key] = pair
                return pair

        categories = ((repo_node.get("discussionCategories") or {}).get("nodes")) or []
        cat_id = ""
        for cat in categories:
            if (
                isinstance(cat, dict)
                and str(cat.get("name") or "").strip().lower()
                == ANALYTICS_DISCUSSION_CATEGORY.lower()
            ):
                cat_id = str(cat["id"])
                break
        if not cat_id and categories and isinstance(categories[0], dict):
            cat_id = str(categories[0].get("id") or "")
        if not repo_id or not cat_id:
            return None

        created = await self._async_graphql(
            _MUTATION_CREATE_DISCUSSION,
            {
                "repoId": repo_id,
                "catId": cat_id,
                "title": expected_title,
                "body": (
                    f"Automated anonymous HA Sentinel analytics thread for `{full_repo}`.\n\n"
                    "Each opted-in Home Assistant instance maintains a single comment "
                    "updated in-place keyed by its persistent Instance ID."
                ),
            },
        )
        disc_node = ((created.get("createDiscussion") or {}).get("discussion")) or {}
        if disc_node.get("id") and disc_node.get("number"):
            pair = (str(disc_node["id"]), int(disc_node["number"]))
            self._discussion_cache[cache_key] = pair
            return pair
        return None

    async def async_report_for_target(
        self,
        hass: HomeAssistant,
        target: TargetInfo,
        instance_id: str,
        *,
        force: bool = False,
    ) -> bool:
        """Report anonymous analytics for one opted-in integration if cooldown elapsed."""
        if (
            target.kind != TARGET_INTEGRATION
            or not target.analytics_supported
            or not target.analytics_enabled
            or not target.full_repo
        ):
            return False
        if not force and not self._store.is_analytics_due(target.short_name):
            return False

        payload = await async_collect_anonymous_metrics(hass, target, instance_id)
        comment_body = format_analytics_comment(payload)
        marker = f"{ANALYTICS_MARKER_PREFIX} instance={instance_id} domain={target.short_name}"

        try:
            disc = await self._async_find_or_create_discussion(target)
            if disc is None:
                LOGGER.debug(
                    "GitHub Discussions unavailable for %s/%s analytics",
                    self._owner,
                    self._repo,
                )
                return False
            disc_id, disc_num = disc

            comments_data = await self._async_graphql(
                _QUERY_DISCUSSION_COMMENTS,
                {"owner": self._owner, "repo": self._repo, "number": disc_num},
            )
            nodes = (
                ((comments_data.get("repository") or {}).get("discussion") or {}).get(
                    "comments"
                )
                or {}
            ).get("nodes") or []
            existing_comment_id: str | None = None
            for node in nodes:
                if isinstance(node, dict) and marker in str(node.get("body") or ""):
                    existing_comment_id = str(node["id"])
                    break

            if existing_comment_id:
                await self._async_graphql(
                    _MUTATION_UPDATE_COMMENT,
                    {"commentId": existing_comment_id, "body": comment_body},
                )
            else:
                await self._async_graphql(
                    _MUTATION_ADD_COMMENT,
                    {"discussionId": disc_id, "body": comment_body},
                )

            self._store.mark_analytics_sent(target.short_name)
            return True
        except Exception as err:
            LOGGER.debug(
                "Analytics reporting failed for %s: %s", target.short_name, err
            )
            return False

    async def async_report_due_targets(
        self,
        hass: HomeAssistant,
        targets: dict[str, TargetInfo],
        instance_id: str,
        *,
        force: bool = False,
    ) -> int:
        """Report analytics for all opted-in integrations whose cooldown has elapsed."""
        sent = 0
        for target in targets.values():
            if await self.async_report_for_target(
                hass, target, instance_id, force=force
            ):
                sent += 1
        return sent
