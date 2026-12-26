"""Pure async GitHub Git Data API engine for HA config backup & validated pull."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .backup_auth import async_get_backup_token
from .config_backup_git import (
    async_api_call,
    async_commit_and_advance_ref,
    async_fetch_commit_files,
    async_upload_changed_blobs,
    compute_local_digest,
)
from .config_backup_io import (
    RELOAD_DOMAIN_MAP,
    ConfigBackupResult,
    ConfigPullResult,
    build_tar_gz,
    split_repo,
)
from .config_backup_sync import _ConfigBackupSyncMixin
from .config_filter import (
    DEFAULT_PULL_EXCLUDE_PATTERNS,
    collect_sanitized_config_files,
)
from .const import (
    AUTH_DEVICE_FLOW,
    CONF_BACKUP_AUTH_SOURCE,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_EXCLUDE_PATTERNS,
    CONF_BACKUP_INCLUDE_PATTERNS,
    CONF_BACKUP_PRIVATE_REPO,
    CONF_BACKUP_PULL_EXCLUDE_PATTERNS,
    CONF_BACKUP_REPO,
    CONF_BACKUP_SECRET_ACTION,
    CONF_BACKUP_USE_GITIGNORE,
    DEFAULT_BACKUP_BRANCH,
    DEFAULT_BACKUP_SECRET_ACTION,
    DEFAULT_BACKUP_USE_GITIGNORE,
    DOMAIN,
    LOGGER,
)
from .github_client_cache import GitHubRateLimitError
from .profiles.config_backup import PROFILE_CONFIG_BACKUP

__all__ = [
    "RELOAD_DOMAIN_MAP",
    "ConfigBackupManager",
    "ConfigBackupResult",
    "ConfigPullResult",
]


class ConfigBackupManager(_ConfigBackupSyncMixin):
    """Manages sanitized HA config backups and validated pulls via centralized GitHubClient."""

    def __init__(self, hass: HomeAssistant, coordinator: Any) -> None:
        self.hass = hass
        self.coordinator = coordinator
        self.sync_status: str = "disabled"
        self.last_backup_at: str | None = None
        self.last_backup_sha: str | None = None
        self.last_backup_files: int = 0
        self.last_synced_sha: str | None = None
        self.last_local_digest: str | None = None
        self.last_error: str | None = None
        self.rate_limit_reset_at: str | None = None
        self._head_etag: str | None = None

    def load_persisted_state(self) -> None:
        """Restore persisted sync/backup SHAs and cooldown state from coordinator store."""
        store = getattr(self.coordinator, "store", None)
        raw = getattr(store, "config_backup_state", None) if store is not None else None
        if not isinstance(raw, dict):
            return
        self.last_synced_sha = raw.get("last_synced_sha") or self.last_synced_sha
        self.last_backup_sha = raw.get("last_backup_sha") or self.last_backup_sha
        self.last_backup_at = raw.get("last_backup_at") or self.last_backup_at
        self.last_local_digest = raw.get("last_local_digest") or self.last_local_digest
        self.rate_limit_reset_at = (
            raw.get("rate_limit_reset_at") or self.rate_limit_reset_at
        )
        if raw.get("last_backup_files") is not None:
            self.last_backup_files = int(raw.get("last_backup_files") or 0)
        self._head_etag = raw.get("head_etag") or self._head_etag

    def _persist_state(self) -> None:
        store = getattr(self.coordinator, "store", None)
        if store is None or not hasattr(store, "config_backup_state"):
            return
        store.config_backup_state = {
            "last_synced_sha": self.last_synced_sha,
            "last_backup_sha": self.last_backup_sha,
            "last_backup_at": self.last_backup_at,
            "last_backup_files": self.last_backup_files,
            "last_local_digest": self.last_local_digest,
            "rate_limit_reset_at": self.rate_limit_reset_at,
            "head_etag": self._head_etag,
        }
        store.dirty = True

    def _is_rate_limit_cooling_down(self) -> bool:
        if not self.rate_limit_reset_at:
            return False
        try:
            reset_dt = datetime.fromisoformat(
                self.rate_limit_reset_at.replace("Z", "+00:00")
            )
            if reset_dt.tzinfo is None:
                reset_dt = reset_dt.replace(tzinfo=UTC)
        except ValueError:
            self.rate_limit_reset_at = None
            return False
        if datetime.now(UTC) < reset_dt:
            return True
        self.rate_limit_reset_at = None
        return False

    def _record_rate_limit(self, err: GitHubRateLimitError) -> None:
        self.sync_status = "rate_limited"
        self.last_error = str(err)
        self.rate_limit_reset_at = err.reset_at.isoformat() if err.reset_at else None
        self._persist_state()
        LOGGER.info(
            "Config backup deferred due to GitHub rate limit (reset_at=%s)",
            self.rate_limit_reset_at or "unknown",
        )

    @property
    def is_enabled(self) -> bool:
        return PROFILE_CONFIG_BACKUP in (
            self.coordinator.active_profiles or []
        ) and bool(str(self.coordinator.config.get(CONF_BACKUP_REPO) or "").strip())

    def _cfg(self) -> dict[str, Any]:
        return dict(self.coordinator.config or {})

    def _branch(self) -> str:
        return str(self._cfg().get(CONF_BACKUP_BRANCH) or DEFAULT_BACKUP_BRANCH).strip()

    def _auth_source(self) -> str:
        return str(self._cfg().get(CONF_BACKUP_AUTH_SOURCE) or AUTH_DEVICE_FLOW).strip()

    def _pull_exclude_patterns(self) -> list[str]:
        extra = list(self._cfg().get(CONF_BACKUP_PULL_EXCLUDE_PATTERNS) or [])
        return [*DEFAULT_PULL_EXCLUDE_PATTERNS, *extra]

    def _token_cache(self) -> Any:
        return getattr(getattr(self.coordinator, "github", None), "token_cache", None)

    def _collect_local(self, remote_blobs: dict[str, str] | None = None) -> Any:
        cfg = self._cfg()
        return collect_sanitized_config_files(
            Path(self.hass.config.config_dir),
            use_gitignore=bool(
                cfg.get(CONF_BACKUP_USE_GITIGNORE, DEFAULT_BACKUP_USE_GITIGNORE)
            ),
            extra_include=list(cfg.get(CONF_BACKUP_INCLUDE_PATTERNS) or []),
            extra_exclude=list(cfg.get(CONF_BACKUP_EXCLUDE_PATTERNS) or []),
            redactor=self.coordinator.redactor,
            secret_action=str(
                cfg.get(CONF_BACKUP_SECRET_ACTION) or DEFAULT_BACKUP_SECRET_ACTION
            ),
            remote_blobs=remote_blobs,
        )

    async def _api_json(
        self,
        _session: Any,
        method: str,
        path: str,
        token: str,
        *,
        payload: dict[str, Any] | None = None,
        etag: str | None = None,
    ) -> tuple[int, Any, str | None]:
        return await async_api_call(
            self.coordinator.github,
            method,
            path,
            token,
            payload=payload,
            etag=etag,
            stale_on_rate_limit=False,
        )

    async def _get_token(self, *, require_write: bool) -> tuple[str, str]:
        cfg = self._cfg()
        return await async_get_backup_token(
            self.hass,
            self.coordinator.auth,
            async_get_clientsession(self.hass),
            auth_source=self._auth_source(),
            private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
            require_write=require_write,
            token_cache=self._token_cache(),
        )

    async def async_backup_config(
        self,
        *,
        reason: str = "manual",
        backup_id: str | None = None,
        head_sha: str | None = None,
    ) -> ConfigBackupResult:
        """Collect sanitized HA config files and push an atomic commit via Git Data API."""
        owner, repo = split_repo(str(self._cfg().get(CONF_BACKUP_REPO) or ""))
        branch = self._branch()
        token, actor = await self._get_token(require_write=True)
        gh = self.coordinator.github
        if head_sha is None:
            _, ref_data, _ = await self._api_json(
                None, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{branch}", token
            )
            head_sha = str(ref_data["object"]["sha"])
        _, commit_data, _ = await self._api_json(
            None, "GET", f"/repos/{owner}/{repo}/git/commits/{head_sha}", token
        )
        base_tree_sha = str(commit_data["tree"]["sha"])
        _, tree_data, _ = await self._api_json(
            None,
            "GET",
            f"/repos/{owner}/{repo}/git/trees/{base_tree_sha}?recursive=1",
            token,
        )
        remote_blobs = {
            str(item["path"]): str(item["sha"])
            for item in (tree_data.get("tree") or [])
            if item.get("type") == "blob"
        }
        collection = await self.hass.async_add_executor_job(
            self._collect_local, remote_blobs
        )
        local_digest = compute_local_digest(collection.files)
        tree_entries = await async_upload_changed_blobs(
            gh, owner, repo, token, collection.files, remote_blobs
        )
        if not tree_entries:
            self.sync_status = "synced"
            self.last_synced_sha = head_sha
            self.last_local_digest = local_digest
            self.last_backup_files = len(collection.files)
            self.last_error = None
            self.rate_limit_reset_at = None
            self._persist_state()
            ir.async_delete_issue(self.hass, DOMAIN, "config_backup_leak_blocked")
            return ConfigBackupResult(
                False, head_sha, len(collection.files), 0, "No config changes detected"
            )
        suffix = f" [backup_id:{backup_id}]" if backup_id else ""
        msg = f"chore(backup): Home Assistant config backup ({reason}, {len(tree_entries)} changed via {actor}){suffix}"
        new_sha = await async_commit_and_advance_ref(
            gh,
            owner,
            repo,
            branch,
            token,
            head_sha=head_sha,
            base_tree_sha=base_tree_sha,
            tree_entries=tree_entries,
            message=msg,
        )
        self.last_backup_sha = new_sha
        self.last_synced_sha = new_sha
        self.last_local_digest = local_digest
        self.last_backup_at = datetime.now(UTC).isoformat()
        self.last_backup_files = len(collection.files)
        self.sync_status = "synced"
        self.last_error = None
        self.rate_limit_reset_at = None
        self._head_etag = None
        self._persist_state()
        ir.async_delete_issue(self.hass, DOMAIN, "config_backup_leak_blocked")
        return ConfigBackupResult(
            True, new_sha, len(collection.files), len(tree_entries), msg
        )

    async def async_list_backup_commits(self, limit: int = 20) -> list[dict[str, Any]]:
        """List recent commits from the backup branch."""
        owner, repo = split_repo(str(self._cfg().get(CONF_BACKUP_REPO) or ""))
        token, _ = await self._get_token(require_write=False)
        _, data, _ = await self._api_json(
            None,
            "GET",
            f"/repos/{owner}/{repo}/commits?sha={self._branch()}&per_page={max(1, min(limit, 50))}",
            token,
        )
        return list(data) if isinstance(data, list) else []

    async def async_download_commit_tar(self, commit_sha: str) -> bytes:
        files = await self._async_fetch_commit_files(commit_sha)
        return await self.hass.async_add_executor_job(build_tar_gz, files)

    async def _async_fetch_commit_files(self, commit_sha: str) -> dict[str, bytes]:
        owner, repo = split_repo(str(self._cfg().get(CONF_BACKUP_REPO) or ""))
        token, _ = await self._get_token(require_write=False)
        return await async_fetch_commit_files(
            self.coordinator.github,
            owner,
            repo,
            commit_sha,
            token,
            self._pull_exclude_patterns(),
        )

