"""Pure async GitHub Git Data API engine for HA config backup & validated pull."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homeassistant.config import async_check_ha_config_file
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .backup_auth import async_get_backup_token
from .config_backup_git import (
    async_api_call,
    async_commit_and_advance_ref,
    async_fetch_commit_files,
    async_reload_domains,
    async_upload_changed_blobs,
    compute_local_digest,
)
from .config_backup_io import (
    RELOAD_DOMAIN_MAP,
    ConfigBackupResult,
    ConfigPullResult,
    build_tar_gz,
    restore_rollback,
    split_repo,
    write_files_with_rollback,
)
from .config_filter import (
    DEFAULT_PULL_EXCLUDE_PATTERNS,
    ConfigSecretLeakError,
    collect_sanitized_config_files,
)
from .const import (
    AUTH_DEVICE_FLOW,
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


class ConfigBackupManager:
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

    async def async_check_remote_updates(self) -> str:
        """Poll remote branch HEAD with ETag caching and rate-limit cooldown guard."""
        if not self.is_enabled:
            self.sync_status = "disabled"
            return self.sync_status
        if self._is_rate_limit_cooling_down():
            self.sync_status = "rate_limited"
            return self.sync_status
        cfg = self._cfg()
        owner, repo, branch = "", "", self._branch()
        try:
            owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
            token, _ = await self._get_token(require_write=False)
            status, data, new_etag = await self._api_json(
                None,
                "GET",
                f"/repos/{owner}/{repo}/commits/{branch}",
                token,
                etag=self._head_etag,
            )
            self._head_etag = new_etag
            self.rate_limit_reset_at = None
            ir.async_delete_issue(self.hass, DOMAIN, "config_backup_auth_failed")
            if status == 304:
                self.last_error = None
                self.sync_status = (
                    "synced" if self.last_synced_sha else self.sync_status
                )
                return self.sync_status
            remote_sha = str(data["sha"])
            if not self.last_synced_sha or remote_sha == self.last_synced_sha:
                self.last_synced_sha = remote_sha
                self.sync_status = "synced"
                self.last_error = None
                self._persist_state()
                return self.sync_status
            self.sync_status = "remote_ahead"
            pull_mode = str(cfg.get(CONF_BACKUP_PULL_MODE) or DEFAULT_BACKUP_PULL_MODE)
            if pull_mode == "auto":
                await self.async_pull_config(commit_sha=remote_sha)
            elif pull_mode == "approval":
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    "config_pull_available",
                    is_fixable=True,
                    is_persistent=True,
                    severity=ir.IssueSeverity.WARNING,
                    translation_key="config_pull_available",
                    translation_placeholders={
                        "repo": f"{owner}/{repo}",
                        "branch": branch,
                        "sha": remote_sha[:7],
                    },
                    data={
                        "kind": "config_pull_available",
                        "repo": f"{owner}/{repo}",
                        "branch": branch,
                        "sha": remote_sha[:7],
                        "full_sha": remote_sha,
                    },
                )
            return self.sync_status
        except GitHubRateLimitError as err:
            self._record_rate_limit(err)
            return self.sync_status
        except Exception as err:
            err_msg = str(err)
            prev_err = self.last_error
            self.sync_status = "error"
            self.last_error = err_msg
            if "(401)" in err_msg or "Bad credentials" in err_msg:
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    "config_backup_auth_failed",
                    is_fixable=False,
                    is_persistent=True,
                    severity=ir.IssueSeverity.WARNING,
                    translation_key="config_backup_auth_failed",
                    translation_placeholders={
                        "repo": f"{owner}/{repo}",
                        "branch": branch,
                    },
                )
                log_fn = LOGGER.warning if prev_err != err_msg else LOGGER.debug
                log_fn("Config backup remote check failed (auth): %s", err_msg)
            else:
                LOGGER.warning("Config backup remote check failed: %s", err_msg)
            return self.sync_status

    async def async_pull_config(
        self, *, commit_sha: str | None = None
    ) -> ConfigPullResult:
        """Pull remote config (remote_wins), validate HA config, and auto-rollback on error."""
        cfg = self._cfg()
        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
        if commit_sha is None:
            token, _ = await self._get_token(require_write=False)
            _, ref_data, _ = await self._api_json(
                None,
                "GET",
                f"/repos/{owner}/{repo}/git/ref/heads/{self._branch()}",
                token,
            )
            commit_sha = str(ref_data["object"]["sha"])
        remote_files = await self._async_fetch_commit_files(commit_sha)
        config_dir = Path(self.hass.config.config_dir)
        rollback_dir, existed = await self.hass.async_add_executor_job(
            write_files_with_rollback, config_dir, remote_files
        )
        written_paths = sorted(remote_files.keys())
        err = await async_check_ha_config_file(self.hass)
        if err:
            await self.hass.async_add_executor_job(
                restore_rollback, config_dir, rollback_dir, existed, written_paths
            )
            self.sync_status = "error"
            self.last_error = str(err)
            ir.async_create_issue(
                self.hass,
                DOMAIN,
                "config_pull_failed",
                is_fixable=False,
                is_persistent=True,
                severity=ir.IssueSeverity.ERROR,
                translation_key="config_pull_failed",
                translation_placeholders={
                    "repo": f"{owner}/{repo}",
                    "sha": commit_sha[:7],
                    "error": str(err)[:400],
                },
            )
            return ConfigPullResult(False, True, commit_sha, written_paths, str(err))
        self.last_synced_sha = commit_sha
        self.last_local_digest = compute_local_digest(remote_files)
        self.sync_status = "synced"
        self.last_error = None
        self.rate_limit_reset_at = None
        self._persist_state()
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_available")
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_failed")
        if bool(cfg.get(CONF_BACKUP_AUTO_RELOAD, DEFAULT_BACKUP_AUTO_RELOAD)):
            await async_reload_domains(self.hass, remote_files)
        return ConfigPullResult(True, False, commit_sha, written_paths)

    async def async_sync_bidirectional(self) -> str:
        """Run remote-wins pull check, then push only when local sanitized digest changed."""
        status = await self.async_check_remote_updates()
        if (
            status == "synced"
            and self.is_enabled
            and bool(self._cfg().get(CONF_BACKUP_AUTO_PUSH, DEFAULT_BACKUP_AUTO_PUSH))
        ):
            try:
                local_collection = await self.hass.async_add_executor_job(
                    self._collect_local, None
                )
                digest = compute_local_digest(local_collection.files)
                if self.last_local_digest and digest == self.last_local_digest:
                    return self.sync_status
                await self.async_backup_config(
                    reason="auto_sync", head_sha=self.last_synced_sha
                )
            except ConfigSecretLeakError as err:
                self.sync_status = "error"
                self.last_error = str(err)
                files_list = ", ".join(err.findings[:10])
                ir.async_create_issue(
                    self.hass,
                    DOMAIN,
                    "config_backup_leak_blocked",
                    is_fixable=True,
                    is_persistent=True,
                    severity=ir.IssueSeverity.ERROR,
                    translation_key="config_backup_leak_blocked",
                    translation_placeholders={
                        "files": files_list,
                        "reasons": files_list,
                    },
                    data={
                        "kind": "config_backup_leak_blocked",
                        "target": "config_backup",
                        "files": files_list,
                        "reasons": files_list,
                    },
                )
                LOGGER.warning("Bidirectional config auto-push failed: %s", err)
            except GitHubRateLimitError as err:
                self._record_rate_limit(err)
            except Exception as err:
                self.sync_status = "error"
                self.last_error = str(err)
                LOGGER.warning("Bidirectional config auto-push failed: %s", err)
        return self.sync_status
