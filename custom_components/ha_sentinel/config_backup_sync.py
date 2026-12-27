"""Remote check, validated pull, and bidirectional sync mixin for ConfigBackupManager."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from homeassistant.config import async_check_ha_config_file
from homeassistant.helpers import issue_registry as ir

from .config_backup_git import async_reload_domains, compute_local_digest
from .config_backup_io import (
    ConfigPullResult,
    restore_rollback,
    split_repo,
    write_files_with_rollback,
)
from .config_filter import ConfigSecretLeakError, find_new_redacted_tokens
from .const import (
    CONF_BACKUP_AUTO_PUSH,
    CONF_BACKUP_AUTO_RELOAD,
    CONF_BACKUP_PULL_MODE,
    CONF_BACKUP_REPO,
    DEFAULT_BACKUP_AUTO_PUSH,
    DEFAULT_BACKUP_AUTO_RELOAD,
    DEFAULT_BACKUP_PULL_MODE,
    DOMAIN,
    LOGGER,
)
from .github_client_cache import GitHubRateLimitError


class _ConfigBackupSyncMixin:
    """Remote update detection, rollback-safe pull, and bidirectional sync."""

    hass: Any
    sync_status: str
    last_synced_sha: str | None
    last_local_digest: str | None
    last_error: str | None
    rate_limit_reset_at: str | None
    _head_etag: str | None
    is_enabled: Any
    _cfg: Any
    _branch: Any
    _get_token: Any
    _api_json: Any
    _persist_state: Any
    _is_rate_limit_cooling_down: Any
    _record_rate_limit: Any
    _async_fetch_commit_files: Any
    _collect_local: Any
    async_backup_config: Any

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
                ir.async_delete_issue(self.hass, DOMAIN, "config_pull_available")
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
        new_redacted = await self.hass.async_add_executor_job(
            find_new_redacted_tokens, config_dir, remote_files
        )
        if new_redacted:
            summary = ", ".join(
                f"{path} ({'/'.join(tokens)})"
                for path, tokens in list(new_redacted.items())[:10]
            )
            err_msg = (
                "Pull blocked: remote files contain newly introduced "
                f"[REDACTED_*] placeholders: {summary}"
            )
            self.sync_status = "error"
            self.last_error = err_msg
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
                    "error": err_msg[:400],
                },
            )
            LOGGER.warning("Config backup pull blocked for %s: %s", commit_sha[:7], err_msg)
            return ConfigPullResult(False, False, commit_sha, [], err_msg)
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
                err_text = str(err)
                if "not a fast forward" in err_text.lower() or "422" in err_text:
                    self.sync_status = "remote_ahead"
                    self.last_error = None
                    LOGGER.debug(
                        "Config auto-push deferred because remote branch moved ahead: %s",
                        err_text,
                    )
                    cfg = self._cfg()
                    if str(cfg.get(CONF_BACKUP_REPO) or ""):
                        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
                        branch = self._branch()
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
                                "sha": "remote",
                            },
                            data={
                                "kind": "config_pull_available",
                                "repo": f"{owner}/{repo}",
                                "branch": branch,
                                "sha": "remote",
                            },
                        )
                    return self.sync_status
                self.sync_status = "error"
                self.last_error = err_text
                LOGGER.warning("Bidirectional config auto-push failed: %s", err_text)
        return self.sync_status
