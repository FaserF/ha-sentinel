"""Pure async GitHub Git Data API engine for HA config backup & validated pull."""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiohttp
from homeassistant.config import async_check_ha_config_file
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .backup_auth import async_get_backup_token
from .config_backup_io import (
    RELOAD_DOMAIN_MAP,
    ConfigBackupResult,
    ConfigPullResult,
    build_tar_gz,
    gh_headers,
    restore_rollback,
    split_repo,
    write_files_with_rollback,
)
from .config_filter import (
    DEFAULT_PULL_EXCLUDE_PATTERNS,
    collect_sanitized_config_files,
    git_blob_sha,
    is_safe_pull_path,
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
    GITHUB_API_BASE,
    LOGGER,
)
from .profiles.config_backup import PROFILE_CONFIG_BACKUP

__all__ = [
    "RELOAD_DOMAIN_MAP",
    "ConfigBackupManager",
    "ConfigBackupResult",
    "ConfigPullResult",
]


class ConfigBackupManager:
    """Manages sanitized HA config backups and validated pulls via Git Data API."""

    def __init__(self, hass: HomeAssistant, coordinator: Any) -> None:
        self.hass = hass
        self.coordinator = coordinator
        self.sync_status: str = "disabled"
        self.last_backup_at: str | None = None
        self.last_backup_sha: str | None = None
        self.last_backup_files: int = 0
        self.last_synced_sha: str | None = None
        self.last_error: str | None = None
        self._head_etag: str | None = None

    def load_persisted_state(self) -> None:
        """Restore persisted sync/backup SHAs from coordinator state store."""
        store = getattr(self.coordinator, "store", None)
        raw = getattr(store, "config_backup_state", None) if store is not None else None
        if not isinstance(raw, dict):
            return
        self.last_synced_sha = raw.get("last_synced_sha") or self.last_synced_sha
        self.last_backup_sha = raw.get("last_backup_sha") or self.last_backup_sha
        self.last_backup_at = raw.get("last_backup_at") or self.last_backup_at
        if raw.get("last_backup_files") is not None:
            self.last_backup_files = int(raw.get("last_backup_files") or 0)
        self._head_etag = raw.get("head_etag") or self._head_etag

    def _persist_state(self) -> None:
        """Write current sync/backup metadata into coordinator state store."""
        store = getattr(self.coordinator, "store", None)
        if store is None or not hasattr(store, "config_backup_state"):
            return
        store.config_backup_state = {
            "last_synced_sha": self.last_synced_sha,
            "last_backup_sha": self.last_backup_sha,
            "last_backup_at": self.last_backup_at,
            "last_backup_files": self.last_backup_files,
            "head_etag": self._head_etag,
        }
        store.dirty = True

    def _pull_exclude_patterns(self) -> list[str]:
        extra = list(self._cfg().get(CONF_BACKUP_PULL_EXCLUDE_PATTERNS) or [])
        return [*DEFAULT_PULL_EXCLUDE_PATTERNS, *extra]

    @property
    def is_enabled(self) -> bool:
        """Return True when config_backup profile is active and repo is configured."""
        return PROFILE_CONFIG_BACKUP in (
            self.coordinator.active_profiles or []
        ) and bool(str(self.coordinator.config.get(CONF_BACKUP_REPO) or "").strip())

    def _cfg(self) -> dict[str, Any]:
        return dict(self.coordinator.config or {})

    def _branch(self) -> str:
        return str(self._cfg().get(CONF_BACKUP_BRANCH) or DEFAULT_BACKUP_BRANCH).strip()

    def _auth_source(self) -> str:
        return str(self._cfg().get(CONF_BACKUP_AUTH_SOURCE) or AUTH_DEVICE_FLOW).strip()

    async def _api_json(
        self,
        session: aiohttp.ClientSession,
        method: str,
        path: str,
        token: str,
        *,
        payload: dict[str, Any] | None = None,
        etag: str | None = None,
    ) -> tuple[int, Any, str | None]:
        url = f"{GITHUB_API_BASE}{path}"
        async with session.request(
            method,
            url,
            headers=gh_headers(token, etag=etag),
            json=payload,
            timeout=aiohttp.ClientTimeout(total=30),
        ) as resp:
            new_etag = resp.headers.get("ETag")
            if resp.status == 304:
                return 304, None, new_etag or etag
            data = await resp.json(content_type=None)
            if resp.status >= 400:
                msg = data.get("message") if isinstance(data, dict) else str(data)
                raise RuntimeError(
                    f"GitHub API {method} {path} failed ({resp.status}): {msg}"
                )
            return resp.status, data, new_etag

    async def async_backup_config(
        self, *, reason: str = "manual", backup_id: str | None = None
    ) -> ConfigBackupResult:
        """Collect sanitized HA config files and push an atomic commit via Git Data API."""
        cfg = self._cfg()
        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
        branch = self._branch()
        session = async_get_clientsession(self.hass)
        token, actor = await async_get_backup_token(
            self.hass,
            self.coordinator.auth,
            session,
            auth_source=self._auth_source(),
            private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
            require_write=True,
        )

        _, ref_data, _ = await self._api_json(
            session, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{branch}", token
        )
        head_sha = str(ref_data["object"]["sha"])
        _, commit_data, _ = await self._api_json(
            session, "GET", f"/repos/{owner}/{repo}/git/commits/{head_sha}", token
        )
        base_tree_sha = str(commit_data["tree"]["sha"])
        _, tree_data, _ = await self._api_json(
            session,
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
            lambda: collect_sanitized_config_files(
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
        )

        tree_entries: list[dict[str, Any]] = []
        uploaded = 0
        for rel, content in sorted(collection.files.items()):
            local_sha = git_blob_sha(content)
            if remote_blobs.get(rel) == local_sha:
                continue
            _, blob_res, _ = await self._api_json(
                session,
                "POST",
                f"/repos/{owner}/{repo}/git/blobs",
                token,
                payload={
                    "content": base64.b64encode(content).decode("ascii"),
                    "encoding": "base64",
                },
            )
            tree_entries.append(
                {
                    "path": rel,
                    "mode": "100644",
                    "type": "blob",
                    "sha": str(blob_res["sha"]),
                }
            )
            uploaded += 1

        if not tree_entries:
            self.sync_status = "synced"
            self.last_synced_sha = head_sha
            self.last_backup_files = len(collection.files)
            self.last_error = None
            self._persist_state()
            return ConfigBackupResult(
                False, head_sha, len(collection.files), 0, "No config changes detected"
            )

        _, new_tree, _ = await self._api_json(
            session,
            "POST",
            f"/repos/{owner}/{repo}/git/trees",
            token,
            payload={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        suffix = f" [backup_id:{backup_id}]" if backup_id else ""
        msg = f"chore(backup): Home Assistant config backup ({reason}, {uploaded} changed via {actor}){suffix}"
        _, new_commit, _ = await self._api_json(
            session,
            "POST",
            f"/repos/{owner}/{repo}/git/commits",
            token,
            payload={
                "message": msg,
                "tree": str(new_tree["sha"]),
                "parents": [head_sha],
            },
        )
        new_sha = str(new_commit["sha"])
        await self._api_json(
            session,
            "PATCH",
            f"/repos/{owner}/{repo}/git/refs/heads/{branch}",
            token,
            payload={"sha": new_sha, "force": False},
        )

        self.last_backup_sha = new_sha
        self.last_synced_sha = new_sha
        self.last_backup_at = datetime.now(UTC).isoformat()
        self.last_backup_files = len(collection.files)
        self.sync_status = "synced"
        self.last_error = None
        self._head_etag = None
        self._persist_state()
        return ConfigBackupResult(
            changed=True,
            commit_sha=new_sha,
            files_count=len(collection.files),
            uploaded_blobs=uploaded,
            message=msg,
        )

    async def async_list_backup_commits(self, limit: int = 20) -> list[dict[str, Any]]:
        """List recent commits from the backup branch."""
        cfg = self._cfg()
        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
        branch = self._branch()
        session = async_get_clientsession(self.hass)
        token, _ = await async_get_backup_token(
            self.hass,
            self.coordinator.auth,
            session,
            auth_source=self._auth_source(),
            private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
            require_write=False,
        )
        _, data, _ = await self._api_json(
            session,
            "GET",
            f"/repos/{owner}/{repo}/commits?sha={branch}&per_page={max(1, min(limit, 50))}",
            token,
        )
        return list(data) if isinstance(data, list) else []

    async def async_download_commit_tar(self, commit_sha: str) -> bytes:
        """Build an in-memory tar.gz archive of safe config files for commit_sha."""
        files = await self._async_fetch_commit_files(commit_sha)
        return await self.hass.async_add_executor_job(build_tar_gz, files)

    async def _async_fetch_commit_files(self, commit_sha: str) -> dict[str, bytes]:
        cfg = self._cfg()
        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
        session = async_get_clientsession(self.hass)
        token, _ = await async_get_backup_token(
            self.hass,
            self.coordinator.auth,
            session,
            auth_source=self._auth_source(),
            private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
            require_write=False,
        )
        _, commit_data, _ = await self._api_json(
            session, "GET", f"/repos/{owner}/{repo}/git/commits/{commit_sha}", token
        )
        tree_sha = str(commit_data["tree"]["sha"])
        _, tree_data, _ = await self._api_json(
            session,
            "GET",
            f"/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1",
            token,
        )
        files: dict[str, bytes] = {}
        pull_excludes = self._pull_exclude_patterns()
        for item in tree_data.get("tree") or []:
            if item.get("type") != "blob":
                continue
            rel = str(item["path"])
            if not is_safe_pull_path(rel, exclude_patterns=pull_excludes):
                continue
            _, blob_data, _ = await self._api_json(
                session, "GET", f"/repos/{owner}/{repo}/git/blobs/{item['sha']}", token
            )
            raw_b64 = str(blob_data.get("content") or "").replace("\n", "")
            files[rel] = base64.b64decode(raw_b64)
        return files

    async def async_check_remote_updates(self) -> str:
        """Poll remote branch HEAD with ETag caching and trigger pull mode policy."""
        if not self.is_enabled:
            self.sync_status = "disabled"
            return self.sync_status
        cfg = self._cfg()
        try:
            owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
            branch = self._branch()
            session = async_get_clientsession(self.hass)
            token, _ = await async_get_backup_token(
                self.hass,
                self.coordinator.auth,
                session,
                auth_source=self._auth_source(),
                private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
                require_write=False,
            )
            status, data, new_etag = await self._api_json(
                session,
                "GET",
                f"/repos/{owner}/{repo}/commits/{branch}",
                token,
                etag=self._head_etag,
            )
            self._head_etag = new_etag
            if status == 304:
                ir.async_delete_issue(self.hass, DOMAIN, "config_backup_auth_failed")
                return self.sync_status
            ir.async_delete_issue(self.hass, DOMAIN, "config_backup_auth_failed")
            remote_sha = str(data["sha"])
            if not self.last_synced_sha:
                self.last_synced_sha = remote_sha
                self.sync_status = "synced"
                self._persist_state()
                return self.sync_status
            if remote_sha == self.last_synced_sha:
                self.sync_status = "synced"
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
                    is_fixable=False,
                    is_persistent=True,
                    severity=ir.IssueSeverity.WARNING,
                    translation_key="config_pull_available",
                    translation_placeholders={
                        "repo": f"{owner}/{repo}",
                        "branch": branch,
                        "sha": remote_sha[:7],
                    },
                )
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
                if prev_err != err_msg:
                    LOGGER.warning(
                        "Config backup remote check failed (auth): %s", err_msg
                    )
                else:
                    LOGGER.debug(
                        "Config backup remote check still failing (auth): %s", err_msg
                    )
            else:
                LOGGER.warning("Config backup remote check failed: %s", err_msg)
            return self.sync_status

    async def async_pull_config(
        self, *, commit_sha: str | None = None
    ) -> ConfigPullResult:
        """Pull remote config (remote_wins), validate HA config, and auto-rollback on error."""
        cfg = self._cfg()
        owner, repo = split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
        branch = self._branch()
        session = async_get_clientsession(self.hass)
        if commit_sha is None:
            token, _ = await async_get_backup_token(
                self.hass,
                self.coordinator.auth,
                session,
                auth_source=self._auth_source(),
                private_repo=bool(cfg.get(CONF_BACKUP_PRIVATE_REPO, False)),
                require_write=False,
            )
            _, ref_data, _ = await self._api_json(
                session, "GET", f"/repos/{owner}/{repo}/git/ref/heads/{branch}", token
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
            return ConfigPullResult(
                applied=False,
                rolled_back=True,
                commit_sha=commit_sha,
                files_updated=written_paths,
                error=str(err),
            )

        self.last_synced_sha = commit_sha
        self.sync_status = "synced"
        self.last_error = None
        self._persist_state()
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_available")
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_failed")

        if bool(cfg.get(CONF_BACKUP_AUTO_RELOAD, DEFAULT_BACKUP_AUTO_RELOAD)):
            reloaded: set[str] = set()
            for filename, domains in RELOAD_DOMAIN_MAP.items():
                if filename not in remote_files:
                    continue
                for domain in domains:
                    if domain not in reloaded and self.hass.services.has_service(
                        domain, "reload"
                    ):
                        await self.hass.services.async_call(
                            domain, "reload", {}, blocking=False
                        )
                        reloaded.add(domain)
            if (
                any(
                    p.startswith(("sensor/", "switch/", "templates/"))
                    for p in remote_files
                )
                and "template" not in reloaded
                and self.hass.services.has_service("template", "reload")
            ):
                await self.hass.services.async_call(
                    "template", "reload", {}, blocking=False
                )
        return ConfigPullResult(
            applied=True,
            rolled_back=False,
            commit_sha=commit_sha,
            files_updated=written_paths,
        )

    async def async_sync_bidirectional(self) -> str:
        """Run remote-wins pull check, then push local UI edits when auto-push is on."""
        status = await self.async_check_remote_updates()
        if (
            status == "synced"
            and self.is_enabled
            and bool(self._cfg().get(CONF_BACKUP_AUTO_PUSH, DEFAULT_BACKUP_AUTO_PUSH))
        ):
            try:
                await self.async_backup_config(reason="auto_sync")
            except Exception as err:
                self.sync_status = "error"
                self.last_error = str(err)
                LOGGER.warning("Bidirectional config auto-push failed: %s", err)
        return self.sync_status
