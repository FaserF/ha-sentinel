"""Pure async GitHub Git Data API engine for HA config backup & validated pull."""

from __future__ import annotations

import base64
import io
import shutil
import tarfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiohttp
from homeassistant.config import async_check_ha_config_file
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .backup_auth import async_get_backup_token
from .config_filter import (
    collect_sanitized_config_files,
    git_blob_sha,
    is_safe_pull_path,
)
from .const import (
    AUTH_DEVICE_FLOW,
    CONF_BACKUP_AUTH_SOURCE,
    CONF_BACKUP_AUTO_RELOAD,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_EXCLUDE_PATTERNS,
    CONF_BACKUP_INCLUDE_PATTERNS,
    CONF_BACKUP_PRIVATE_REPO,
    CONF_BACKUP_PULL_MODE,
    CONF_BACKUP_REPO,
    CONF_BACKUP_SECRET_ACTION,
    CONF_BACKUP_USE_GITIGNORE,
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

ROLLBACK_DIR_NAME = ".ha_sentinel_rollback"
RELOAD_DOMAIN_MAP: dict[str, str] = {
    "automations.yaml": "automation",
    "scripts.yaml": "script",
    "scenes.yaml": "scene",
    "groups.yaml": "group",
}


@dataclass
class ConfigBackupResult:
    """Result summary of a GitHub config backup push."""

    changed: bool
    commit_sha: str | None
    files_count: int
    uploaded_blobs: int
    message: str


@dataclass
class ConfigPullResult:
    """Result summary of a GitHub config pull & validation."""

    applied: bool
    rolled_back: bool
    commit_sha: str
    files_updated: list[str]
    error: str | None = None


def _gh_headers(token: str, etag: str | None = None) -> dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"token {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ha-sentinel-config-backup",
    }
    if etag:
        headers["If-None-Match"] = etag
    return headers


def _split_repo(full_repo: str) -> tuple[str, str]:
    clean = full_repo.strip().strip("/")
    if clean.lower().startswith("https://github.com/"):
        clean = clean[19:].strip("/")
    parts = [p for p in clean.split("/") if p]
    if len(parts) != 2:
        raise ValueError(
            f"Invalid GitHub repository '{full_repo}'; expected owner/repo"
        )
    return parts[0], parts[1].removesuffix(".git")


def _write_files_with_rollback(
    config_dir: Path,
    updates: dict[str, bytes],
) -> tuple[Path, list[str]]:
    """Save overwritten local files into rollback dir and write remote files atomically."""
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    rollback_dir = config_dir / ROLLBACK_DIR_NAME / ts
    rollback_dir.mkdir(parents=True, exist_ok=True)
    existed: list[str] = []

    for rel, content in updates.items():
        target = config_dir / rel
        if target.is_file():
            backup_path = rollback_dir / rel
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(target, backup_path)
            existed.append(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(target.suffix + ".ha_sentinel_tmp")
        tmp.write_bytes(content)
        tmp.replace(target)
    return rollback_dir, existed


def _restore_rollback(
    config_dir: Path,
    rollback_dir: Path,
    existed: list[str],
    all_written: list[str],
) -> None:
    """Restore previous local files and remove newly created files after failed check."""
    existed_set = set(existed)
    for rel in all_written:
        target = config_dir / rel
        if rel in existed_set:
            src = rollback_dir / rel
            if src.is_file():
                shutil.copy2(src, target)
        elif target.is_file():
            target.unlink()


def _build_tar_gz(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mtime = int(datetime.now(UTC).timestamp())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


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
            headers=_gh_headers(token, etag=etag),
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
        self,
        *,
        reason: str = "manual",
        backup_id: str | None = None,
    ) -> ConfigBackupResult:
        """Collect sanitized HA config files and push an atomic commit via Git Data API."""
        cfg = self._cfg()
        owner, repo = _split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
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
            )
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
            return ConfigBackupResult(
                changed=False,
                commit_sha=head_sha,
                files_count=len(collection.files),
                uploaded_blobs=0,
                message="No config changes detected",
            )

        _, new_tree, _ = await self._api_json(
            session,
            "POST",
            f"/repos/{owner}/{repo}/git/trees",
            token,
            payload={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        suffix = f" [backup_id:{backup_id}]" if backup_id else ""
        msg = (
            f"chore(backup): Home Assistant config backup ({reason}, "
            f"{uploaded} changed via {actor}){suffix}"
        )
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
        owner, repo = _split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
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
        return await self.hass.async_add_executor_job(_build_tar_gz, files)

    async def _async_fetch_commit_files(self, commit_sha: str) -> dict[str, bytes]:
        cfg = self._cfg()
        owner, repo = _split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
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
        for item in tree_data.get("tree") or []:
            if item.get("type") != "blob":
                continue
            rel = str(item["path"])
            if not is_safe_pull_path(rel):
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
            owner, repo = _split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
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
                return self.sync_status
            remote_sha = str(data["sha"])
            if not self.last_synced_sha:
                self.last_synced_sha = remote_sha
                self.sync_status = "synced"
                return self.sync_status
            if remote_sha == self.last_synced_sha:
                self.sync_status = "synced"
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
            self.sync_status = "error"
            self.last_error = str(err)
            LOGGER.warning("Config backup remote check failed: %s", err)
            return self.sync_status

    async def async_pull_config(
        self, *, commit_sha: str | None = None
    ) -> ConfigPullResult:
        """Pull remote config (remote_wins), validate HA config, and auto-rollback on error."""
        cfg = self._cfg()
        owner, repo = _split_repo(str(cfg.get(CONF_BACKUP_REPO) or ""))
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
            _write_files_with_rollback, config_dir, remote_files
        )
        written_paths = sorted(remote_files.keys())

        err = await async_check_ha_config_file(self.hass)
        if err:
            await self.hass.async_add_executor_job(
                _restore_rollback, config_dir, rollback_dir, existed, written_paths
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
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_available")
        ir.async_delete_issue(self.hass, DOMAIN, "config_pull_failed")

        if bool(cfg.get(CONF_BACKUP_AUTO_RELOAD, DEFAULT_BACKUP_AUTO_RELOAD)):
            for filename, domain in RELOAD_DOMAIN_MAP.items():
                if filename in remote_files and self.hass.services.has_service(
                    domain, "reload"
                ):
                    await self.hass.services.async_call(
                        domain, "reload", {}, blocking=False
                    )
        return ConfigPullResult(
            applied=True,
            rolled_back=False,
            commit_sha=commit_sha,
            files_updated=written_paths,
        )
