"""Filesystem rollback and archive helpers for HA Sentinel config backup."""

from __future__ import annotations

import io
import shutil
import tarfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

ROLLBACK_DIR_NAME = ".ha_sentinel_rollback"

RELOAD_DOMAIN_MAP: dict[str, tuple[str, ...]] = {
    "automations.yaml": ("automation",),
    "scripts.yaml": ("script",),
    "scenes.yaml": ("scene",),
    "groups.yaml": ("group",),
    "configuration.yaml": (
        "template",
        "input_boolean",
        "input_number",
        "input_select",
        "input_text",
        "input_datetime",
        "timer",
        "rest_command",
        "shell_command",
    ),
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


def gh_headers(token: str, etag: str | None = None) -> dict[str, str]:
    """Build standard GitHub REST API headers with optional ETag."""
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"token {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ha-sentinel-config-backup",
    }
    if etag:
        headers["If-None-Match"] = etag
    return headers


def split_repo(full_repo: str) -> tuple[str, str]:
    """Parse owner/repo from a GitHub repo string or HTTPS URL."""
    clean = full_repo.strip().strip("/")
    if clean.lower().startswith("https://github.com/"):
        clean = clean[19:].strip("/")
    parts = [p for p in clean.split("/") if p]
    if len(parts) != 2:
        raise ValueError(
            f"Invalid GitHub repository '{full_repo}'; expected owner/repo"
        )
    return parts[0], parts[1].removesuffix(".git")


def write_files_with_rollback(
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


def restore_rollback(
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


def build_tar_gz(files: dict[str, bytes]) -> bytes:
    """Create an in-memory tar.gz archive of sanitized config files."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            info.mtime = int(datetime.now(UTC).timestamp())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()
