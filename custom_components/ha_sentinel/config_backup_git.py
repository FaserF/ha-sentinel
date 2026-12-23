"""Git Data API helpers for ConfigBackupManager routed through centralized GitHubClient."""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from .config_backup_io import RELOAD_DOMAIN_MAP
from .config_filter import git_blob_sha, is_safe_pull_path
from .github_client_cache import NOT_MODIFIED


def compute_local_digest(files: dict[str, bytes]) -> str:
    """Compute a deterministic SHA-256 digest of sanitized local config files."""
    hasher = hashlib.sha256()
    for rel in sorted(files.keys()):
        hasher.update(rel.encode("utf-8"))
        hasher.update(b"\0")
        hasher.update(git_blob_sha(files[rel]).encode("ascii"))
        hasher.update(b"\n")
    return hasher.hexdigest()


async def async_api_call(
    github: Any,
    method: str,
    path: str,
    token: str,
    *,
    payload: dict[str, Any] | None = None,
    etag: str | None = None,
    stale_on_rate_limit: bool = False,
) -> tuple[int, Any, str | None]:
    """Call GitHub REST API via coordinator.github with shared cache and rate-limit state."""
    if hasattr(github, "async_request_json"):
        data, new_etag = await github.async_request_json(
            method,
            path,
            token=token,
            json_body=payload,
            if_none_match=etag,
            stale_on_rate_limit=stale_on_rate_limit,
            return_headers=True,
        )
        if data is NOT_MODIFIED:
            return 304, None, new_etag or etag
        return 200, data, new_etag
    raise RuntimeError("Coordinator GitHub client does not support async_request_json")


async def async_fetch_commit_files(
    github: Any,
    owner: str,
    repo: str,
    commit_sha: str,
    token: str,
    pull_excludes: list[str],
) -> dict[str, bytes]:
    """Fetch safe config files for commit_sha using immutable Git object caching."""
    _, commit_data, _ = await async_api_call(
        github, "GET", f"/repos/{owner}/{repo}/git/commits/{commit_sha}", token
    )
    tree_sha = str(commit_data["tree"]["sha"])
    _, tree_data, _ = await async_api_call(
        github,
        "GET",
        f"/repos/{owner}/{repo}/git/trees/{tree_sha}?recursive=1",
        token,
    )
    files: dict[str, bytes] = {}
    for item in tree_data.get("tree") or []:
        if item.get("type") != "blob":
            continue
        rel = str(item["path"])
        if not is_safe_pull_path(rel, exclude_patterns=pull_excludes):
            continue
        _, blob_data, _ = await async_api_call(
            github, "GET", f"/repos/{owner}/{repo}/git/blobs/{item['sha']}", token
        )
        raw_b64 = str(blob_data.get("content") or "").replace("\n", "")
        files[rel] = base64.b64decode(raw_b64)
    return files


async def async_upload_changed_blobs(
    github: Any,
    owner: str,
    repo: str,
    token: str,
    files: dict[str, bytes],
    remote_blobs: dict[str, str],
) -> list[dict[str, Any]]:
    """Upload only locally changed files as Git blobs and return tree entries."""
    tree_entries: list[dict[str, Any]] = []
    for rel, content in sorted(files.items()):
        if remote_blobs.get(rel) == git_blob_sha(content):
            continue
        _, blob_res, _ = await async_api_call(
            github,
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
    return tree_entries


async def async_commit_and_advance_ref(
    github: Any,
    owner: str,
    repo: str,
    branch: str,
    token: str,
    *,
    head_sha: str,
    base_tree_sha: str,
    tree_entries: list[dict[str, Any]],
    message: str,
) -> str:
    """Create a Git tree + commit and fast-forward the branch ref."""
    _, new_tree, _ = await async_api_call(
        github,
        "POST",
        f"/repos/{owner}/{repo}/git/trees",
        token,
        payload={"base_tree": base_tree_sha, "tree": tree_entries},
    )
    _, new_commit, _ = await async_api_call(
        github,
        "POST",
        f"/repos/{owner}/{repo}/git/commits",
        token,
        payload={
            "message": message,
            "tree": str(new_tree["sha"]),
            "parents": [head_sha],
        },
    )
    new_sha = str(new_commit["sha"])
    await async_api_call(
        github,
        "PATCH",
        f"/repos/{owner}/{repo}/git/refs/heads/{branch}",
        token,
        payload={"sha": new_sha, "force": False},
    )
    return new_sha


async def async_reload_domains(hass: Any, remote_files: dict[str, bytes]) -> None:
    """Reload affected Home Assistant domains after a validated config pull."""
    reloaded: set[str] = set()
    for filename, domains in RELOAD_DOMAIN_MAP.items():
        if filename not in remote_files:
            continue
        for domain in domains:
            if domain not in reloaded and hass.services.has_service(domain, "reload"):
                await hass.services.async_call(domain, "reload", {}, blocking=False)
                reloaded.add(domain)
    if (
        any(p.startswith(("sensor/", "switch/", "templates/")) for p in remote_files)
        and "template" not in reloaded
        and hass.services.has_service("template", "reload")
    ):
        await hass.services.async_call("template", "reload", {}, blocking=False)
