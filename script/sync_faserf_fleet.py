#!/usr/bin/env python3
"""Synchronize FaserF HA integrations from repo-template/fleet.yml into ha-sentinel catalog."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
CATALOG_DIR = REPO_ROOT / "catalog"
DEFAULT_FLEET_URL = (
    "https://raw.githubusercontent.com/FaserF/repo-template/main/fleet.yml"
)
DEFAULT_FEATURES = [
    "automated_error_reporting",
    "diagnostic_reporting",
    "issue_notifications",
]
DEFAULT_METRICS = [
    "main_entities_count",
    "analytics_opt_in",
    "auto_issue_opt_in",
]


def _load_fleet(fleet_file: Path | None, fleet_url: str) -> dict[str, Any]:
    if fleet_file is not None:
        raw = yaml.safe_load(fleet_file.read_text(encoding="utf-8"))
    else:
        if not fleet_url.startswith("https://"):
            raise ValueError(f"Unsupported URL scheme: {fleet_url}")
        with urllib.request.urlopen(fleet_url, timeout=20) as resp:  # nosec B310 - scheme validated as https://
            raw = yaml.safe_load(resp.read().decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Invalid fleet.yml: expected mapping")
    return raw


def _fetch_visibility(
    owner: str,
    repo_name: str,
    entry: dict[str, Any],
    existing_visibility: str | None,
    gh_token: str | None,
) -> str:
    """Resolve repository visibility without downgrading known private repos."""
    if isinstance(entry.get("private"), bool):
        return "private" if entry["private"] else "public"
    if entry.get("visibility") in ("public", "private"):
        return str(entry["visibility"])
    if gh_token:
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {gh_token}",
        }
        try:
            req = urllib.request.Request(
                f"https://api.github.com/repos/{owner}/{repo_name}",
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - fixed https://api.github.com URL
                meta = json.loads(resp.read().decode("utf-8"))
                if isinstance(meta, dict) and isinstance(meta.get("private"), bool):
                    return "private" if meta["private"] else "public"
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            return existing_visibility or "public"
    return existing_visibility or "public"


def _fetch_manifest(
    owner: str,
    repo_name: str,
    local_repos_dir: Path | None,
    gh_token: str | None,
) -> dict[str, Any] | None:
    if local_repos_dir is not None:
        local_cc = local_repos_dir / repo_name / "custom_components"
        if local_cc.is_dir():
            manifests = sorted(local_cc.glob("*/manifest.json"))
            if manifests:
                return json.loads(manifests[0].read_text(encoding="utf-8"))

    headers = {"Accept": "application/vnd.github+json"}
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{owner}/{repo_name}/contents/custom_components",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - fixed https://api.github.com URL
            entries = json.loads(resp.read().decode("utf-8"))
        if not isinstance(entries, list):
            return None
        for entry in entries:
            if (
                isinstance(entry, dict)
                and entry.get("type") == "dir"
                and entry.get("name")
            ):
                domain = str(entry["name"])
                m_req = urllib.request.Request(
                    f"https://raw.githubusercontent.com/{owner}/{repo_name}/main/custom_components/{domain}/manifest.json",
                    headers=headers,
                )
                with urllib.request.urlopen(m_req, timeout=15) as m_resp:  # nosec B310 - fixed https://raw.githubusercontent.com URL
                    return json.loads(m_resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None
    return None


def sync_catalog(
    fleet: dict[str, Any],
    *,
    local_repos_dir: Path | None = None,
    gh_token: str | None = None,
    now_iso: str | None = None,
) -> dict[str, int]:
    """Update catalog/{integrations,analytics}.json from fleet manifest dict."""
    owner = str(fleet.get("owner") or "FaserF")
    now = now_iso or datetime.now(UTC).isoformat()

    int_path = CATALOG_DIR / "integrations.json"
    ana_path = CATALOG_DIR / "analytics.json"
    int_doc = json.loads(int_path.read_text(encoding="utf-8"))
    ana_doc = json.loads(ana_path.read_text(encoding="utf-8"))

    int_by_repo = {item["repository"]: item for item in int_doc["items"]}
    ana_by_repo = {item["repository"]: item for item in ana_doc["items"]}

    superseded_map: dict[str, str] = {}
    stats = {"added": 0, "updated": 0, "superseded": 0}

    for entry in fleet.get("repos") or []:
        if not isinstance(entry, dict):
            continue
        if entry.get("type") != "ha-integration" or entry.get("fork"):
            continue
        repo_name = str(entry.get("name") or "").strip()
        if not repo_name or repo_name == "ha-sentinel":
            continue
        full = f"{owner}/{repo_name}"
        for old in entry.get("replaces") or []:
            old_full = old if "/" in str(old) else f"{owner}/{old}"
            superseded_map[old_full] = full

        existing_int = int_by_repo.get(full)
        existing_ana = ana_by_repo.get(full)
        manifest = _fetch_manifest(owner, repo_name, local_repos_dir, gh_token)
        if manifest is not None:
            domain = str(manifest.get("domain") or "").strip().lower()
            name = str(manifest.get("name") or repo_name).strip()
        elif existing_int is not None:
            domain = existing_int["domain"]
            name = existing_int["name"]
        else:
            continue

        if not domain:
            continue

        target_status = "deprecated" if entry.get("deprecated") else "active"
        target_vis = _fetch_visibility(
            owner,
            repo_name,
            entry,
            (existing_int or existing_ana or {}).get("visibility"),
            gh_token,
        )
        if existing_int is None:
            int_by_repo[full] = {
                "repository": full,
                "domain": domain,
                "name": name,
                "owner": owner,
                "visibility": target_vis,
                "features": list(DEFAULT_FEATURES),
                "status": target_status,
                "superseded_by": None,
                "added_at": now,
                "updated_at": now,
            }
            stats["added"] += 1
        elif (
            existing_int.get("status") != target_status
            or existing_int.get("name") != name
            or existing_int.get("visibility") != target_vis
        ):
            existing_int["status"] = target_status
            existing_int["name"] = name
            existing_int["visibility"] = target_vis
            existing_int["updated_at"] = now
            stats["updated"] += 1

        if existing_ana is None:
            ana_by_repo[full] = {
                "repository": full,
                "domain": domain,
                "name": name,
                "owner": owner,
                "visibility": target_vis,
                "default_metrics": list(DEFAULT_METRICS),
                "custom_metrics_supported": True,
                "discovery_pr_url": None,
                "discussion_number": None,
                "status": target_status,
                "added_at": now,
                "updated_at": now,
            }
        elif (
            existing_ana.get("status") != target_status
            or existing_ana.get("name") != name
            or existing_ana.get("visibility") != target_vis
        ):
            existing_ana["status"] = target_status
            existing_ana["name"] = name
            existing_ana["visibility"] = target_vis
            existing_ana["updated_at"] = now

    for old_full, replacement in superseded_map.items():
        if old_full in int_by_repo:
            item = int_by_repo[old_full]
            if (
                item.get("status") != "superseded"
                or item.get("superseded_by") != replacement
            ):
                item["status"] = "superseded"
                item["superseded_by"] = replacement
                item["updated_at"] = now
                stats["superseded"] += 1
        if old_full in ana_by_repo:
            item = ana_by_repo[old_full]
            if item.get("status") != "superseded":
                item["status"] = "superseded"
                item["updated_at"] = now

    int_doc["items"] = sorted(
        int_by_repo.values(), key=lambda i: i["repository"].lower()
    )
    ana_doc["items"] = sorted(
        ana_by_repo.values(), key=lambda i: i["repository"].lower()
    )

    int_path.write_text(json.dumps(int_doc, indent=2) + "\n", encoding="utf-8")
    ana_path.write_text(json.dumps(ana_doc, indent=2) + "\n", encoding="utf-8")
    return stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fleet-file", type=Path, default=None)
    parser.add_argument("--fleet-url", default=DEFAULT_FLEET_URL)
    parser.add_argument("--local-repos-dir", type=Path, default=None)
    parser.add_argument("--skip-docs", action="store_true")
    args = parser.parse_args(argv)

    import os

    fleet = _load_fleet(args.fleet_file, args.fleet_url)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    stats = sync_catalog(fleet, local_repos_dir=args.local_repos_dir, gh_token=token)
    print(json.dumps(stats))
    if not args.skip_docs:
        subprocess.run(
            [sys.executable, str(REPO_ROOT / "script" / "generate_supported_docs.py")],
            check=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
