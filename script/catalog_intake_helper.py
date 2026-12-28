#!/usr/bin/env python3
"""Parse HA Sentinel Issue Forms, enforce ownership/confirmations, and mutate catalog JSON."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CATALOG_DIR = REPO_ROOT / "catalog"
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def parse_issue_form(body: str) -> dict[str, str]:
    """Parse GitHub Issue Form Markdown (`### Heading\\n\\nValue`) into heading -> text dict."""
    sections: dict[str, str] = {}
    current_key: str | None = None
    buf: list[str] = []
    for raw_line in (body or "").splitlines():
        line = raw_line.rstrip()
        if line.startswith("### "):
            if current_key is not None:
                sections[current_key] = "\n".join(buf).strip()
            current_key = line[4:].strip().lower()
            buf = []
        elif current_key is not None:
            buf.append(line)
    if current_key is not None:
        sections[current_key] = "\n".join(buf).strip()
    return sections


def _get_section(sections: dict[str, str], *keywords: str) -> str:
    """Return section value whose heading matches any keyword."""
    for heading, value in sections.items():
        if any(kw in heading for kw in keywords):
            cleaned = value.strip()
            return "" if cleaned in ("_No response_", "None") else cleaned
    return ""


def _parse_checkboxes(raw: str) -> tuple[list[str], list[str]]:
    """Return (checked_labels, unchecked_labels) from Markdown checkbox lines."""
    checked: list[str] = []
    unchecked: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if s.lower().startswith("- [x] "):
            checked.append(s[6:].strip())
        elif s.startswith("- [ ] "):
            unchecked.append(s[6:].strip())
    return checked, unchecked


def _gh_get(path: str, token: str | None) -> Any:
    """Perform GitHub REST API GET."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ha-sentinel-intake",
    }
    if token:
        headers["Authorization"] = f"token {token}"
    url = f"https://api.github.com{path}"
    if not url.startswith("https://"):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - scheme validated as https://
        return json.loads(resp.read().decode("utf-8"))


def _detect_repo_metadata(
    kind: str, repository: str, visibility: str, token: str | None
) -> tuple[str, str, bool]:
    """Detect (domain_or_slug, display_name, is_monorepo) dynamically from GitHub."""
    owner, repo = repository.split("/", 1)
    fallback_slug = (
        re.sub(
            r"[^a-z0-9_]", "_", repo.lower().removeprefix("ha-").removeprefix("hass-")
        ).strip("_")
        or "integration"
    )
    if visibility == "private" and not token:
        return fallback_slug, repo, kind == "addon"

    try:
        if kind == "addon":
            root = _gh_get(f"/repos/{owner}/{repo}/contents", token)
            names = {
                str(e.get("name", "")).lower()
                for e in (root if isinstance(root, list) else [])
                if isinstance(e, dict)
            }
            is_mono = any(
                n in names
                for n in ("repository.yaml", "repository.yml", "repository.json")
            )
            return fallback_slug, repo, is_mono

        cc = _gh_get(f"/repos/{owner}/{repo}/contents/custom_components", token)
        dirs = [
            e
            for e in (cc if isinstance(cc, list) else [])
            if isinstance(e, dict) and e.get("type") == "dir"
        ]
        if dirs:
            dom_dir = str(dirs[0]["name"])
            import base64

            m_obj = _gh_get(
                f"/repos/{owner}/{repo}/contents/custom_components/{dom_dir}/manifest.json",
                token,
            )
            manifest = json.loads(
                base64.b64decode(str(m_obj.get("content") or "")).decode(
                    "utf-8", errors="replace"
                )
            )
            return (
                str(manifest.get("domain") or dom_dir),
                str(manifest.get("name") or dom_dir),
                False,
            )
    except Exception:
        pass
    return fallback_slug, repo, kind == "addon"


def validate_and_extract(
    *,
    action: str,
    issue_author: str,
    issue_body: str,
    token: str | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Validate ownership, repository format, and mandatory checkboxes."""
    sections = parse_issue_form(issue_body)
    errors: list[str] = []

    raw_repo = _get_section(
        sections, "current catalog repository", "github repository"
    ).strip()
    raw_repo = re.sub(
        r"^https?://(?:www\.)?github\.com/", "", raw_repo, flags=re.IGNORECASE
    ).strip("/")
    if raw_repo.endswith(".git"):
        raw_repo = raw_repo[:-4]

    if not _REPO_RE.match(raw_repo):
        errors.append(
            f"Invalid GitHub repository format: `{raw_repo or '(empty)'}`. Expected `owner/repo`."
        )
        return False, {"errors": errors}

    repo_owner, repo_name = raw_repo.split("/", 1)
    if issue_author.strip().lower() != repo_owner.lower():
        errors.append(
            f"Ownership verification failed: issue author `@{issue_author}` does not match repository owner `{repo_owner}`."
        )

    visibility = (_get_section(sections, "repository visibility") or "public").lower()
    if visibility not in ("public", "private"):
        visibility = "public"

    # Check confirmations (all mandatory checkboxes must be checked)
    conf_raw = _get_section(
        sections, "mandatory maintainer confirmations", "ownership confirmation"
    )
    checked_conf, unchecked_conf = _parse_checkboxes(conf_raw)
    if not conf_raw or not checked_conf:
        errors.append("Missing required confirmation checkboxes in issue form.")
    if unchecked_conf:
        errors.append(
            "All mandatory confirmation checkboxes must be checked: "
            + "; ".join(f"`{lbl[:80]}`" for lbl in unchecked_conf)
        )

    # Verify repo exists via GitHub API for public repos (private allowed on 404 after ownership match)
    if not errors and visibility == "public":
        try:
            meta = _gh_get(f"/repos/{repo_owner}/{repo_name}", token)
            actual_owner = str((meta.get("owner") or {}).get("login") or repo_owner)
            if actual_owner.lower() != issue_author.strip().lower():
                errors.append(
                    f"GitHub API ownership mismatch: repository owner is `{actual_owner}`, not `@{issue_author}`."
                )
            raw_repo = str(meta.get("full_name") or raw_repo)
        except urllib.error.HTTPError as err:
            errors.append(
                f"Public repository `{raw_repo}` could not be verified via GitHub API (HTTP {err.code})."
            )

    if errors:
        return False, {"errors": errors, "repository": raw_repo}

    comp_type = (
        _get_section(sections, "component type", "catalog target") or "integration"
    ).lower()
    if action == "analytics":
        comp_type = "analytics"

    features_raw = _get_section(sections, "opt-in features")
    checked_feats, _ = _parse_checkboxes(features_raw)
    features: list[str] = []
    for lbl in checked_feats:
        for feat_key in (
            "automated_error_reporting",
            "diagnostic_reporting",
            "issue_notifications",
        ):
            if feat_key in lbl:
                features.append(feat_key)
    if not features:
        features = [
            "automated_error_reporting",
            "diagnostic_reporting",
            "issue_notifications",
        ]

    custom_metrics_raw = _get_section(sections, "integration-specific counters")
    checked_custom, _ = _parse_checkboxes(custom_metrics_raw)

    domain_or_slug, display_name, is_monorepo = _detect_repo_metadata(
        "addon" if comp_type == "addon" else "integration",
        raw_repo,
        visibility,
        token,
    )

    return True, {
        "action": action,
        "type": comp_type,
        "repository": raw_repo,
        "owner": raw_repo.split("/", 1)[0],
        "visibility": visibility,
        "domain": domain_or_slug,
        "name": display_name,
        "is_monorepo": is_monorepo,
        "features": sorted(set(features)),
        "custom_metrics_supported": bool(checked_custom),
        "new_repository": _get_section(sections, "new repository"),
        "new_domain": _get_section(sections, "new domain"),
        "status": (_get_section(sections, "status") or "active").lower(),
        "superseded_by": _get_section(sections, "superseded by") or None,
    }


def apply_catalog_mutation(parsed: dict[str, Any]) -> list[str]:
    """Apply add/analytics/update/remove mutation to catalog/*.json files."""
    now_iso = datetime.now(UTC).isoformat()
    action = parsed["action"]
    comp_type = parsed["type"]
    repo = parsed["repository"]
    modified: list[str] = []

    def _load(name: str) -> dict[str, Any]:
        p = CATALOG_DIR / name
        return json.loads(p.read_text(encoding="utf-8"))

    def _save(name: str, data: dict[str, Any]) -> None:
        data["items"] = sorted(
            data["items"], key=lambda x: str(x.get("repository", "")).lower()
        )
        (CATALOG_DIR / name).write_text(
            json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8"
        )
        modified.append(f"catalog/{name}")

    if action == "add":
        fname = "addons.json" if comp_type == "addon" else "integrations.json"
        data = _load(fname)
        items = [
            i
            for i in data["items"]
            if str(i.get("repository", "")).lower() != repo.lower()
        ]
        if comp_type == "addon":
            entry: dict[str, Any] = {
                "repository": repo,
                "slug": parsed["domain"],
                "name": parsed["name"],
                "owner": parsed["owner"],
                "visibility": parsed["visibility"],
                "is_monorepo": bool(parsed["is_monorepo"]),
                "features": parsed["features"],
                "status": "active",
                "superseded_by": None,
                "added_at": now_iso,
                "updated_at": now_iso,
            }
        else:
            entry = {
                "repository": repo,
                "domain": parsed["domain"],
                "name": parsed["name"],
                "owner": parsed["owner"],
                "visibility": parsed["visibility"],
                "features": parsed["features"],
                "status": "active",
                "superseded_by": None,
                "added_at": now_iso,
                "updated_at": now_iso,
            }
        items.append(entry)
        data["items"] = items
        _save(fname, data)

    elif action == "analytics":
        data = _load("analytics.json")
        items = [
            i
            for i in data["items"]
            if str(i.get("repository", "")).lower() != repo.lower()
        ]
        items.append(
            {
                "repository": repo,
                "domain": parsed["domain"],
                "name": parsed["name"],
                "owner": parsed["owner"],
                "visibility": parsed["visibility"],
                "default_metrics": [
                    "main_entities_count",
                    "analytics_opt_in",
                    "auto_issue_opt_in",
                ],
                "custom_metrics_supported": bool(parsed["custom_metrics_supported"]),
                "discovery_pr_url": None,
                "discussion_number": None,
                "status": "active",
                "added_at": now_iso,
                "updated_at": now_iso,
            }
        )
        data["items"] = items
        _save("analytics.json", data)

    elif action == "update":
        fname = (
            "addons.json"
            if comp_type == "addon"
            else ("analytics.json" if comp_type == "analytics" else "integrations.json")
        )
        data = _load(fname)
        found = False
        for item in data["items"]:
            if str(item.get("repository", "")).lower() == repo.lower():
                found = True
                if parsed.get("new_repository"):
                    item["repository"] = parsed["new_repository"]
                    item["owner"] = parsed["new_repository"].split("/", 1)[0]
                if parsed.get("new_domain"):
                    key = "slug" if comp_type == "addon" else "domain"
                    item[key] = parsed["new_domain"]
                if parsed.get("status") in ("active", "deprecated", "superseded"):
                    item["status"] = parsed["status"]
                if "superseded_by" in item:
                    item["superseded_by"] = parsed.get("superseded_by")
                item["updated_at"] = now_iso
        if not found:
            raise ValueError(f"Repository `{repo}` not found in catalog/{fname}.")
        _save(fname, data)

    elif action == "remove":
        targets = (
            ["integrations.json", "addons.json", "analytics.json"]
            if comp_type == "all"
            else [
                "addons.json"
                if comp_type == "addon"
                else (
                    "analytics.json"
                    if comp_type == "analytics"
                    else "integrations.json"
                )
            ]
        )
        removed_any = False
        for fname in targets:
            data = _load(fname)
            before = len(data["items"])
            data["items"] = [
                i
                for i in data["items"]
                if str(i.get("repository", "")).lower() != repo.lower()
            ]
            if len(data["items"]) < before:
                removed_any = True
                _save(fname, data)
        if not removed_any:
            raise ValueError(
                f"Repository `{repo}` was not present in any selected catalog."
            )

    return modified


def main() -> int:
    """CLI entrypoint for catalog-intake.yml."""
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--action", choices=("add", "analytics", "update", "remove"), required=True
    )
    parser.add_argument("--author", required=True)
    parser.add_argument("--body-file", required=True, type=Path)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    body = args.body_file.read_text(encoding="utf-8")
    ok, result = validate_and_extract(
        action=args.action,
        issue_author=args.author,
        issue_body=body,
        token=token,
    )
    if not ok:
        print(json.dumps(result, indent=2))
        return 1

    if args.apply:
        try:
            result["modified_files"] = apply_catalog_mutation(result)
        except Exception as err:
            print(
                json.dumps(
                    {"errors": [str(err)], "repository": result.get("repository")},
                    indent=2,
                )
            )
            return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
