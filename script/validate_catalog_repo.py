#!/usr/bin/env python3
"""Universal HA 2026.12.2 catalog validator: manifest/addon checks, simulated errors & live redaction."""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))


def _install_ha_stubs() -> None:
    """Install lightweight Home Assistant stubs when running outside HA."""
    pkg = types.ModuleType("custom_components")
    pkg.__path__ = [str(REPO_ROOT / "custom_components")]
    sys.modules.setdefault("custom_components", pkg)

    ha_pkg = types.ModuleType("custom_components.ha_sentinel")
    ha_pkg.__path__ = [str(REPO_ROOT / "custom_components" / "ha_sentinel")]
    sys.modules.setdefault("custom_components.ha_sentinel", ha_pkg)

    try:
        import homeassistant  # noqa: F401

        return
    except ImportError:
        pass

    import importlib.abc
    import importlib.machinery

    class _HAStubMod(types.ModuleType):
        def __getattr__(self, name: str) -> Any:
            if name == "__path__":
                return []
            return type(name, (), {})

    class _HAStubFinder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
        def find_spec(self, fullname: str, path: Any, target: Any = None) -> Any:
            if fullname == "homeassistant" or fullname.startswith("homeassistant."):
                return importlib.machinery.ModuleSpec(fullname, self, is_package=True)
            return None

        def create_module(self, spec: Any) -> types.ModuleType:
            mod = _HAStubMod(spec.name)
            mod.__path__ = []
            return mod

        def exec_module(self, module: types.ModuleType) -> None:
            pass

    sys.meta_path.insert(0, _HAStubFinder())


_install_ha_stubs()

from custom_components.ha_sentinel.const import CONF_STRICT_ENTROPY_GUARD  # noqa: E402
from custom_components.ha_sentinel.dedup import compute_fingerprint  # noqa: E402
from custom_components.ha_sentinel.discovery import parse_github_repo  # noqa: E402
from custom_components.ha_sentinel.models import LogEvent, TargetInfo  # noqa: E402
from custom_components.ha_sentinel.redactor import PrivacyRedactor  # noqa: E402
from custom_components.ha_sentinel.security_analyzer import check_manifest_hygiene  # noqa: E402


def _gh_get(path: str, token: str | None) -> Any:
    """Perform authenticated GitHub REST API GET request."""
    url = f"https://api.github.com{path}"
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "ha-sentinel-catalog-validator",
    }
    if token:
        headers["Authorization"] = f"token {token}"
    if not url.startswith("https://"):
        raise ValueError(f"Unsupported URL scheme: {url}")
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - scheme validated as https://
        return json.loads(resp.read().decode("utf-8"))


def _decode_content(obj: dict[str, Any]) -> str:
    """Decode base64 file content returned by GitHub Contents API."""
    return base64.b64decode(str(obj.get("content") or "")).decode(
        "utf-8", errors="replace"
    )


def _run_simulated_error_and_redaction_check(
    *,
    kind: str,
    domain_or_slug: str,
    name: str,
    version: str,
    owner: str,
    repo: str,
) -> list[str]:
    """Simulate realistic integration errors/warnings and verify 4-layer redaction & Leak Guard."""
    errors: list[str] = []
    fake_secret = f"{domain_or_slug}_SuperSecretApiKey9876543210!"
    fake_token = "ghp_" + "1234567890abcdef1234567890abcdef1234"
    fake_ip = "192.168.178.42"
    fake_email = "private.user@example-home.local"
    fake_host = "secret-router.internal.lan"

    target = TargetInfo(
        target_key=f"{kind}:{domain_or_slug}",
        kind=kind,
        identifier=domain_or_slug,
        short_name=domain_or_slug,
        name=name,
        version=version,
        repo_owner=owner,
        repo_name=repo,
        repo_url=f"https://github.com/{owner}/{repo}",
    )

    redactor = PrivacyRedactor({CONF_STRICT_ENTROPY_GUARD: True})
    redactor.set_public_targets([target], owner=owner)
    redactor.register_harvested_literals((fake_secret, fake_host))

    sample_events = [
        LogEvent(
            target_key=target.target_key,
            kind=kind,
            logger_name=f"custom_components.{domain_or_slug}",
            severity="ERROR",
            levelno=40,
            message=(
                f"Unexpected error fetching {domain_or_slug} data from "
                f"https://admin:{fake_secret}@{fake_ip}:8443/api "
                f"Authorization: Bearer {fake_token} user={fake_email} host={fake_host}"
            ),
            traceback=(
                f"Traceback (most recent call last):\n"
                f'  File "/config/custom_components/{domain_or_slug}/coordinator.py", line 42\n'
                f"RuntimeError: token={fake_token} key={fake_secret}"
            ),
            exception_type="RuntimeError",
        ),
        LogEvent(
            target_key=target.target_key,
            kind=kind,
            logger_name="homeassistant.helpers.frame",
            severity="WARNING",
            levelno=30,
            message=(
                f"Detected that custom integration '{domain_or_slug}' calls deprecated API "
                f"with host {fake_ip}"
            ),
            exception_type="",
        ),
    ]

    for ev in sample_events:
        msg_res = redactor.redact(ev.message)
        tb_res = redactor.redact(ev.traceback)
        combined = f"{msg_res.text}\n{tb_res.text}"
        simulated_literals = (
            ("api_secret", fake_secret),
            ("token", fake_token),
            ("ip", fake_ip),
            ("email", fake_email),
            ("hostname", fake_host),
        )
        for label, leaked in simulated_literals:
            if leaked in combined:
                errors.append(
                    f"Redaction failure: simulated {label} survived masking for {owner}/{repo}"
                )
        fp = compute_fingerprint(target, ev)
        if len(fp) != 16:
            errors.append(f"Invalid fingerprint generated for {owner}/{repo}: {fp}")
        passed, reasons = redactor.verify_no_leaks(
            f"[Bug]: {domain_or_slug} error", combined
        )
        if not passed:
            errors.append(
                f"Layer 4 Leak Guard blocked simulated sanitized report for {owner}/{repo}: {reasons}"
            )
    return errors


def validate_repository(
    *,
    kind: str,
    repository: str,
    expected_domain: str | None = None,
    visibility: str = "public",
    token: str | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Validate a single integration or add-on repository universally."""
    errors: list[str] = []
    warnings: list[str] = []
    report: dict[str, Any] = {
        "repository": repository,
        "kind": kind,
        "visibility": visibility,
        "checks": {},
    }

    if "/" not in repository:
        return False, {"errors": [f"Invalid repository format: {repository}"]}
    owner, repo = repository.split("/", 1)

    try:
        repo_meta = _gh_get(f"/repos/{owner}/{repo}", token)
    except urllib.error.HTTPError as err:
        if visibility == "private" and err.code == 404:
            # Private repo without token access: still verify redaction pipeline cleanly
            warnings.append(
                "Private repository metadata inaccessible to validator token; skipping remote file inspection."
            )
            red_errs = _run_simulated_error_and_redaction_check(
                kind=kind,
                domain_or_slug=expected_domain or repo.lower().replace("-", "_"),
                name=repo,
                version="1.0.0",
                owner=owner,
                repo=repo,
            )
            errors.extend(red_errs)
            report["warnings"] = warnings
            report["errors"] = errors
            return len(errors) == 0, report
        return False, {
            "errors": [f"GitHub repo lookup failed ({err.code}) for {repository}"]
        }

    if repo_meta.get("archived"):
        errors.append(f"Repository {repository} is archived and cannot be added.")
    if not repo_meta.get("has_issues", True):
        warnings.append(f"Repository {repository} has GitHub Issues disabled.")
    report["checks"]["repo_reachable"] = True

    if kind == "addon":
        try:
            root_entries = _gh_get(f"/repos/{owner}/{repo}/contents", token)
        except urllib.error.HTTPError as err:
            return False, {"errors": [f"Could not list repository root ({err.code})"]}

        names = {
            str(e.get("name", "")).lower(): e
            for e in root_entries
            if isinstance(e, dict)
        }
        has_repo_yaml = any(
            n in names for n in ("repository.yaml", "repository.yml", "repository.json")
        )
        has_addon_cfg = any(
            n in names for n in ("config.yaml", "config.yml", "config.json")
        )
        if not has_repo_yaml and not has_addon_cfg:
            errors.append(
                f"Add-on repo {repository} missing repository.yaml/json or config.yaml/json."
            )
        else:
            cfg_key = next(
                (
                    n
                    for n in (
                        "repository.yaml",
                        "repository.yml",
                        "repository.json",
                        "config.yaml",
                        "config.yml",
                        "config.json",
                    )
                    if n in names
                ),
                None,
            )
            if cfg_key:
                raw_obj = _gh_get(
                    f"/repos/{owner}/{repo}/contents/{names[cfg_key]['path']}", token
                )
                parsed_cfg = yaml.safe_load(_decode_content(raw_obj)) or {}
                if not isinstance(parsed_cfg, dict) or not parsed_cfg.get("name"):
                    errors.append(f"{cfg_key} must define a 'name' field.")
                report["checks"]["addon_metadata"] = True

        errors.extend(
            _run_simulated_error_and_redaction_check(
                kind="addon",
                domain_or_slug=expected_domain or repo.lower().replace("-", "_"),
                name=str(repo_meta.get("name") or repo),
                version="1.0.0",
                owner=owner,
                repo=repo,
            )
        )
        report["checks"]["redaction_simulation"] = len(errors) == 0
    else:
        try:
            cc_entries = _gh_get(
                f"/repos/{owner}/{repo}/contents/custom_components", token
            )
        except urllib.error.HTTPError as err:
            return False, {
                "errors": [
                    f"Repository {repository} does not contain custom_components/ (HTTP {err.code})."
                ]
            }

        dirs = [
            e
            for e in (cc_entries if isinstance(cc_entries, list) else [])
            if isinstance(e, dict) and e.get("type") == "dir"
        ]
        if not dirs:
            return False, {
                "errors": [
                    f"No integration folder found under custom_components/ in {repository}."
                ]
            }

        chosen_dir = dirs[0]
        if expected_domain:
            for d in dirs:
                if str(d.get("name", "")).lower() == expected_domain.lower():
                    chosen_dir = d
                    break

        dom_dir = str(chosen_dir["name"])
        try:
            manifest_obj = _gh_get(
                f"/repos/{owner}/{repo}/contents/custom_components/{dom_dir}/manifest.json",
                token,
            )
            manifest = json.loads(_decode_content(manifest_obj))
        except Exception as err:
            return False, {
                "errors": [
                    f"Invalid or missing custom_components/{dom_dir}/manifest.json: {err}"
                ]
            }

        domain = str(manifest.get("domain") or "").strip()
        name = str(manifest.get("name") or domain)
        version = str(manifest.get("version") or "").strip()
        if domain != dom_dir:
            errors.append(
                f"manifest.json domain '{domain}' does not match directory '{dom_dir}'."
            )
        if not version:
            errors.append("manifest.json missing required 'version' key (HA 2026.12).")

        # Auto-detection verification via documentation/issue_tracker
        detected = parse_github_repo(
            manifest.get("issue_tracker")
        ) or parse_github_repo(manifest.get("documentation"))
        if not detected:
            errors.append(
                "manifest.json must contain a valid GitHub URL in 'issue_tracker' or 'documentation' for automatic repo mapping."
            )
        elif f"{detected[0]}/{detected[1]}".lower() != repository.lower():
            warnings.append(
                f"manifest.json points to {detected[0]}/{detected[1]} while catalog entry is {repository}."
            )
        report["checks"]["auto_detection"] = detected is not None

        hygiene = check_manifest_hygiene(domain or dom_dir, manifest, repository)
        for h in hygiene:
            if h.severity in ("critical", "high", "medium"):
                errors.append(f"HA 2026.12 hygiene failure: {h.title}")
            else:
                warnings.append(f"HA 2026.12 hygiene note: {h.title}")
        report["checks"]["ha_2026_12_hygiene"] = True

        red_errs = _run_simulated_error_and_redaction_check(
            kind="integration",
            domain_or_slug=domain or dom_dir,
            name=name,
            version=version or "0.0.0",
            owner=owner,
            repo=repo,
        )
        errors.extend(red_errs)
        report["checks"]["redaction_simulation"] = len(red_errs) == 0
        report["detected_domain"] = domain or dom_dir
        report["detected_name"] = name
        report["detected_version"] = version

    report["errors"] = errors
    report["warnings"] = warnings
    return len(errors) == 0, report


def main() -> int:
    """CLI entrypoint for catalog-validate.yml."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--kind", choices=("integration", "addon"), required=True)
    parser.add_argument("--repo", required=True, help="owner/repo")
    parser.add_argument("--domain", default=None)
    parser.add_argument("--visibility", choices=("public", "private"), default="public")
    args = parser.parse_args()

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    ok, report = validate_repository(
        kind=args.kind,
        repository=args.repo,
        expected_domain=args.domain,
        visibility=args.visibility,
        token=token,
    )
    print(json.dumps(report, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
