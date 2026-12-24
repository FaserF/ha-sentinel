"""Version-range evaluation, installed package lookup, and remediation hints for security findings."""

from __future__ import annotations

import hashlib
import importlib.metadata
import re
from typing import Any

from packaging.version import InvalidVersion, Version

from .dedup import parse_comparable_version
from .models import SecurityFinding

_CLAUSE_RE = re.compile(r"^(<=|>=|==|!=|<|>|=)\s*(.+)$")
_VALID_IOT_CLASSES = frozenset(
    {
        "assumed_state",
        "calculated",
        "cloud_polling",
        "cloud_push",
        "local_polling",
        "local_push",
    }
)


def make_finding_id(*parts: str) -> str:
    """Generate a short deterministic finding ID."""
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:14]


def check_manifest_hygiene(
    domain: str, manifest: dict[str, Any], repo: str | None
) -> list[SecurityFinding]:
    """Run dynamic HA 2026.12 compatibility & hygiene checks on a manifest dict."""
    findings: list[SecurityFinding] = []
    name = str(manifest.get("name") or domain)
    version = str(manifest.get("version") or "").strip()

    if not version:
        findings.append(
            SecurityFinding(
                finding_id=make_finding_id("hygiene", domain, "missing_version"),
                domain=domain,
                integration_name=name,
                repo=repo,
                source="hygiene",
                severity="medium",
                title=f"Missing version in manifest.json ({domain})",
                summary="Home Assistant 2026.12 requires a valid version key in every custom integration manifest.",
            )
        )
    else:
        try:
            Version(version.lstrip("vV"))
        except InvalidVersion:
            if parse_comparable_version(version) is None:
                findings.append(
                    SecurityFinding(
                        finding_id=make_finding_id(
                            "hygiene", domain, "invalid_version"
                        ),
                        domain=domain,
                        integration_name=name,
                        repo=repo,
                        source="hygiene",
                        severity="low",
                        title=f"Non-standard version format in {domain}",
                        summary=f"Manifest version '{version}' is not PEP 440 / SemVer compliant.",
                        installed_version=version,
                    )
                )

    iot_class = str(manifest.get("iot_class") or "").strip()
    if iot_class and iot_class not in _VALID_IOT_CLASSES:
        findings.append(
            SecurityFinding(
                finding_id=make_finding_id("hygiene", domain, "invalid_iot_class"),
                domain=domain,
                integration_name=name,
                repo=repo,
                source="hygiene",
                severity="low",
                title=f"Unsupported iot_class '{iot_class}' in {domain}",
                summary="Manifest declares an iot_class value unrecognized by Home Assistant 2026.12.",
                installed_version=version,
            )
        )

    for required_key in ("documentation", "codeowners"):
        if not manifest.get(required_key):
            findings.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        "hygiene", domain, f"missing_{required_key}"
                    ),
                    domain=domain,
                    integration_name=name,
                    repo=repo,
                    source="hygiene",
                    severity="info",
                    title=f"Missing '{required_key}' metadata in {domain}",
                    summary=f"Manifest lacks '{required_key}', reducing supportability and Quality Scale compliance.",
                    installed_version=version,
                )
            )
    return findings


def _parse_ver(raw: str | None) -> tuple[Version | None, tuple[int, ...] | None]:
    """Parse a version string as PEP 440 Version with numeric tuple fallback."""
    if not raw:
        return None, None
    cleaned = raw.strip().lstrip("vV")
    if not cleaned:
        return None, None
    try:
        return Version(cleaned), None
    except InvalidVersion:
        return None, parse_comparable_version(raw)


def _compare_versions(a_raw: str, b_raw: str) -> int | None:
    """Compare two version strings (-1, 0, 1) or return None if incomparable."""
    a_v, a_t = _parse_ver(a_raw)
    b_v, b_t = _parse_ver(b_raw)
    if a_v is not None and b_v is not None:
        return -1 if a_v < b_v else (1 if a_v > b_v else 0)
    if a_t is not None and b_t is not None:
        max_len = max(len(a_t), len(b_t))
        a_pad = a_t + (0,) * (max_len - len(a_t))
        b_pad = b_t + (0,) * (max_len - len(b_t))
        return -1 if a_pad < b_pad else (1 if a_pad > b_pad else 0)
    return None


def _matches_clause(installed: str, op: str, bound: str) -> bool | None:
    """Evaluate a single version constraint clause against installed version."""
    cmp_val = _compare_versions(installed, bound)
    if cmp_val is None:
        return None
    if op == "<":
        return cmp_val < 0
    if op == "<=":
        return cmp_val <= 0
    if op == ">":
        return cmp_val > 0
    if op == ">=":
        return cmp_val >= 0
    if op in ("=", "=="):
        return cmp_val == 0
    if op == "!=":
        return cmp_val != 0
    return None


def _matches_range(installed: str, vuln_range: str) -> bool | None:
    """Evaluate a comma-separated GHSA vulnerable_version_range string."""
    parts = [p.strip() for p in vuln_range.split(",") if p.strip()]
    if not parts:
        return None
    matched_any = False
    for part in parts:
        m = _CLAUSE_RE.match(part)
        if not m:
            # Bare version string treated as equality
            res = _matches_clause(installed, "==", part)
        else:
            res = _matches_clause(installed, m.group(1), m.group(2).strip())
        if res is None:
            return None
        if not res:
            return False
        matched_any = True
    return matched_any if matched_any else None


def _extract_patched_version(vuln_entry: dict[str, Any]) -> str:
    """Extract patched version string from a GHSA vulnerability entry."""
    raw = vuln_entry.get("patched_versions")
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        return str(raw.get("identifier") or "").strip()
    return ""


def _pick_highest_version(candidates: list[str]) -> str:
    """Return the highest comparable version from a list of non-empty strings."""
    clean = [c.strip() for c in candidates if c and c.strip()]
    if not clean:
        return ""
    best = clean[0]
    for cand in clean[1:]:
        cmp_val = _compare_versions(cand, best)
        if cmp_val is not None and cmp_val > 0:
            best = cand
    return best


def is_version_affected_by_ghsa(
    installed_version: str,
    advisory: dict[str, Any],
) -> tuple[bool, str]:
    """Check whether installed_version is affected by a GitHub Security Advisory.

    Returns (is_affected, fixed_version). Fails safe to (True, "") when the
    installed version cannot be parsed or the advisory omits version ranges.
    """
    inst = (installed_version or "").strip()
    vulns = advisory.get("vulnerabilities")
    if not isinstance(vulns, list) or not vulns:
        return True, ""

    patched_candidates = [
        _extract_patched_version(v) for v in vulns if isinstance(v, dict)
    ]
    best_fixed = _pick_highest_version(patched_candidates)

    inst_v, inst_t = _parse_ver(inst)
    if inst_v is None and inst_t is None:
        return True, best_fixed

    any_evaluable = False
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vuln_range = str(vuln.get("vulnerable_version_range") or "").strip()
        patched = _extract_patched_version(vuln)

        if vuln_range:
            in_range = _matches_range(inst, vuln_range)
            if in_range is not None:
                any_evaluable = True
                if in_range:
                    return True, patched or best_fixed
                continue

        if patched:
            cmp_patched = _compare_versions(inst, patched)
            if cmp_patched is not None:
                any_evaluable = True
                if cmp_patched < 0:
                    return True, patched
                continue

        # Entry could not be evaluated reliably -> fail safe
        return True, best_fixed

    if not any_evaluable:
        return True, best_fixed
    return False, best_fixed


def resolve_installed_pypi_version(
    pkg_name: str, manifest_ver: str | None
) -> str | None:
    """Return pinned manifest version or installed environment version via importlib.metadata."""
    if manifest_ver and manifest_ver.strip():
        return manifest_ver.strip()
    cleaned = pkg_name.strip()
    if not cleaned:
        return None
    candidates = (
        cleaned,
        cleaned.replace("_", "-"),
        cleaned.replace("-", "_"),
        cleaned.lower(),
        cleaned.lower().replace("_", "-"),
    )
    seen: set[str] = set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        try:
            ver = importlib.metadata.version(cand)
        except importlib.metadata.PackageNotFoundError:
            continue
        if ver and ver.strip():
            return ver.strip()
    return None


def build_security_recommendation(finding: SecurityFinding) -> str:
    """Generate concise, actionable remediation guidance for a SecurityFinding."""
    if finding.source in ("ghsa", "osv"):
        if finding.fixed_version:
            return (
                f"Update {finding.integration_name} "
                f"(currently {finding.installed_version or 'unknown'}) "
                f"to >= {finding.fixed_version} via HACS or GitHub Releases."
            )
        if finding.source == "osv" and finding.package:
            return (
                f"Update {finding.integration_name} or dependency '{finding.package}' "
                "and check the OSV advisory for a patched release."
            )
        return (
            f"Check the published advisory for {finding.integration_name} "
            "and upgrade or disable the integration until patched."
        )
    if finding.source == "release":
        if "archived" in finding.title.lower():
            return (
                f"Consider replacing {finding.integration_name} with an actively "
                "maintained alternative; archived repos no longer receive security fixes."
            )
        if finding.fixed_version:
            return (
                f"Update {finding.integration_name} from "
                f"{finding.installed_version or 'unknown'} to {finding.fixed_version}."
            )
        return f"Review maintenance status of {finding.integration_name} on GitHub."
    if finding.source == "hygiene":
        return (
            f"Update manifest.json for {finding.integration_name} ({finding.domain}) "
            "or report the metadata issue upstream."
        )
    return ""
