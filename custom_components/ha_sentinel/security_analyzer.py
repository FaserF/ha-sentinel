"""100% dynamic custom integration security & compatibility analyzer (zero hardcoded CVEs)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.loader import async_get_custom_components
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from .const import (
    CONF_SECURITY_INCLUDE_MAINTENANCE,
    CONF_SECURITY_SCAN_ENABLED,
    CONF_SECURITY_SCAN_INTERVAL_HOURS,
    DEFAULT_SECURITY_INCLUDE_MAINTENANCE,
    DEFAULT_SECURITY_SCAN_ENABLED,
    DEFAULT_SECURITY_SCAN_INTERVAL_HOURS,
    GITHUB_API_BASE,
    LOGGER,
    OSV_QUERYBATCH_URL,
    OSV_VULN_URL_TEMPLATE,
)
from .dedup import parse_comparable_version
from .discovery import parse_github_repo
from .github_client import GitHubClient
from .models import SecurityFinding
from .repairs import async_sync_security_summary_repair
from .security_version import (
    build_security_recommendation,
    is_version_affected_by_ghsa,
    resolve_installed_pypi_version,
)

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
_UNMAINTAINED_DAYS = 540  # ~18 months without pushes


def parse_pypi_requirement(raw: str) -> tuple[str, str | None] | None:
    """Parse a manifest requirement into (package_name, pinned_version_or_none)."""
    cleaned = raw.strip()
    if not cleaned or cleaned.startswith(("-", "git+", "http://", "https://")):
        return None
    try:
        req = Requirement(cleaned)
    except InvalidRequirement:
        return None
    pinned: str | None = None
    for spec in req.specifier:
        if spec.operator in ("==", "==="):
            pinned = spec.version
            break
    return req.name, pinned


def _normalize_severity(raw: str | None) -> str:
    """Normalize OSV / GHSA severity string into canonical bucket."""
    val = (raw or "").strip().lower()
    if val in ("critical",):
        return "critical"
    if val in ("high", "moderate_high"):
        return "high"
    if val in ("medium", "moderate"):
        return "medium"
    if val in ("low",):
        return "low"
    return "medium"


def _finding_id(*parts: str) -> str:
    """Generate a short deterministic finding ID."""
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return digest[:14]


def check_manifest_hygiene(
    domain: str,
    manifest: dict[str, Any],
    repo: str | None,
) -> list[SecurityFinding]:
    """Run dynamic HA 2026.12.2 compatibility & hygiene checks on a manifest dict."""
    findings: list[SecurityFinding] = []
    name = str(manifest.get("name") or domain)
    version = str(manifest.get("version") or "").strip()

    if not version:
        findings.append(
            SecurityFinding(
                finding_id=_finding_id("hygiene", domain, "missing_version"),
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
                        finding_id=_finding_id("hygiene", domain, "invalid_version"),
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
                finding_id=_finding_id("hygiene", domain, "invalid_iot_class"),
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
                    finding_id=_finding_id(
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


class DynamicSecurityAnalyzer:
    """Dynamically queries OSV.dev, GHSA, GitHub Releases, and HA hygiene rules."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        github: GitHubClient,
        config: dict[str, Any],
    ) -> None:
        """Initialize dynamic security analyzer with TTL caches."""
        self._session = session
        self._github = github
        self._config = config
        self.findings: list[SecurityFinding] = []
        self.last_scan_at: datetime | None = None
        self._vuln_cache: dict[str, tuple[datetime, dict[str, Any]]] = {}
        self._ghsa_etag_cache: dict[
            str, tuple[datetime, str | None, list[dict[str, Any]]]
        ] = {}

    @property
    def enabled(self) -> bool:
        """Return True if dynamic security scanning is enabled."""
        return bool(
            self._config.get(CONF_SECURITY_SCAN_ENABLED, DEFAULT_SECURITY_SCAN_ENABLED)
        )

    @property
    def scan_interval(self) -> timedelta:
        """Return configured scan interval (default 24h)."""
        hours = max(
            1,
            int(
                self._config.get(
                    CONF_SECURITY_SCAN_INTERVAL_HOURS,
                    DEFAULT_SECURITY_SCAN_INTERVAL_HOURS,
                )
            ),
        )
        return timedelta(hours=hours)

    def is_scan_due(self) -> bool:
        """Return True if a security scan should run now."""
        if not self.enabled:
            return False
        if self.last_scan_at is None:
            return True
        return (datetime.now(UTC) - self.last_scan_at) >= self.scan_interval

    async def async_scan_all(
        self,
        hass: HomeAssistant,
        *,
        force: bool = False,
        snoozed_ids: set[str] | None = None,
    ) -> list[SecurityFinding]:
        """Scan all installed custom integrations via live OSV, GHSA, Releases, and hygiene."""
        if not force and not self.is_scan_due():
            return list(self.findings)

        try:
            custom = await async_get_custom_components(hass)
        except Exception as err:
            LOGGER.warning(
                "Security scan failed discovering custom components: %s", err
            )
            return list(self.findings)

        findings: list[SecurityFinding] = []
        osv_items: list[tuple[str, str, str | None, str, str]] = []

        for domain, integration in sorted(custom.items()):
            manifest = dict(getattr(integration, "manifest", {}) or {})
            name = str(manifest.get("name") or domain)
            version = str(manifest.get("version") or "0.0.0")
            parsed = parse_github_repo(
                manifest.get("issue_tracker")
            ) or parse_github_repo(manifest.get("documentation"))
            full_repo = f"{parsed[0]}/{parsed[1]}" if parsed else None

            # 1. HA 2026.12.2 Manifest Hygiene
            findings.extend(check_manifest_hygiene(domain, manifest, full_repo))

            # 2. Collect PyPI requirements with a resolvable version for OSV.dev batch query
            for raw_req in manifest.get("requirements") or []:
                parsed_req = parse_pypi_requirement(str(raw_req))
                if parsed_req:
                    pkg_name, pinned_ver = parsed_req
                    resolved_ver = resolve_installed_pypi_version(pkg_name, pinned_ver)
                    if resolved_ver:
                        osv_items.append(
                            (domain, name, full_repo, pkg_name, resolved_ver)
                        )

            # 3. GitHub Advisory Database + Release/Maintenance checks
            if parsed:
                owner, repo = parsed
                findings.extend(
                    await self._async_check_github_repo(
                        domain, name, version, owner, repo
                    )
                )

        if osv_items:
            findings.extend(await self._async_query_osv_batch(osv_items))

        for finding in findings:
            if not finding.recommendation:
                finding.recommendation = build_security_recommendation(finding)

        self.findings = findings
        self.last_scan_at = datetime.now(UTC)

        async_sync_security_summary_repair(hass, findings, snoozed_ids=snoozed_ids)

        return list(self.findings)

    async def _async_query_osv_batch(
        self, items: list[tuple[str, str, str | None, str, str]]
    ) -> list[SecurityFinding]:
        """Query OSV.dev querybatch API dynamically for all integration requirements."""
        queries: list[dict[str, Any]] = []
        for _, _, _, pkg, ver in items:
            q: dict[str, Any] = {"package": {"name": pkg, "ecosystem": "PyPI"}}
            if ver:
                q["version"] = ver
            queries.append(q)

        try:
            async with self._session.post(
                OSV_QUERYBATCH_URL,
                json={"queries": queries},
                headers={"User-Agent": "ha-sentinel"},
                timeout=aiohttp.ClientTimeout(total=20),
            ) as resp:
                if resp.status >= 400:
                    LOGGER.debug("OSV.dev querybatch returned HTTP %s", resp.status)
                    return []
                data: dict[str, Any] = await resp.json()
        except Exception as err:
            LOGGER.debug("OSV.dev querybatch error: %s", err)
            return []

        results = data.get("results") or []
        findings: list[SecurityFinding] = []
        for item_meta, result in zip(items, results, strict=False):
            domain, name, repo, pkg, ver = item_meta
            vulns = result.get("vulns") if isinstance(result, dict) else None
            if not vulns:
                continue
            for vuln in vulns[:5]:
                vuln_id = str(vuln.get("id") or "").strip()
                if not vuln_id:
                    continue
                detail = await self._async_get_osv_vuln_detail(vuln_id)
                db_spec = detail.get("database_specific") or {}
                severity = _normalize_severity(str(db_spec.get("severity") or "high"))
                summary = str(
                    detail.get("summary") or f"Vulnerability {vuln_id} affecting {pkg}"
                )
                findings.append(
                    SecurityFinding(
                        finding_id=_finding_id("osv", domain, pkg, vuln_id),
                        domain=domain,
                        integration_name=name,
                        repo=repo,
                        source="osv",
                        severity=severity,
                        title=f"{vuln_id} in dependency {pkg}",
                        summary=summary[:300],
                        advisory_url=f"https://osv.dev/vulnerability/{vuln_id}",
                        package=pkg,
                        installed_version=ver or "unpinned",
                    )
                )
        return findings

    async def _async_get_osv_vuln_detail(self, vuln_id: str) -> dict[str, Any]:
        """Fetch and TTL-cache full OSV vulnerability metadata."""
        now = datetime.now(UTC)
        cached = self._vuln_cache.get(vuln_id)
        if cached and (now - cached[0]) < timedelta(hours=24):
            return cached[1]
        try:
            async with self._session.get(
                OSV_VULN_URL_TEMPLATE.format(vuln_id=vuln_id),
                headers={"User-Agent": "ha-sentinel"},
                timeout=aiohttp.ClientTimeout(total=12),
            ) as resp:
                if resp.status == 200:
                    detail: dict[str, Any] = await resp.json()
                    self._vuln_cache[vuln_id] = (now, detail)
                    return detail
        except Exception as err:
            LOGGER.debug("Failed fetching OSV detail %s: %s", vuln_id, err)
        return {}

    async def _async_check_github_repo(
        self,
        domain: str,
        name: str,
        installed_version: str,
        owner: str,
        repo: str,
    ) -> list[SecurityFinding]:
        """Check GitHub Advisories, release freshness, and archived/unmaintained state."""
        findings: list[SecurityFinding] = []
        full_repo = f"{owner}/{repo}"

        # 1. Repo security advisories (GHSA) with ETag cache & version-range filtering
        advisories = await self._async_fetch_repo_advisories(owner, repo)
        for adv in advisories:
            is_affected, fixed_ver = is_version_affected_by_ghsa(installed_version, adv)
            if not is_affected:
                LOGGER.debug(
                    "Skipping patched GHSA %s for %s (installed=%s, fixed=%s)",
                    adv.get("ghsa_id"),
                    full_repo,
                    installed_version,
                    fixed_ver,
                )
                continue
            ghsa_id = str(adv.get("ghsa_id") or "")
            summary = str(adv.get("summary") or "Published security advisory")
            severity = _normalize_severity(str(adv.get("severity") or "high"))
            url = str(adv.get("html_url") or "")
            finding = SecurityFinding(
                finding_id=_finding_id("ghsa", domain, ghsa_id or summary),
                domain=domain,
                integration_name=name,
                repo=full_repo,
                source="ghsa",
                severity=severity,
                title=f"GitHub Security Advisory {ghsa_id or full_repo}",
                summary=summary[:300],
                advisory_url=url,
                installed_version=installed_version,
                fixed_version=fixed_ver,
            )
            finding.recommendation = build_security_recommendation(finding)
            findings.append(finding)

        include_maintenance = bool(
            self._config.get(
                CONF_SECURITY_INCLUDE_MAINTENANCE,
                DEFAULT_SECURITY_INCLUDE_MAINTENANCE,
            )
        )

        # 2. Repo metadata: archived (always) / unmaintained (opt-in maintenance)
        repo_info = await self._github.async_get_repo_info(owner, repo)
        if isinstance(repo_info, dict):
            if repo_info.get("archived"):
                findings.append(
                    SecurityFinding(
                        finding_id=_finding_id("release", domain, "archived"),
                        domain=domain,
                        integration_name=name,
                        repo=full_repo,
                        source="release",
                        severity="medium",
                        title=f"Repository {full_repo} is archived",
                        summary="This custom integration repository is archived and no longer receives security fixes.",
                        advisory_url=str(repo_info.get("html_url") or ""),
                        installed_version=installed_version,
                    )
                )
            pushed_raw = str(repo_info.get("pushed_at") or "").strip()
            if include_maintenance and pushed_raw:
                try:
                    pushed_dt = datetime.fromisoformat(
                        pushed_raw.replace("Z", "+00:00")
                    )
                    if (datetime.now(UTC) - pushed_dt) > timedelta(
                        days=_UNMAINTAINED_DAYS
                    ):
                        findings.append(
                            SecurityFinding(
                                finding_id=_finding_id("release", domain, "stale"),
                                domain=domain,
                                integration_name=name,
                                repo=full_repo,
                                source="release",
                                severity="low",
                                title=f"Repository {full_repo} appears unmaintained",
                                summary=f"No repository activity recorded since {pushed_dt.date().isoformat()}.",
                                advisory_url=str(repo_info.get("html_url") or ""),
                                installed_version=installed_version,
                            )
                        )
                except ValueError:
                    pass

        # 3. Compare installed manifest version against latest release (opt-in maintenance)
        if include_maintenance:
            latest_tag = await self._github.async_get_latest_release(owner, repo)
            inst_v = parse_comparable_version(installed_version)
            latest_v = parse_comparable_version(latest_tag)
            if inst_v and latest_v and inst_v < latest_v:
                findings.append(
                    SecurityFinding(
                        finding_id=_finding_id(
                            "release", domain, f"outdated_{latest_tag}"
                        ),
                        domain=domain,
                        integration_name=name,
                        repo=full_repo,
                        source="release",
                        severity="low",
                        title=f"Outdated integration {name} ({installed_version} < {latest_tag})",
                        summary=f"Installed version {installed_version} is behind latest release {latest_tag}.",
                        advisory_url=f"https://github.com/{full_repo}/releases",
                        installed_version=installed_version,
                        fixed_version=str(latest_tag or ""),
                    )
                )
        return findings

    async def _async_fetch_repo_advisories(
        self, owner: str, repo: str
    ) -> list[dict[str, Any]]:
        """Fetch published GitHub repository security advisories with ETag caching."""
        key = f"{owner}/{repo}".lower()
        now = datetime.now(UTC)
        cached = self._ghsa_etag_cache.get(key)
        if cached and (now - cached[0]) < timedelta(hours=6):
            return list(cached[2])

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ha-sentinel",
        }
        if cached and cached[1]:
            headers["If-None-Match"] = cached[1]

        try:
            async with self._session.get(
                f"{GITHUB_API_BASE}/repos/{owner}/{repo}/security-advisories",
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status == 304 and cached:
                    self._ghsa_etag_cache[key] = (now, cached[1], cached[2])
                    return list(cached[2])
                if resp.status == 200:
                    raw = await resp.json()
                    items = (
                        [x for x in raw if isinstance(x, dict)]
                        if isinstance(raw, list)
                        else []
                    )
                    self._ghsa_etag_cache[key] = (now, resp.headers.get("ETag"), items)
                    return list(items)
        except Exception as err:
            LOGGER.debug("GHSA advisory fetch failed for %s: %s", key, err)
        return list(cached[2]) if cached else []
