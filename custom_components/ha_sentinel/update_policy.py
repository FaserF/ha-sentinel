"""Dynamic update classification, severity detection, and policy evaluation."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from packaging.version import InvalidVersion, Version

from .const import (
    CONF_UPDATE_CATEGORY_POLICIES,
    CONF_UPDATE_ENTITY_OVERRIDES,
    CONF_UPDATE_MANAGER_DRY_RUN,
    CONF_UPDATE_MANAGER_PAUSED,
    CONF_UPDATE_MANAGER_PRESET,
    CONF_UPDATE_NIGHTLY_END,
    CONF_UPDATE_NIGHTLY_START,
    CONF_UPDATE_PRESENCE_GUARD_BLOCK_STATES,
    CONF_UPDATE_PRESENCE_GUARD_ENTITY,
    CONF_UPDATE_SOAK_MAJOR_HOURS,
    CONF_UPDATE_SOAK_MINOR_HOURS,
    CONF_UPDATE_SOAK_PATCH_HOURS,
    CONF_UPDATE_WEEKEND_DAYS,
    CONF_UPDATE_WEEKEND_END,
    CONF_UPDATE_WEEKEND_START,
)
from .shared_specs import compile_regex_list, load_shared_spec

FEATURE_INSTALL = 1
FEATURE_SPECIFIC_VERSION = 2
FEATURE_PROGRESS = 4
FEATURE_BACKUP = 8
FEATURE_RELEASE_NOTES = 16

_DEFAULT_POLICY_SPEC: dict[str, Any] = {
    "version": "1.0.0",
    "defaults": {
        "preset": "smart_autonomous",
        "nightly_window": {"start": "02:30", "end": "05:00", "days": [0, 1, 2, 3, 4, 5, 6]},
        "weekend_window": {"start": "03:00", "end": "06:00", "days": [6]},
        "soak_hours": {"security": 0, "patch": 24, "minor": 24, "major": 72, "prerelease": 72, "unknown": 24},
        "retry_delays_seconds": [900, 3600, 14400],
        "max_retries": 3,
    },
    "severity_rules": {"security_regexes": [r"CVE-\d{4}-\d+", r"GHSA-[a-z0-9-]+", r"\bsecurity\s+(fix|patch|update)\b"]},
    "categories": {"other": {"label": "Other", "risk_tier": "medium", "dependency_group": "edge_device", "execution_order": 25, "requires_backup": False, "disruptive": False}},
    "incompatible_dep_groups": [],
    "presets": {
        "smart_autonomous": {
            "label": "Smart Autonomous",
            "default_rule": {
                "security": {"action": "auto_install", "window": "immediate"},
                "patch": {"action": "auto_install", "window": "nightly"},
                "minor": {"action": "auto_install", "window": "nightly"},
                "major": {"action": "auto_install", "window": "weekend"},
                "prerelease": {"action": "notify_only", "window": "weekend"},
                "unknown": {"action": "notify_approve", "window": "weekend"},
            },
        }
    },
}


def get_update_policy_spec() -> dict[str, Any]:
    """Load centralized update-policy-spec.json synced from repo-template."""
    loaded = load_shared_spec("update-policy-spec.json")
    return loaded if loaded else _DEFAULT_POLICY_SPEC


async def async_preload_update_policy_spec(hass: Any) -> dict[str, Any]:
    """Preload and cache update-policy-spec.json outside the event loop."""
    if hasattr(hass, "async_add_executor_job"):
        loaded = await hass.async_add_executor_job(
            load_shared_spec, "update-policy-spec.json"
        )
    else:
        loaded = load_shared_spec("update-policy-spec.json")
    return loaded if loaded else _DEFAULT_POLICY_SPEC


@dataclass
class UpdateCandidate:
    """Normalized representation of an available HA update.* entity."""

    entity_id: str
    name: str
    category: str
    risk_tier: str
    dependency_group: str
    execution_order: int
    requires_backup: bool
    disruptive: bool
    platform: str
    installed_version: str
    latest_version: str
    severity: str
    is_security: bool
    security_reasons: list[str] = field(default_factory=list)
    release_summary: str = ""
    release_url: str = ""
    supports_install: bool = False
    supports_backup: bool = False
    supports_specific_version: bool = False
    in_progress: bool = False
    published_at: str | None = None
    first_seen_at: str | None = None
    attributes_hint: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class UpdateDecision:
    """Policy evaluation outcome for a single UpdateCandidate."""

    entity_id: str
    action: str  # auto_install | notify_approve | notify_only | skip
    window: str  # immediate | nightly | weekend
    window_open: bool
    soak_remaining_seconds: int
    eligible_now: bool
    blocked_reason: str | None = None
    dry_run: bool = False
    quarantined: bool = False
    retry_attempts: int = 0
    next_retry_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _normalize_ver(raw: str) -> str:
    cleaned = str(raw or "").strip()
    cleaned = re.sub(r"^[a-zA-Z0-9._-]+[-_]v(?=\d)", "", cleaned)
    cleaned = cleaned.lstrip("vV")
    cleaned = cleaned.split("+")[0].strip()
    return cleaned


def detect_semver_severity(installed: str, latest: str) -> str:
    """Classify version jump into prerelease | major | minor | patch | unknown."""
    if not installed or not latest:
        return "unknown"
    try:
        v_inst = Version(_normalize_ver(installed))
        v_lat = Version(_normalize_ver(latest))
    except InvalidVersion:
        return "unknown"
    if v_lat.is_prerelease or v_lat.is_devrelease:
        return "prerelease"
    if v_lat.major != v_inst.major:
        return "major"
    if v_lat.minor != v_inst.minor:
        return "minor"
    if v_lat.micro != v_inst.micro:
        return "patch"
    return "patch"


def _match_category(
    entity_id: str,
    platform: str,
    device_class: str,
    attrs: dict[str, Any],
    targets: dict[str, Any],
    spec: dict[str, Any],
) -> tuple[str, dict[str, Any]]:
    cats = spec.get("categories") or {}
    eid_low = entity_id.lower()
    plat_low = platform.lower()
    dc_low = device_class.lower()
    oci_type = str(attrs.get("oci_update_type") or "").lower()

    if plat_low == "oraclecloud" and oci_type:
        for cat_id in ("cloud_database", "kubernetes_cluster", "host_os_vm"):
            cfg = cats.get(cat_id) or {}
            if oci_type in (cfg.get("oci_update_types") or []):
                return cat_id, cfg

    core_cfg = cats.get("ha_core_os") or {}
    core_re = str(core_cfg.get("entity_id_regex") or "")
    if core_re and re.search(core_re, eid_low):
        return "ha_core_os", core_cfg

    if plat_low == "hassio":
        return "ha_addon", cats.get("ha_addon") or {}

    if attrs.get("managed_source") == "ha_sentinel_dependency_pr" or attrs.get("dependency_pr") is True:
        return "dependency_pr", {
            "label": "Dependency PR",
            "risk_tier": "medium",
            "dependency_group": "dependency_pr",
            "execution_order": 90,
            "requires_backup": False,
            "disruptive": False,
        }

    if attrs.get("faserf_managed") is True or attrs.get("managed_source") == "faserf_self_update":
        return "faserf_integration", cats.get("faserf_integration") or {}

    repo_attr = str(attrs.get("repo") or "").lower()
    if repo_attr.startswith("faserf/"):
        return "faserf_integration", cats.get("faserf_integration") or {}

    for t in targets.values():
        full_repo = str(getattr(t, "full_repo", "") or "").lower()
        ident = str(getattr(t, "identifier", "") or "").lower()
        if full_repo.startswith("faserf/") and (
            (repo_attr and full_repo == repo_attr)
            or (ident and (eid_low == f"update.{ident}" or eid_low.startswith(f"update.{ident}_")))
        ):
            return "faserf_integration", cats.get("faserf_integration") or {}

    for cat_id in ("komodo_docker", "network_firmware", "host_os_vm", "custom_integration", "device_firmware"):
        cfg = cats.get(cat_id) or {}
        if plat_low and plat_low in [p.lower() for p in (cfg.get("platforms") or [])]:
            return cat_id, cfg
        regex = str(cfg.get("entity_id_regex") or "")
        if regex and re.search(regex, eid_low):
            return cat_id, cfg
        if dc_low and dc_low in [d.lower() for d in (cfg.get("device_classes") or [])]:
            return cat_id, cfg

    return "other", cats.get("other") or {"risk_tier": "medium", "dependency_group": "edge_device", "execution_order": 25, "requires_backup": False, "disruptive": False}


def classify_update_entity(
    state: Any,
    ent_entry: Any,
    *,
    targets: dict[str, Any] | None = None,
    security_findings: list[Any] | None = None,
    first_seen_at: str | None = None,
    spec: dict[str, Any] | None = None,
) -> UpdateCandidate | None:
    """Classify a Home Assistant update.* state into an UpdateCandidate (None if not 'on')."""
    if getattr(state, "state", None) != "on":
        return None
    spec_data = spec or get_update_policy_spec()
    entity_id = str(state.entity_id)
    attrs = dict(getattr(state, "attributes", None) or {})
    platform = str(getattr(ent_entry, "platform", "") or attrs.get("platform") or "")
    device_class = str(attrs.get("device_class") or "")
    cat_id, cat_cfg = _match_category(entity_id, platform, device_class, attrs, targets or {}, spec_data)

    installed = str(attrs.get("installed_version") or "")
    latest = str(attrs.get("latest_version") or "")
    summary = str(attrs.get("release_summary") or "")
    features = int(attrs.get("supported_features") or 0)

    severity = detect_semver_severity(installed, latest)
    if (
        severity == "unknown"
        and cat_id == "komodo_docker"
        and (
            latest.strip().lower() in ("update available", "latest", "new image")
            or latest.strip().lower().startswith("sha256:")
            or bool(re.fullmatch(r"[0-9a-f]{7,64}", latest.strip().lower()))
        )
    ):
        severity = "patch"
    sec_reasons: list[str] = []
    if attrs.get("is_security_release") is True:
        sec_reasons.append("entity_flag")
    if int(attrs.get("security_updates_available") or 0) > 0:
        sec_reasons.append(f"os_security_updates={attrs['security_updates_available']}")
    sec_pats = compile_regex_list(list((spec_data.get("severity_rules") or {}).get("security_regexes") or []))
    for pat in sec_pats:
        if summary and pat.search(summary):
            sec_reasons.append(f"release_summary:{pat.pattern}")
            break
    for finding in security_findings or []:
        f_dom = str(getattr(finding, "domain", "") or "").lower()
        f_sev = str(getattr(finding, "severity", "") or "").lower()
        if f_sev in ("critical", "high") and f_dom and (
            entity_id.lower().startswith(f"update.{f_dom}") or f_dom in entity_id.lower()
        ):
            sec_reasons.append(f"sentinel_advisory:{getattr(finding, 'finding_id', f_dom)}")
            break

    is_sec = bool(sec_reasons)
    if is_sec:
        severity = "security"

    return UpdateCandidate(
        entity_id=entity_id,
        name=str(attrs.get("friendly_name") or entity_id),
        category=cat_id,
        risk_tier=str(cat_cfg.get("risk_tier") or "medium"),
        dependency_group=str(cat_cfg.get("dependency_group") or "edge_device"),
        execution_order=int(cat_cfg.get("execution_order", 25)),
        requires_backup=bool(cat_cfg.get("requires_backup", False)),
        disruptive=bool(cat_cfg.get("disruptive", False)),
        platform=platform,
        installed_version=installed,
        latest_version=latest,
        severity=severity,
        is_security=is_sec,
        security_reasons=sec_reasons,
        release_summary=summary[:400],
        release_url=str(attrs.get("release_url") or ""),
        supports_install=bool(features & FEATURE_INSTALL) and attrs.get("updatable_via_ha") is not False,
        supports_backup=bool(features & FEATURE_BACKUP),
        supports_specific_version=bool(features & FEATURE_SPECIFIC_VERSION),
        in_progress=bool(attrs.get("in_progress")),
        published_at=str(attrs.get("published_at") or "") or None,
        first_seen_at=first_seen_at,
        attributes_hint={
            k: attrs[k]
            for k in ("oci_update_type", "stack_name", "service_name", "repo", "managed_source", "is_reboot_required")
            if k in attrs
        },
    )


def _parse_hhmm(raw: str, fallback: tuple[int, int]) -> tuple[int, int]:
    try:
        h_s, m_s = str(raw).strip().split(":", 1)
        h, m = int(h_s), int(m_s)
        if 0 <= h <= 23 and 0 <= m <= 59:
            return h, m
    except (ValueError, TypeError):
        pass
    return fallback


def is_in_window(window_name: str, cfg: dict[str, Any], now_local: datetime) -> bool:
    """Return True if now_local falls inside the requested maintenance window."""
    if window_name == "immediate":
        return True
    if window_name == "nightly":
        sh, sm = _parse_hhmm(cfg.get(CONF_UPDATE_NIGHTLY_START, "02:30"), (2, 30))
        eh, em = _parse_hhmm(cfg.get(CONF_UPDATE_NIGHTLY_END, "05:00"), (5, 0))
        days = list(range(7))
    elif window_name == "weekend":
        sh, sm = _parse_hhmm(cfg.get(CONF_UPDATE_WEEKEND_START, "03:00"), (3, 0))
        eh, em = _parse_hhmm(cfg.get(CONF_UPDATE_WEEKEND_END, "06:00"), (6, 0))
        raw_days = cfg.get(CONF_UPDATE_WEEKEND_DAYS, [6])
        days = [int(d) for d in raw_days] if isinstance(raw_days, list) else [6]
    else:
        return True

    if now_local.weekday() not in days:
        return False
    cur = now_local.hour * 60 + now_local.minute
    start_m = sh * 60 + sm
    end_m = eh * 60 + em
    if start_m <= end_m:
        return start_m <= cur < end_m
    return cur >= start_m or cur < end_m


def is_presence_guard_active(hass: Any, cfg: dict[str, Any]) -> tuple[bool, str | None]:
    """Return (blocked, entity_id) when configured guard entity is in a blocking state."""
    guard_eid = str(cfg.get(CONF_UPDATE_PRESENCE_GUARD_ENTITY) or "").strip()
    if not guard_eid:
        return False, None
    state = hass.states.get(guard_eid) if getattr(hass, "states", None) else None
    if state is None:
        return False, None
    raw_states = cfg.get(CONF_UPDATE_PRESENCE_GUARD_BLOCK_STATES) or ["on", "home", "playing"]
    blocked_vals = {str(s).strip().lower() for s in raw_states if str(s).strip()}
    if str(state.state).strip().lower() in blocked_vals:
        return True, guard_eid
    return False, None


def _resolve_rule(
    candidate: UpdateCandidate, cfg: dict[str, Any], spec: dict[str, Any]
) -> tuple[str, str]:
    if candidate.category == "dependency_pr":
        rule = {"action": "notify_only", "window": "immediate"}
    else:
        preset_id = str(cfg.get(CONF_UPDATE_MANAGER_PRESET) or "smart_autonomous")
        preset = (spec.get("presets") or {}).get(preset_id) or (spec.get("presets") or {}).get("smart_autonomous") or {}
        rules_map = preset.get("rules") or {}
        cat_rules = rules_map.get(candidate.category) or preset.get("default_rule") or {}
        rule = dict(cat_rules.get(candidate.severity) or {"action": "notify_approve", "window": "weekend"})
        if candidate.risk_tier in ("high", "critical"):
            hr_ov = (preset.get("high_risk_override") or {}).get(candidate.severity)
            if isinstance(hr_ov, dict):
                rule.update(hr_ov)
    cat_ov = (cfg.get(CONF_UPDATE_CATEGORY_POLICIES) or {}).get(candidate.category) or {}
    if isinstance(cat_ov.get(candidate.severity), dict):
        rule.update(cat_ov[candidate.severity])
    ent_ov = (cfg.get(CONF_UPDATE_ENTITY_OVERRIDES) or {}).get(candidate.entity_id) or {}
    if isinstance(ent_ov, dict):
        if ent_ov.get("action"):
            rule["action"] = str(ent_ov["action"])
        if ent_ov.get("window"):
            rule["window"] = str(ent_ov["window"])
    return str(rule.get("action") or "notify_approve"), str(rule.get("window") or "weekend")


def _soak_seconds(candidate: UpdateCandidate, cfg: dict[str, Any]) -> int:
    if candidate.is_security or candidate.severity == "security":
        return 0
    if candidate.severity == "major" or candidate.severity == "prerelease":
        return max(0, int(cfg.get(CONF_UPDATE_SOAK_MAJOR_HOURS, 72))) * 3600
    if candidate.severity == "minor":
        return max(0, int(cfg.get(CONF_UPDATE_SOAK_MINOR_HOURS, 24))) * 3600
    return max(0, int(cfg.get(CONF_UPDATE_SOAK_PATCH_HOURS, 24))) * 3600


def evaluate_candidate(
    candidate: UpdateCandidate,
    cfg: dict[str, Any],
    state_dict: dict[str, Any],
    *,
    now_utc: datetime,
    now_local: datetime,
    guard_active: bool = False,
    spec: dict[str, Any] | None = None,
) -> UpdateDecision:
    """Evaluate policy, soak timer, maintenance window, retry backoff, and quarantine."""
    spec_data = spec or get_update_policy_spec()
    action, window = _resolve_rule(candidate, cfg, spec_data)
    dry_run = bool(cfg.get(CONF_UPDATE_MANAGER_DRY_RUN, False))
    win_open = is_in_window(window, cfg, now_local)

    skipped = (state_dict.get("skipped_versions") or {}).get(candidate.entity_id)
    if skipped and skipped == candidate.latest_version:
        return UpdateDecision(candidate.entity_id, "skip", window, win_open, 0, False, "skipped_version", dry_run)

    q_entry = (state_dict.get("quarantined_versions") or {}).get(candidate.entity_id)
    if isinstance(q_entry, dict) and q_entry.get("version") == candidate.latest_version:
        return UpdateDecision(
            candidate.entity_id, action, window, win_open, 0, False, "quarantined", dry_run,
            quarantined=True, retry_attempts=int(q_entry.get("attempts", 0)),
        )

    retry_info = (state_dict.get("retry_state") or {}).get(candidate.entity_id) or {}
    retry_attempts = int(retry_info.get("attempts", 0)) if retry_info.get("version") == candidate.latest_version else 0
    next_retry_raw = retry_info.get("next_retry_at") if retry_info.get("version") == candidate.latest_version else None

    if not candidate.supports_install and action == "auto_install":
        action = "notify_only"

    ref_iso = candidate.published_at or candidate.first_seen_at
    soak_rem = 0
    if ref_iso:
        try:
            ref_dt = datetime.fromisoformat(ref_iso.replace("Z", "+00:00"))
            if ref_dt.tzinfo is None:
                ref_dt = ref_dt.replace(tzinfo=UTC)
            elapsed = max(0.0, (now_utc - ref_dt).total_seconds())
            soak_rem = max(0, int(_soak_seconds(candidate, cfg) - elapsed))
        except ValueError:
            soak_rem = 0

    blocked: str | None = None
    if bool(cfg.get(CONF_UPDATE_MANAGER_PAUSED, False)):
        blocked = "paused"
    elif action == "skip":
        blocked = "policy_skip"
    elif candidate.in_progress:
        blocked = "in_progress"
    else:
        defer_raw = (state_dict.get("deferred_until") or {}).get(candidate.entity_id)
        if defer_raw:
            try:
                if now_utc < datetime.fromisoformat(defer_raw):
                    blocked = "deferred"
            except ValueError:
                pass
        if blocked is None and next_retry_raw:
            try:
                if now_utc < datetime.fromisoformat(next_retry_raw):
                    blocked = "retry_backoff"
            except ValueError:
                pass
        if blocked is None and soak_rem > 0:
            blocked = "soak_delay"
        if blocked is None and not win_open:
            blocked = f"waiting_window:{window}"
        if blocked is None and guard_active and (candidate.disruptive or candidate.category == "ha_core_os"):
            blocked = "presence_guard"

    eligible = (action == "auto_install") and (blocked is None)
    return UpdateDecision(
        entity_id=candidate.entity_id,
        action=action,
        window=window,
        window_open=win_open,
        soak_remaining_seconds=soak_rem,
        eligible_now=eligible,
        blocked_reason=blocked,
        dry_run=dry_run,
        quarantined=False,
        retry_attempts=retry_attempts,
        next_retry_at=next_retry_raw,
    )


def sort_candidates_by_order(candidates: list[UpdateCandidate]) -> list[UpdateCandidate]:
    """Order security fixes first, then by dependency execution_order ascending."""
    return sorted(candidates, key=lambda c: (0 if c.is_security else 1, c.execution_order, c.entity_id))


def next_window_hint(cfg: dict[str, Any], now_local: datetime) -> str:
    """Return human-readable summary of upcoming maintenance windows."""
    if is_in_window("nightly", cfg, now_local):
        return f"Nightly active ({cfg.get(CONF_UPDATE_NIGHTLY_START, '02:30')}–{cfg.get(CONF_UPDATE_NIGHTLY_END, '05:00')})"
    if is_in_window("weekend", cfg, now_local):
        return f"Weekend active ({cfg.get(CONF_UPDATE_WEEKEND_START, '03:00')}–{cfg.get(CONF_UPDATE_WEEKEND_END, '06:00')})"
    next_day = (now_local + timedelta(days=1)).strftime("%a")
    return f"Next nightly {cfg.get(CONF_UPDATE_NIGHTLY_START, '02:30')} ({next_day}) / Weekend {cfg.get(CONF_UPDATE_WEEKEND_START, '03:00')}"
