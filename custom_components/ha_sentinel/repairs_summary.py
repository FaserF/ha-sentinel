"""Consolidated non-spammy Repair helpers and interactive summary flows for HA Sentinel."""

from __future__ import annotations

import json
from typing import Any

import voluptuous as vol
from homeassistant import data_entry_flow
from homeassistant.components.repairs import RepairsFlow
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.selector import (
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
)

from .const import DOCS_PRIVACY_URL, DOCS_SUPPORTED_URL, DOMAIN, LOGGER
from .models import SecurityFinding, TargetInfo


def async_clear_issues_by_prefix(
    hass: HomeAssistant, prefix: str, *, keep_issue_id: str | None = None
) -> int:
    """Remove legacy per-item HA Sentinel repairs matching prefix."""
    removed = 0
    try:
        registry = ir.async_get(hass)
        issues = list(getattr(registry, "issues", {}).values())
    except (AttributeError, KeyError, RuntimeError, TypeError) as err:
        LOGGER.debug("Could not inspect issue registry for prefix %s: %s", prefix, err)
        return 0
    for issue in issues:
        if getattr(issue, "domain", None) != DOMAIN:
            continue
        issue_id = str(getattr(issue, "issue_id", "") or "")
        if issue_id.startswith(prefix) and issue_id != keep_issue_id:
            ir.async_delete_issue(hass, DOMAIN, issue_id)
            removed += 1
    return removed


def async_sync_opt_in_summary_repair(
    hass: HomeAssistant, pending_targets: list[TargetInfo]
) -> None:
    """Consolidate all undecided opt-in integrations into a single Repair."""
    summary_id = "opt_in_summary"
    async_clear_issues_by_prefix(hass, "opt_in_", keep_issue_id=summary_id)
    if not pending_targets:
        ir.async_delete_issue(hass, DOMAIN, summary_id)
        return

    target_options = {
        t.target_key: f"{t.name} ({t.full_repo})" if t.full_repo else t.name
        for t in sorted(pending_targets, key=lambda item: item.name.lower())
    }
    names = sorted({t.name for t in pending_targets})
    sample = ", ".join(names[:8])
    if len(names) > 8:
        sample = f"{sample} (+{len(names) - 8} more)"
    ir.async_create_issue(
        hass,
        DOMAIN,
        summary_id,
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key="integration_opt_in_summary",
        translation_placeholders={
            "count": str(len(pending_targets)),
            "targets": sample,
            "privacy_url": DOCS_PRIVACY_URL,
            "supported_url": DOCS_SUPPORTED_URL,
        },
        data={
            "kind": "opt_in_summary",
            "target_keys": ",".join(target_options.keys()),
            "target_options": json.dumps(target_options),
            "count": len(pending_targets),
            "targets": sample,
        },
    )


def _format_security_bullet(finding: SecurityFinding) -> str:
    """Format one security finding with versions, link, and recommendation."""
    ver_info = ""
    if finding.installed_version and finding.fixed_version:
        ver_info = f" (`{finding.installed_version}` → `>= {finding.fixed_version}`)"
    elif finding.installed_version:
        ver_info = f" (`{finding.installed_version}`)"
    elif finding.fixed_version:
        ver_info = f" (fix: `>= {finding.fixed_version}`)"
    title = (
        f"[{finding.title}]({finding.advisory_url})"
        if finding.advisory_url
        else finding.title
    )
    bullet = f"- **[{finding.severity.upper()}] {finding.integration_name}**: {title}{ver_info}"
    if finding.recommendation:
        bullet = f"{bullet}\n  - {finding.recommendation}"
    return bullet


def async_sync_security_summary_repair(
    hass: HomeAssistant,
    findings: list[SecurityFinding],
    *,
    snoozed_ids: set[str] | None = None,
) -> None:
    """Consolidate active critical/high security findings into one interactive Repair."""
    summary_id = "security_advisory_summary"
    async_clear_issues_by_prefix(hass, "security_", keep_issue_id=summary_id)

    snoozed = snoozed_ids or set()
    relevant = [
        f
        for f in findings
        if f.severity in ("critical", "high") and f.finding_id not in snoozed
    ]
    if not relevant:
        ir.async_delete_issue(hass, DOMAIN, summary_id)
        return

    seen: set[str] = set()
    unique: list[SecurityFinding] = []
    for item in relevant:
        if item.finding_id in seen:
            continue
        seen.add(item.finding_id)
        unique.append(item)

    critical_count = sum(1 for f in unique if f.severity == "critical")
    high_count = sum(1 for f in unique if f.severity == "high")
    unique.sort(
        key=lambda f: (0 if f.severity == "critical" else 1, f.integration_name.lower())
    )
    bullets = [_format_security_bullet(f) for f in unique[:10]]
    if len(unique) > 10:
        bullets.append(
            f"- … and {len(unique) - 10} more findings (see HA Sentinel sensors)."
        )
    details = "\n".join(bullets)
    severity = (
        ir.IssueSeverity.CRITICAL if critical_count > 0 else ir.IssueSeverity.ERROR
    )
    learn_more_url = next(
        (f.advisory_url for f in unique if f.advisory_url), DOCS_SUPPORTED_URL
    )
    ir.async_create_issue(
        hass,
        DOMAIN,
        summary_id,
        is_fixable=True,
        is_persistent=True,
        severity=severity,
        learn_more_url=learn_more_url,
        translation_key="security_advisory_summary",
        translation_placeholders={
            "total": str(len(unique)),
            "critical": str(critical_count),
            "high": str(high_count),
            "details": details,
        },
        data={
            "kind": "security_advisory_summary",
            "finding_ids": ",".join(f.finding_id for f in unique),
            "total": len(unique),
            "critical": critical_count,
            "high": high_count,
            "details": details,
        },
    )


class SecurityAdvisorySummaryRepairFlow(RepairsFlow):
    """Interactive repair flow to re-scan or acknowledge/snooze security advisories."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize security advisory summary repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Let the user re-scan now or snooze current advisories."""
        if user_input is not None:
            action = str(user_input.get("action") or "rescan")
            entries = self.hass.config_entries.async_entries(DOMAIN)
            coord = entries[0].runtime_data if entries else None
            if coord is None:
                return self.async_abort(reason="action_failed")
            try:
                if action == "snooze":
                    raw_ids = self._data.get("finding_ids") or []
                    ids = (
                        [k.strip() for k in raw_ids.split(",") if k.strip()]
                        if isinstance(raw_ids, str)
                        else [str(k).strip() for k in raw_ids if str(k).strip()]
                    )
                    coord.store.snooze_security_findings(ids)
                    coord.stats.security_critical_count = sum(
                        1
                        for f in coord.security_analyzer.findings
                        if f.severity in ("critical", "high")
                        and f.finding_id not in coord.store.snoozed_security_findings
                    )
                    await coord.store.async_save()
                    ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
                    coord.async_set_updated_data(coord._build_snapshot())
                else:
                    await coord.async_run_security_scan(force=True)
            except Exception as err:
                LOGGER.error("Security advisory repair action failed: %s", err)
                return self.async_abort(reason="action_failed")
            return self.async_create_entry(data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default="rescan"): SelectSelector(
                        SelectSelectorConfig(
                            options=["rescan", "snooze"],
                            translation_key="security_repair_action",
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
            description_placeholders={
                "total": str(self._data.get("total") or 0),
                "critical": str(self._data.get("critical") or 0),
                "high": str(self._data.get("high") or 0),
                "details": str(self._data.get("details") or ""),
            },
        )


class BulkOptInRepairFlow(RepairsFlow):
    """Interactive repair flow to opt in selected integrations with diagnostics/analytics toggles."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize bulk opt-in repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Apply per-integration opt-in decisions with optional diagnostics/analytics."""
        raw_opts = self._data.get("target_options")
        if isinstance(raw_opts, str):
            try:
                parsed_opts = json.loads(raw_opts)
            except ValueError:
                parsed_opts = {}
            target_options = (
                {str(k): str(v) for k, v in parsed_opts.items()}
                if isinstance(parsed_opts, dict)
                else {}
            )
        else:
            target_options = (
                {str(k): str(v) for k, v in raw_opts.items()}
                if isinstance(raw_opts, dict)
                else {}
            )
        raw_keys = self._data.get("target_keys") or ""
        all_keys = (
            [k.strip() for k in raw_keys.split(",") if k.strip()]
            if isinstance(raw_keys, str)
            else [str(k).strip() for k in raw_keys if str(k).strip()]
        )
        if not target_options and all_keys:
            target_options = {k: k for k in all_keys}
        if not all_keys and target_options:
            all_keys = list(target_options.keys())

        if user_input is not None:
            entries = self.hass.config_entries.async_entries(DOMAIN)
            coord = entries[0].runtime_data if entries else None
            diag_report = bool(user_input.get("diagnostic_reporting", True))
            analytics_opt = bool(user_input.get("analytics_enabled", False))
            if "selected_targets" in user_input:
                raw_selected = user_input.get("selected_targets") or []
                selected = {str(k).strip() for k in raw_selected if str(k).strip()}
            else:
                decision = str(user_input.get("decision") or "decline_all")
                selected = set(all_keys) if decision == "enable_all" else set()

            if coord is not None and all_keys:
                enabled_keys = [k for k in all_keys if k in selected]
                declined_keys = [k for k in all_keys if k not in selected]
                for key in enabled_keys:
                    coord.store.record_opt_in_decision(
                        key,
                        auto_reporting=True,
                        diagnostic_reporting=diag_report,
                        analytics_enabled=analytics_opt,
                    )
                for key in declined_keys:
                    coord.store.record_opt_in_decision(
                        key,
                        auto_reporting=False,
                        diagnostic_reporting=False,
                        analytics_enabled=False,
                    )
                await coord.async_refresh_discovery()
                await coord.store.async_save()
                coord.async_set_updated_data(coord._build_snapshot())
            ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
            return self.async_create_entry(data={})

        selector_options = [
            SelectOptionDict(value=k, label=label)
            for k, label in target_options.items()
        ]
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        "selected_targets", default=list(target_options.keys())
                    ): SelectSelector(
                        SelectSelectorConfig(
                            options=selector_options,
                            multiple=True,
                            mode=SelectSelectorMode.LIST,
                        )
                    ),
                    vol.Required("diagnostic_reporting", default=True): bool,
                    vol.Required("analytics_enabled", default=False): bool,
                }
            ),
            description_placeholders={
                "count": str(self._data.get("count") or len(target_options)),
                "targets": str(self._data.get("targets") or ""),
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )


class LeakGuardRepairFlow(RepairsFlow):
    """Interactive repair flow for Leak Guard blocks (issue draft or config backup)."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize leak guard repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Acknowledge block or retry config backup."""
        is_backup = self._data.get("kind") == "config_backup_leak_blocked"
        if user_input is not None:
            action = str(user_input.get("action") or "dismiss")
            if is_backup and action == "retry_backup":
                entries = self.hass.config_entries.async_entries(DOMAIN)
                coord = entries[0].runtime_data if entries else None
                if coord is None:
                    return self.async_abort(reason="action_failed")
                try:
                    await coord.config_backup.async_backup_config(reason="repair_retry")
                    ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
                    coord.async_set_updated_data(coord._build_snapshot())
                except Exception as err:
                    LOGGER.warning("Config backup retry failed: %s", err)
                    return self.async_abort(reason="action_failed")
                return self.async_create_entry(data={})
            ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
            return self.async_create_entry(data={})

        options = ["retry_backup", "dismiss"] if is_backup else ["dismiss"]
        default_action = "retry_backup" if is_backup else "dismiss"
        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default=default_action): SelectSelector(
                        SelectSelectorConfig(
                            options=options,
                            translation_key="leak_guard_repair_action",
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
            description_placeholders={
                "target": str(self._data.get("target") or "config_backup"),
                "reasons": str(self._data.get("reasons") or ""),
                "files": str(self._data.get("files") or ""),
            },
        )


class ConfigPullAvailableRepairFlow(RepairsFlow):
    """Interactive repair flow to pull or dismiss an available remote config update."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize config pull repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Apply remote config update or dismiss this reminder."""
        if user_input is not None:
            action = str(user_input.get("action") or "dismiss")
            if action == "pull_now":
                entries = self.hass.config_entries.async_entries(DOMAIN)
                coord = entries[0].runtime_data if entries else None
                if coord is None:
                    return self.async_abort(reason="action_failed")
                try:
                    pull_res = await coord.config_backup.async_pull_config(
                        commit_sha=str(self._data.get("full_sha") or "") or None
                    )
                    coord.async_set_updated_data(coord._build_snapshot())
                    if not getattr(pull_res, "success", True):
                        return self.async_abort(reason="action_failed")
                except Exception as err:
                    LOGGER.error("Config pull repair action failed: %s", err)
                    return self.async_abort(reason="action_failed")
            ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
            return self.async_create_entry(data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default="pull_now"): SelectSelector(
                        SelectSelectorConfig(
                            options=["pull_now", "dismiss"],
                            translation_key="config_pull_repair_action",
                            mode=SelectSelectorMode.LIST,
                        )
                    )
                }
            ),
            description_placeholders={
                "repo": str(self._data.get("repo") or ""),
                "branch": str(self._data.get("branch") or "main"),
                "sha": str(self._data.get("sha") or ""),
            },
        )
