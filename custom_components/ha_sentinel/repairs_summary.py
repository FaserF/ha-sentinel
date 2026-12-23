"""Consolidated non-spammy Repair helpers and bulk opt-in flow for HA Sentinel."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant import data_entry_flow
from homeassistant.components.repairs import RepairsFlow
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import DOCS_PRIVACY_URL, DOCS_SUPPORTED_URL, DOMAIN
from .models import SecurityFinding, TargetInfo


def async_clear_issues_by_prefix(
    hass: HomeAssistant, prefix: str, *, keep_issue_id: str | None = None
) -> int:
    """Remove legacy per-item HA Sentinel repairs matching prefix."""
    removed = 0
    try:
        registry = ir.async_get(hass)
        issues = list(getattr(registry, "issues", {}).values())
    except Exception:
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
            "target_keys": ",".join(t.target_key for t in pending_targets),
            "count": len(pending_targets),
            "targets": sample,
        },
    )


def async_sync_security_summary_repair(
    hass: HomeAssistant, findings: list[SecurityFinding]
) -> None:
    """Consolidate critical/high security findings into one deduplicated Repair."""
    summary_id = "security_advisory_summary"
    async_clear_issues_by_prefix(hass, "security_", keep_issue_id=summary_id)

    relevant = [f for f in findings if f.severity in ("critical", "high")]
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
    bullets = [
        f"- **[{f.severity.upper()}] {f.integration_name}**: {f.title}"
        for f in unique[:10]
    ]
    if len(unique) > 10:
        bullets.append(
            f"- … and {len(unique) - 10} more findings (see HA Sentinel sensors)."
        )
    severity = (
        ir.IssueSeverity.CRITICAL if critical_count > 0 else ir.IssueSeverity.ERROR
    )
    ir.async_create_issue(
        hass,
        DOMAIN,
        summary_id,
        is_fixable=False,
        is_persistent=True,
        severity=severity,
        learn_more_url=DOCS_SUPPORTED_URL,
        translation_key="security_advisory_summary",
        translation_placeholders={
            "total": str(len(unique)),
            "critical": str(critical_count),
            "high": str(high_count),
            "details": "\n".join(bullets),
        },
    )


class BulkOptInRepairFlow(RepairsFlow):
    """Single-click repair flow to apply an opt-in decision to all pending targets."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize bulk opt-in repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Apply one choice to all undecided integrations at once."""
        if user_input is not None:
            decision = str(user_input.get("decision") or "decline_all")
            auto_report = decision == "enable_all"
            diag_report = decision == "enable_all"
            entries = self.hass.config_entries.async_entries(DOMAIN)
            coord = entries[0].runtime_data if entries else None
            raw_keys = self._data.get("target_keys") or ""
            target_keys = (
                [k.strip() for k in raw_keys.split(",") if k.strip()]
                if isinstance(raw_keys, str)
                else [str(k).strip() for k in raw_keys if str(k).strip()]
            )
            if coord is not None and target_keys:
                await coord.async_apply_bulk_opt_in_decisions(
                    target_keys,
                    auto_reporting=auto_report,
                    diagnostic_reporting=diag_report,
                    analytics_enabled=False,
                )
            ir.async_delete_issue(self.hass, DOMAIN, self._issue_id)
            return self.async_create_entry(data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required("decision", default="enable_all"): vol.In(
                        {
                            "enable_all": "Enable redacted error & diagnostic reporting for all",
                            "decline_all": "Decline all for now (configure individually in Options)",
                        }
                    )
                }
            ),
            description_placeholders={
                "count": str(self._data.get("count") or 0),
                "targets": str(self._data.get("targets") or ""),
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )
