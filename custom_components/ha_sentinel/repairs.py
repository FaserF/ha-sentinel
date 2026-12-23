"""Interactive Home Assistant Repairs for opt-in prompts, drafts, leaks, and advisories."""

from __future__ import annotations

import re
from typing import Any

import voluptuous as vol
from homeassistant import data_entry_flow
from homeassistant.components.repairs import ConfirmRepairFlow, RepairsFlow
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import (
    CONF_DRAFT_NOTIFICATION_MODE,
    CONF_DRAFT_NOTIFY_SERVICE,
    DEFAULT_DRAFT_NOTIFICATION_MODE,
    DEFAULT_DRAFT_NOTIFY_SERVICE,
    DOCS_PRIVACY_URL,
    DOCS_SUPPORTED_URL,
    DOMAIN,
    DRAFT_ALERT_NOTIFICATION,
    LOGGER,
)
from .models import PendingDraft, SecurityFinding, TargetInfo
from .notifications import (
    async_clear_draft_notification,
    async_raise_draft_notification,
)


def async_raise_opt_in_repair(hass: HomeAssistant, target: TargetInfo) -> None:
    """Create an opt-in Repair prompting the user for an officially supported integration."""
    issue_id = f"opt_in_{target.short_name}"
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id,
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key="integration_opt_in",
        translation_placeholders={
            "target": target.name,
            "repo": target.full_repo or target.short_name,
            "privacy_url": DOCS_PRIVACY_URL,
            "supported_url": DOCS_SUPPORTED_URL,
        },
        data={
            "kind": "opt_in",
            "target_key": target.target_key,
            "target_name": target.name,
            "repo": target.full_repo or "",
            "analytics_supported": target.analytics_supported,
        },
    )


def async_clear_opt_in_repair(hass: HomeAssistant, short_name: str) -> None:
    """Clear opt-in Repair once the user makes a decision."""
    ir.async_delete_issue(hass, DOMAIN, f"opt_in_{short_name}")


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
    """Consolidate all undecided opt-in integrations into a single non-spammy Repair."""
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
            "target_keys": [t.target_key for t in pending_targets],
            "count": len(pending_targets),
            "targets": sample,
        },
    )


def async_sync_security_summary_repair(
    hass: HomeAssistant, findings: list[SecurityFinding]
) -> None:
    """Consolidate critical/high security findings into one deduplicated summary Repair."""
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
    unique.sort(key=lambda f: (0 if f.severity == "critical" else 1, f.integration_name.lower()))
    bullets = [
        f"- **[{f.severity.upper()}] {f.integration_name}**: {f.title}"
        for f in unique[:10]
    ]
    if len(unique) > 10:
        bullets.append(f"- … and {len(unique) - 10} more findings (see HA Sentinel sensors).")
    severity = ir.IssueSeverity.CRITICAL if critical_count > 0 else ir.IssueSeverity.ERROR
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


def async_raise_security_advisory_repair(
    hass: HomeAssistant, finding: SecurityFinding
) -> None:
    """Create a persistent Repair alert for a critical or high security advisory."""
    severity = (
        ir.IssueSeverity.CRITICAL
        if finding.severity == "critical"
        else ir.IssueSeverity.ERROR
    )
    ir.async_create_issue(
        hass,
        DOMAIN,
        f"security_{finding.finding_id}",
        is_fixable=False,
        is_persistent=True,
        severity=severity,
        learn_more_url=finding.advisory_url or None,
        translation_key="security_advisory_detected",
        translation_placeholders={
            "integration": finding.integration_name,
            "severity": finding.severity.upper(),
            "title": finding.title,
            "summary": finding.summary[:350],
            "advisory_url": finding.advisory_url or DOCS_SUPPORTED_URL,
        },
    )


def async_raise_draft_repair(
    hass: HomeAssistant,
    draft_id: str,
    repo: str,
    title: str,
    target_name: str,
    excerpt: str,
) -> None:
    """Create or update an actionable Repair for a pending GitHub issue draft."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        f"draft_{draft_id}",
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key="pending_draft_approval",
        translation_placeholders={
            "target": target_name,
            "repo": repo,
            "title": title,
            "excerpt": excerpt[:400],
        },
        data={
            "kind": "draft",
            "draft_id": draft_id,
            "repo": repo,
            "title": title,
            "excerpt": excerpt[:600],
        },
    )


def async_raise_leak_guard_repair(
    hass: HomeAssistant,
    target_name: str,
    reasons: list[str],
) -> None:
    """Create a persistent Repair alert when Layer 4 Leak Guard aborts submission."""
    reason_str = ", ".join(reasons) if reasons else "suspected_secret"
    slug = re.sub(r"[^a-z0-9_]+", "_", target_name.lower()).strip("_") or "target"
    raw_id = f"leak_guard_{target_name}"
    clean_id = f"leak_guard_{slug}"
    if raw_id != clean_id:
        ir.async_delete_issue(hass, DOMAIN, raw_id)
    ir.async_create_issue(
        hass,
        DOMAIN,
        clean_id,
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.ERROR,
        translation_key="leak_guard_blocked",
        translation_placeholders={
            "target": target_name,
            "reasons": reason_str,
        },
        data={"kind": "leak_guard", "target": target_name, "reasons": reason_str},
    )


def async_clear_draft_repair(hass: HomeAssistant, draft_id: str) -> None:
    """Delete Repair notification for an approved or dismissed draft."""
    ir.async_delete_issue(hass, DOMAIN, f"draft_{draft_id}")


async def async_raise_draft_alert(
    hass: HomeAssistant,
    draft: PendingDraft,
    *,
    config: dict[str, Any] | None = None,
    alert_mode: str | None = None,
    notify_service: str | None = None,
    excerpt: str = "",
) -> None:
    """Create configured alert (repair or interactive notification) for a draft."""
    cfg = config or {}
    mode = alert_mode or str(
        cfg.get(CONF_DRAFT_NOTIFICATION_MODE, DEFAULT_DRAFT_NOTIFICATION_MODE)
    )
    notify = (
        notify_service
        if notify_service is not None
        else str(cfg.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE) or "")
    ).strip()
    preview = excerpt or draft.body[:400]
    if mode == DRAFT_ALERT_NOTIFICATION:
        async_clear_draft_repair(hass, draft.draft_id)
        await async_raise_draft_notification(
            hass, draft, excerpt=preview, notify_service=notify
        )
        return

    await async_clear_draft_notification(hass, draft.draft_id, notify_service=notify)
    async_raise_draft_repair(
        hass,
        draft.draft_id,
        draft.repo,
        draft.title,
        draft.target_name,
        preview,
    )


async def async_clear_draft_alert(
    hass: HomeAssistant,
    draft_id: str,
    *,
    config: dict[str, Any] | None = None,
    notify_service: str | None = None,
) -> None:
    """Clear both Repair and notification alerts for an approved/dismissed draft."""
    cfg = config or {}
    notify = (
        notify_service
        if notify_service is not None
        else str(cfg.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE) or "")
    ).strip()
    async_clear_draft_repair(hass, draft_id)
    await async_clear_draft_notification(hass, draft_id, notify_service=notify)


async def async_sync_draft_alerts(
    hass: HomeAssistant,
    pending_drafts: dict[str, PendingDraft],
    config: dict[str, Any],
) -> None:
    """Reconcile active Repair/notification alerts with persisted pending drafts."""
    alert_mode = str(
        config.get(CONF_DRAFT_NOTIFICATION_MODE, DEFAULT_DRAFT_NOTIFICATION_MODE)
    )
    notify_service = str(
        config.get(CONF_DRAFT_NOTIFY_SERVICE, DEFAULT_DRAFT_NOTIFY_SERVICE) or ""
    ).strip()
    for draft in pending_drafts.values():
        if not draft.dry_run_only:
            await async_raise_draft_alert(
                hass,
                draft,
                alert_mode=alert_mode,
                notify_service=notify_service,
            )


class OptInIntegrationRepairFlow(RepairsFlow):
    """Repair flow allowing users to opt in or opt out of automated reporting."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize opt-in repair flow."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Ask user whether automated error/diagnostic reporting & analytics may run."""
        analytics_supported = bool(self._data.get("analytics_supported", False))
        if user_input is not None:
            target_key = str(self._data.get("target_key") or "")
            auto_report = bool(user_input.get("opt_in_error_reporting", False))
            diag_report = bool(user_input.get("opt_in_diagnostics", False))
            analytics_opt = bool(user_input.get("opt_in_analytics", False))

            entries = self.hass.config_entries.async_entries(DOMAIN)
            coord = entries[0].runtime_data if entries else None
            if coord is not None and target_key:
                await coord.async_apply_opt_in_decision(
                    target_key,
                    auto_reporting=auto_report,
                    diagnostic_reporting=diag_report,
                    analytics_enabled=analytics_opt,
                )
            return self.async_create_entry(data={})

        fields: dict[Any, Any] = {
            vol.Required("opt_in_error_reporting", default=True): bool,
            vol.Required("opt_in_diagnostics", default=True): bool,
        }
        if analytics_supported:
            fields[vol.Required("opt_in_analytics", default=False)] = bool

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(fields),
            description_placeholders={
                "target": str(
                    self._data.get("target_name") or self._data.get("repo") or ""
                ),
                "repo": str(self._data.get("repo") or ""),
                "privacy_url": DOCS_PRIVACY_URL,
                "supported_url": DOCS_SUPPORTED_URL,
            },
        )


class PendingDraftRepairFlow(RepairsFlow):
    """Repair flow allowing 1-click publish or dismissal of a queued draft."""

    def __init__(self, issue_id: str, data: dict[str, Any] | None) -> None:
        """Initialize repair flow for a pending draft."""
        super().__init__()
        self._issue_id = issue_id
        self._data = data or {}

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> data_entry_flow.FlowResult:
        """Prompt user to approve, keep in queue, or dismiss the draft."""
        if user_input is not None:
            action = user_input["action"]
            draft_id = str(self._data.get("draft_id", ""))
            entries = self.hass.config_entries.async_entries(DOMAIN)
            coordinator = entries[0].runtime_data if entries else None

            if coordinator is not None and draft_id:
                try:
                    if action == "approve":
                        await coordinator.async_approve_draft(draft_id)
                    elif action == "dismiss":
                        await coordinator.async_dismiss_draft(draft_id)
                except Exception as err:
                    LOGGER.error("Draft repair action failed for %s: %s", draft_id, err)
                    return self.async_abort(reason="action_failed")

            return self.async_create_entry(data={})

        return self.async_show_form(
            step_id="init",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default="approve"): vol.In(
                        {
                            "approve": "Approve & create GitHub issue",
                            "dismiss": "Dismiss & ignore this error",
                        }
                    )
                }
            ),
            description_placeholders={
                "target": str(
                    self._data.get("target_name") or self._data.get("repo", "")
                ),
                "repo": str(self._data.get("repo", "")),
                "title": str(self._data.get("title", "")),
                "excerpt": str(self._data.get("excerpt", "")),
            },
        )


class BulkOptInRepairFlow(RepairsFlow):
    """Single-click repair flow to apply an opt-in decision to all pending integrations."""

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
            analytics_opt = False
            entries = self.hass.config_entries.async_entries(DOMAIN)
            coord = entries[0].runtime_data if entries else None
            target_keys = [
                str(k) for k in (self._data.get("target_keys") or []) if str(k).strip()
            ]
            if coord is not None and target_keys:
                await coord.async_apply_bulk_opt_in_decisions(
                    target_keys,
                    auto_reporting=auto_report,
                    diagnostic_reporting=diag_report,
                    analytics_enabled=analytics_opt,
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


async def async_create_fix_flow(
    hass: HomeAssistant,
    issue_id: str,
    data: dict[str, Any] | None,
) -> RepairsFlow:
    """Create the appropriate Repair flow handler."""
    if data and data.get("kind") == "opt_in_summary":
        return BulkOptInRepairFlow(issue_id, data)
    if data and data.get("kind") == "opt_in":
        return OptInIntegrationRepairFlow(issue_id, data)
    if data and data.get("kind") == "draft":
        return PendingDraftRepairFlow(issue_id, data)
    return ConfirmRepairFlow()
