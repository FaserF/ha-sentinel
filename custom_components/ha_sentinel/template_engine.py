"""Intelligent GitHub Issue Template / Form parser and variable mapper."""

from __future__ import annotations

import platform
from typing import Any

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.system_info import async_get_system_info

from .const import FINGERPRINT_PREFIX, INSTANCE_ID_PREFIX, TARGET_ADDON
from .dedup import is_dev_or_edge
from .github_client import GitHubClient
from .ha_context import collect_ha_target_context
from .models import LogEvent, RenderedIssue, TargetInfo
from .template_fields import (
    _TEMPLATE_SPEC,
    _build_concise_summary,
    _infer_install_type,
    _match_dropdown_option,
    _resolve_field_value,
    _select_bug_template,
)

__all__ = [
    "IssueTemplateEngine",
    "_TEMPLATE_SPEC",
    "_build_concise_summary",
    "_infer_install_type",
    "_match_dropdown_option",
    "_resolve_field_value",
    "_select_bug_template",
]


class IssueTemplateEngine:
    """Fetches target issue templates and renders variable-filled bug reports."""

    def __init__(self, github: GitHubClient) -> None:
        """Initialize template engine."""
        self._github = github

    async def async_render_issue(
        self,
        hass: HomeAssistant,
        target: TargetInfo,
        event: LogEvent,
        *,
        sanitized_message: str,
        sanitized_traceback: str,
        fingerprint: str,
        occurrences: int,
        first_seen: str,
        last_seen: str,
        regression_of: int | None = None,
        instance_id: str = "",
        ecosystem_context: dict[str, Any] | None = None,
        classification_category: str = "",
    ) -> RenderedIssue:
        """Render title, labels, and Markdown body matching target repo's issue form."""
        owner = target.repo_owner or ""
        repo = target.repo_name or ""
        full_repo = f"{owner}/{repo}"

        sys_info = await async_get_system_info(hass)
        ha_install_type = _infer_install_type(sys_info)

        logs_parts = [f"[{event.severity}] [{event.logger_name}] {sanitized_message}"]
        if sanitized_traceback:
            logs_parts.append(sanitized_traceback)
        logs_block = "\n".join(logs_parts).strip()

        clean_summary = _build_concise_summary(sanitized_message, event.exception_type)
        target_kind_label = (
            "Supervisor add-on" if target.kind == TARGET_ADDON else "custom integration"
        )
        problem_lines = [
            f"Automated error detection for {target_kind_label} **{target.name}** (`{target.short_name}`).",
            "",
            f"- **Severity:** `{event.severity}`",
            f"- **Version:** `{target.version}` (channel: `{target.channel}`)",
            f"- **Logger:** `{event.logger_name}`",
            f"- **Occurrences:** `{occurrences}` (first: `{first_seen}`, last: `{last_seen}`)",
            f"- **Summary:** {clean_summary}",
        ]
        if event.exception_type:
            problem_lines.append(f"- **Exception / Fault:** `{event.exception_type}`")
        if event.location:
            problem_lines.append(f"- **Source Location:** `{event.location}`")
        if classification_category:
            problem_lines.append(f"- **Category:** `{classification_category}`")
        if "restart loop" in sanitized_message.lower():
            problem_lines.append(
                "- **Triage Hint:** Add-on entered a startup restart loop; inspect the surrounding log context below for the initial crash cause."
            )
        if regression_of:
            problem_lines.append(
                f"- **Regression Notice:** Previously closed in #{regression_of}, still occurring on `{target.version}`."
            )

        ha_ctx = (
            collect_ha_target_context(hass, target)
            if target.diagnostic_reporting
            else {}
        )
        additional_lines = [
            f"- Home Assistant Core: `{HA_VERSION}` ({ha_install_type})",
            f"- Python: `{platform.python_version()}`",
            f"- Target identifier: `{target.identifier}`",
            *(
                [f"- Root-Cause Classification: `{classification_category}`"]
                if classification_category
                else []
            ),
            *([f"- Sentinel Instance ID: `{instance_id}`"] if instance_id else []),
            *ha_ctx.get("extra_diagnostic_bullets", []),
            *(ecosystem_context.get("bullets", []) if ecosystem_context else []),
        ]

        ctx: dict[str, Any] = {
            "ha_version": HA_VERSION,
            "ha_install_type": ha_install_type,
            "python_version": platform.python_version(),
            "target_name": target.name,
            "target_short_name": target.short_name,
            "target_kind": target.kind,
            "target_kind_label": target_kind_label,
            "target_version": target.version,
            "target_channel": target.channel,
            "is_prerelease": is_dev_or_edge(target),
            "severity": event.severity,
            "logger_name": event.logger_name,
            "occurrences": occurrences,
            "first_seen": first_seen,
            "last_seen": last_seen,
            "logs_block": logs_block,
            "problem_summary": "\n".join(problem_lines),
            "additional_context": "\n".join(additional_lines),
            "device_model": ha_ctx.get("device_model", ""),
            "app_sw_version": ha_ctx.get("app_sw_version", ""),
            "variant": ha_ctx.get("variant", ""),
            "connection_method": ha_ctx.get("connection_method", ""),
            "plan": ha_ctx.get("plan", ""),
            "related_addon_version": ha_ctx.get("related_addon_version", ""),
            "departure_type": ha_ctx.get("departure_type", ""),
            "num_departures": ha_ctx.get("num_departures", ""),
            "api_endpoint": ha_ctx.get("api_endpoint", ""),
        }

        raw_templates = await self._github.async_fetch_bug_templates(owner, repo)
        selected = _select_bug_template(raw_templates, target_kind=target.kind)

        concise = _build_concise_summary(sanitized_message, event.exception_type)
        labels: list[str] = ["bug"]
        title_prefix = "[Bug]: "
        body_sections: list[str] = []
        template_used = "default"

        if selected and selected["kind"] == "yaml_form":
            template_used = selected["path"]
            form = selected["data"]
            raw_prefix = str(form.get("title") or "[Bug]: ")
            title_prefix = raw_prefix if raw_prefix.endswith(" ") else f"{raw_prefix} "
            raw_labels = form.get("labels")
            if isinstance(raw_labels, list) and raw_labels:
                labels = [str(lbl) for lbl in raw_labels if str(lbl).strip()]

            for item in form.get("body", []):
                if not isinstance(item, dict):
                    continue
                resolved = _resolve_field_value(item, ctx)
                if resolved:
                    field_label, field_val = resolved
                    body_sections.append(f"### {field_label}\n\n{field_val}")
        elif selected and selected["kind"] == "markdown":
            template_used = selected["path"]
            body_sections.extend(
                [
                    f"### Describe the bug\n\n{ctx['problem_summary']}",
                    f"### Environment\n\n{ctx['additional_context']}",
                    f"### Diagnostic Logs\n\n```text\n{logs_block}\n```",
                ]
            )
        else:
            body_sections.extend(
                [
                    f"### Summary\n\n{ctx['problem_summary']}",
                    f"### Environment\n\n{ctx['additional_context']}",
                    f"### Sanitized Logs\n\n```text\n{logs_block}\n```",
                ]
            )

        eco_excerpt = str((ecosystem_context or {}).get("log_excerpt") or "").strip()
        if eco_excerpt:
            body_sections.append(
                f"### Correlated Companion Service Logs\n\n```text\n{eco_excerpt}\n```"
            )

        ctx_lines = [ln for ln in (event.context_lines or []) if ln.strip()]
        if ctx_lines:
            ctx_block = "\n".join(ctx_lines[-20:])
            body_sections.append(
                "<details>\n"
                f"<summary>📋 Surrounding Log Context ({len(ctx_lines)} lines)</summary>\n\n"
                f"```text\n{ctx_block}\n```\n"
                "</details>"
            )

        monorepo_prefix = f"[{target.short_name}] " if target.is_monorepo else ""
        full_title = f"{title_prefix}{monorepo_prefix}{concise}".strip()[:120]

        instance_part = f" {INSTANCE_ID_PREFIX}{instance_id}" if instance_id else ""
        marker = (
            f"<!-- {FINGERPRINT_PREFIX}{fingerprint}{instance_part} "
            f"version={target.version} target={target.target_key} -->"
        )
        footer = (
            "---\n"
            "*Reported automatically by [HA Sentinel](https://github.com/FaserF/ha-sentinel). "
            "All credentials, tokens, hosts, and personal identifiers were redacted prior to submission.*\n"
            f"{marker}"
        )
        body_sections.append(footer)

        return RenderedIssue(
            repo=full_repo,
            title=full_title,
            body="\n\n".join(body_sections),
            labels=labels,
            template_used=template_used,
            fingerprint=fingerprint,
        )
