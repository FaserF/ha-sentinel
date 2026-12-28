"""Manual GitHub Issue Reporter for HA Sentinel Web UI Panel."""

from __future__ import annotations

import importlib
import json
import platform
from typing import TYPE_CHECKING, Any

from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.system_info import async_get_system_info

from .auth import GitHubAuthError
from .const import CONF_DRY_RUN, LOGGER, TARGET_INTEGRATION
from .ecosystem import build_ecosystem_pairs
from .github_types import (
    GitHubAPIError,
    GitHubNetworkError,
    GitHubRateLimitError,
)
from .manual_reporter_forms import (
    _build_manual_context,
    _normalize_form_fields,
    _prefill_dropdown,
    _prefill_input,
    async_get_target_forms,
)
from .models import TargetInfo
from .template_engine import _infer_install_type

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

_MAX_DIAG_CHARS = 6000
_MAX_LOGS_CHARS = 6000

__all__ = [
    "_build_manual_context",
    "_normalize_form_fields",
    "_prefill_dropdown",
    "_prefill_input",
    "async_build_manual_preview",
    "async_collect_target_diagnostics",
    "async_get_target_forms",
    "async_submit_manual_issue",
]


def _import_diagnostics_module(domain: str) -> Any | None:
    """Import an integration's diagnostics module if present."""
    for prefix in (
        f"custom_components.{domain}.diagnostics",
        f"homeassistant.components.{domain}.diagnostics",
    ):
        try:
            return importlib.import_module(prefix)
        except ImportError:
            continue
    return None


async def async_collect_target_diagnostics(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    target: TargetInfo,
) -> str:
    """Collect and redact integration diagnostics JSON and recent logs for target."""
    parts: list[str] = []

    if target.kind == TARGET_INTEGRATION and target.identifier:
        entries = hass.config_entries.async_entries(target.identifier)
        if entries:
            diag_mod = await hass.async_add_executor_job(
                _import_diagnostics_module, target.identifier
            )
            diag_fn = getattr(diag_mod, "async_get_config_entry_diagnostics", None)
            if callable(diag_fn):
                entry_diags: list[Any] = []
                for entry in entries[:2]:
                    try:
                        data = await diag_fn(hass, entry)
                        entry_diags.append({"entry_title": entry.title, "data": data})
                    except Exception as err:
                        LOGGER.debug(
                            "Diagnostics collection failed for %s: %s",
                            target.identifier,
                            err,
                        )
                if entry_diags:
                    raw_json = json.dumps(entry_diags, default=str, indent=2)
                    redacted_json = coord.redactor.redact(raw_json).text
                    if len(redacted_json) > _MAX_DIAG_CHARS:
                        redacted_json = (
                            f"{redacted_json[:_MAX_DIAG_CHARS]}\n... (truncated)"
                        )
                    parts.append(
                        f"**Integration Diagnostics (`{target.identifier}`)**\n\n"
                        f"```json\n{redacted_json}\n```"
                    )

    recent_logs = coord.get_recent_logs(target.target_key)
    if recent_logs:
        raw_logs = "\n".join(recent_logs[-30:])
        redacted_logs = coord.redactor.redact(raw_logs).text
        if len(redacted_logs) > _MAX_LOGS_CHARS:
            redacted_logs = f"... (truncated)\n{redacted_logs[-_MAX_LOGS_CHARS:]}"
        parts.append(
            f"**Recent Logs (`{target.short_name}`)**\n\n```text\n{redacted_logs}\n```"
        )

    if not parts:
        return (
            "<details>\n<summary>Diagnostics & Recent Logs</summary>\n\n"
            "_No integration diagnostics or recent error logs available for this target._\n"
            "</details>"
        )

    joined = "\n\n".join(parts)
    return (
        "<details>\n<summary>Diagnostics & Recent Logs</summary>\n\n"
        f"{joined}\n\n</details>"
    )


async def _build_environment_section(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    target: TargetInfo,
) -> str:
    """Build non-sensitive environment summary Markdown section."""
    sys_info = await async_get_system_info(hass)
    install_type = _infer_install_type(sys_info)
    lines = [
        "### Environment",
        "",
        f"- **Home Assistant Core:** `{HA_VERSION}` ({install_type})",
        f"- **Python:** `{platform.python_version()}`",
        f"- **OS / Architecture:** `{platform.system()} {platform.machine()}`",
        f"- **{target.name}:** `{target.version}` (channel: `{target.channel}`)",
    ]
    for pair in build_ecosystem_pairs(coord.targets):
        if pair["integration"] == target.target_key:
            companions = ", ".join(
                f"{c['name']} (`{c['version']}`)" for c in pair["companions"]
            )
            if companions:
                lines.append(f"- **Related Services:** {companions}")
    return "\n".join(lines)


async def async_build_manual_preview(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Render, redact, and leak-check a manual issue report preview."""
    target_key = str(payload["target_key"])
    target = coord.targets.get(target_key)
    if (
        target is None
        or not target.repo_owner
        or not target.repo_name
        or not target.full_repo
    ):
        raise ValueError(f"Unknown or non-GitHub target: {target_key}")

    raw_title = str(payload.get("title") or "").strip()
    if not raw_title:
        raise ValueError("Issue title is required")

    sections: list[str] = []
    values = payload.get("values") or {}
    form_fields = payload.get("fields") or []
    labels = [str(lbl) for lbl in (payload.get("labels") or []) if str(lbl).strip()]

    if isinstance(form_fields, list) and form_fields:
        for field in form_fields:
            if not isinstance(field, dict):
                continue
            ftype = str(field.get("type") or "")
            if ftype == "markdown":
                continue
            fid = str(field.get("id") or "")
            label = str(field.get("label") or fid).strip()
            val = values.get(fid)
            if ftype == "checkboxes" and isinstance(field.get("options"), list):
                checked_flags = val if isinstance(val, list) else []
                cb_lines: list[str] = []
                for idx, opt in enumerate(field["options"]):
                    opt_lbl = (
                        str(opt.get("label") or "")
                        if isinstance(opt, dict)
                        else str(opt)
                    )
                    is_checked = (
                        bool(checked_flags[idx]) if idx < len(checked_flags) else False
                    )
                    cb_lines.append(f"- [{'x' if is_checked else ' '}] {opt_lbl}")
                rendered_val = "\n".join(cb_lines)
            else:
                rendered_val = str(val or "").strip() or "_No response_"
                render_lang = str(field.get("render") or "").strip()
                if (
                    ftype == "textarea"
                    and render_lang
                    and not rendered_val.startswith("```")
                ):
                    rendered_val = f"```{render_lang}\n{rendered_val}\n```"
            sections.append(f"### {label}\n\n{rendered_val}")
    else:
        desc = str(values.get("description") or "").strip()
        if not desc:
            raise ValueError("Issue description is required")
        sections.append(f"### Description\n\n{desc}")

    if payload.get("include_diagnostics"):
        diag_block = await async_collect_target_diagnostics(hass, coord, target)
        if diag_block:
            sections.append(diag_block)

    if payload.get("include_environment"):
        sections.append(await _build_environment_section(hass, coord, target))

    sections.append(
        "---\n"
        "*Submitted via [HA Sentinel](https://faserf.github.io/ha-sentinel/) "
        "Manual Issue Reporter.*"
    )

    raw_body = "\n\n".join(sections)
    red_title = coord.redactor.redact(raw_title)
    red_body = coord.redactor.redact(raw_body)
    safe, reasons = coord.redactor.verify_no_leaks(red_title.text, red_body.text)

    similar_issues: list[dict[str, Any]] = []
    try:
        query_terms = " ".join(red_title.text.split()[:6])
        if query_terms:
            items = await coord.github.async_search_issues(
                target.repo_owner, target.repo_name, query_terms, per_page=3
            )
            similar_issues = [
                {
                    "number": it.get("number"),
                    "title": it.get("title", ""),
                    "url": it.get("html_url", ""),
                    "state": it.get("state", "open"),
                }
                for it in items
                if isinstance(it, dict) and it.get("html_url")
            ]
    except (
        GitHubAPIError,
        GitHubAuthError,
        GitHubNetworkError,
        GitHubRateLimitError,
    ) as err:
        LOGGER.debug("Similar issues search skipped for %s: %s", target.full_repo, err)

    from .const import CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET
    from .scrum_hub_client import discover_agy_panel_url, discover_cevlon_scrum_url

    default_target = str(coord.config.get(CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET) or "github").strip().lower()
    if default_target not in ("github", "scrum", "both"):
        default_target = "github"

    return {
        "repo": target.full_repo,
        "title": red_title.text[:120],
        "body": red_body.text,
        "labels": labels,
        "replacements_count": red_title.replacements_count
        + red_body.replacements_count,
        "leak_guard_passed": safe,
        "leak_guard_reasons": reasons,
        "similar_issues": similar_issues,
        "scrum_hub_url": discover_cevlon_scrum_url(hass, coord.config),
        "agy_panel_url": discover_agy_panel_url(hass),
        "default_target": default_target,
    }


async def async_submit_manual_issue(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    payload: dict[str, Any],
) -> dict[str, Any]:
    """Submit a manually composed issue directly to GitHub."""
    opts = {**coord.entry.data, **coord.entry.options}
    if bool(opts.get(CONF_DRY_RUN, False)):
        raise ValueError("Dry-run mode is enabled; disable dry-run to submit to GitHub")

    preview = await async_build_manual_preview(hass, coord, payload)
    if not preview["leak_guard_passed"]:
        reasons = ", ".join(preview["leak_guard_reasons"])
        raise ValueError(f"Blocked by Leak Guard: {reasons}")

    target = coord.targets[str(payload["target_key"])]
    assert target.repo_owner and target.repo_name
    from .const import CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET
    from .scrum_bridge import async_post_issue_hooks
    from .scrum_hub_client import async_report_internal_issue_to_scrum

    issue_target = str(payload.get("target") or opts.get(CONF_ISSUE_TARGET, DEFAULT_ISSUE_TARGET) or "github").strip().lower()
    if issue_target not in ("github", "scrum", "both"):
        issue_target = "github"

    if issue_target == "scrum":
        scrum_res = await async_report_internal_issue_to_scrum(
            hass,
            coord.config,
            title=preview["title"],
            body=preview["body"],
            repo_full_name=f"{target.repo_owner}/{target.repo_name}",
            labels=preview["labels"],
            affected_version=str(target.version or ""),
            internal_only=True,
        )
        if not scrum_res.get("ok"):
            raise ValueError(f"Scrum Hub report failed: {scrum_res.get('error', 'unknown')}")
        issue_key = str(scrum_res.get("issue_key") or scrum_res.get("key") or "")
        issue_url = str(scrum_res.get("issue_url") or "")
        coord.stats.issues_created += 1
        coord.stats.last_issue_url = issue_url or coord.stats.last_issue_url
        return {
            "ok": True,
            "target": "scrum",
            "internal_only": True,
            "issue_key": issue_key,
            "issue_url": issue_url,
            "title": preview["title"],
        }

    result = await coord.github.async_create_issue(
        target.repo_owner,
        target.repo_name,
        preview["title"],
        preview["body"],
        labels=preview["labels"] or None,
        account_id=target.account_id,
    )
    coord.stats.issues_created += 1

    await async_post_issue_hooks(
        coord.hass,
        coord.config,
        title=preview["title"],
        body=preview["body"],
        repo_full_name=f"{target.repo_owner}/{target.repo_name}",
        created=result,
    )
    coord.stats.last_issue_url = str(result.get("html_url") or "")
    return {
        "ok": True,
        "target": issue_target,
        "issue_number": result.get("number"),
        "issue_url": str(result.get("html_url") or ""),
        "title": preview["title"],
    }
