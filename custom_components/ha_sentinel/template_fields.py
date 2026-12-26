"""Issue form field inference, matching, and value resolution helpers."""

from __future__ import annotations

import re
from typing import Any

import yaml

from .const import LOGGER, TARGET_ADDON
from .shared_specs import load_shared_spec

_TEMPLATE_SPEC = load_shared_spec("template-conventions.json")


def _infer_install_type(sys_info: dict[str, Any]) -> str:
    """Map Home Assistant system_info flags to canonical installation type label."""
    if sys_info.get("hassio"):
        os_name = str(sys_info.get("installation_type") or "")
        if "supervised" in os_name.lower():
            return "Home Assistant Supervised"
        return "Home Assistant OS"
    inst = str(sys_info.get("installation_type") or "")
    if "container" in inst.lower() or sys_info.get("docker"):
        return "Home Assistant Container"
    return inst or "Home Assistant Core"


def _match_dropdown_option(options: list[str], candidates: list[str]) -> str:
    """Match the best dropdown option case-insensitively, preferring 'Other' fallback."""
    if not options:
        return candidates[0] if candidates else ""

    norm_map = {opt.strip().lower(): opt for opt in options}
    # 1. Exact match
    for cand in candidates:
        c_low = cand.strip().lower()
        if c_low in norm_map:
            return norm_map[c_low]

    # 2. Normalized underscore/hyphen match
    slug_map = {re.sub(r"[^a-z0-9]", "", opt.lower()): opt for opt in options}
    for cand in candidates:
        c_slug = re.sub(r"[^a-z0-9]", "", cand.lower())
        if c_slug and c_slug in slug_map:
            return slug_map[c_slug]

    # 3. Substring containment match
    for cand in candidates:
        c_low = cand.strip().lower()
        if len(c_low) < 3:
            continue
        for opt in options:
            opt_low = opt.strip().lower()
            if opt_low != "other" and (c_low in opt_low or opt_low in c_low):
                return opt

    for opt in options:
        if opt.strip().lower() == "other":
            return opt
    return options[0]


_TITLE_NOISE_PREFIX_RE = re.compile(
    str(
        _TEMPLATE_SPEC.get("title_noise_prefix_pattern")
        or r"^(?:\[(?:CRITICAL|FATAL|CRIT|ERROR|ERR|WARNING|WARN)\]\s*)+"
    ),
    re.IGNORECASE,
)


def _build_concise_summary(message: str, exc_type: str) -> str:
    """Create a concise one-line title summary from sanitized error text."""
    first_line = next(
        (ln.strip() for ln in message.splitlines() if ln.strip()),
        "Unexpected error",
    )
    first_line = re.sub(r"\s+", " ", first_line)
    # Remove leading timestamps like [01:23:45]
    first_line = re.sub(r"^\[\d{2}:\d{2}:\d{2}\]\s*", "", first_line)
    # Remove leading emojis or non‑alphanumeric symbols
    first_line = re.sub(r"^[^\w\s]+", "", first_line)
    cleaned = _TITLE_NOISE_PREFIX_RE.sub("", first_line).strip() or first_line
    # Strip leading severity words like ERROR:, WARN:, etc.
    cleaned = re.sub(
        r"^(?:CRITICAL|FATAL|CRIT|ERROR|ERR|WARNING|WARN)[:\s]+",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Remove any non‑ASCII characters (e.g., emojis) to ensure clean titles
    cleaned = re.sub(r"[^\x00-\x7F]+", "", cleaned).strip()
    if exc_type and exc_type.lower() not in cleaned.lower():
        summary = f"{exc_type}: {cleaned}"
    else:
        summary = cleaned
    if len(summary) <= 88:
        return summary.rstrip(" .:-")
    truncated = summary[:88].rsplit(" ", 1)[0]
    return (truncated if len(truncated) >= 40 else summary[:88]).rstrip(" .:-,;")


def _select_bug_template(
    raw_templates: list[dict[str, str]], *, target_kind: str = "integration"
) -> dict[str, Any] | None:
    """Select and parse the most appropriate bug report YAML or Markdown template."""
    ordered = sorted(
        raw_templates,
        key=lambda t: (
            0
            if (
                (target_kind == TARGET_ADDON and "addon" in t["name"].lower())
                or (target_kind != TARGET_ADDON and "addon" not in t["name"].lower())
            )
            else 1,
            t["name"].lower(),
        ),
    )
    for tmpl in ordered:
        name = tmpl["name"].lower()
        if not name.endswith((".yml", ".yaml")):
            continue
        if any(skip in name for skip in ("feature", "security", "config")):
            continue
        try:
            parsed = yaml.safe_load(tmpl["content"])
        except Exception as err:
            LOGGER.debug("Failed parsing YAML issue template %s: %s", tmpl["path"], err)
            continue
        if isinstance(parsed, dict) and isinstance(parsed.get("body"), list):
            return {"kind": "yaml_form", "path": tmpl["path"], "data": parsed}

    for tmpl in ordered:
        name = tmpl["name"].lower()
        if name.endswith(".md") and "feature" not in name:
            return {
                "kind": "markdown",
                "path": tmpl["path"],
                "content": tmpl["content"],
            }

    return None


def _resolve_field_value(
    item: dict[str, Any],
    ctx: dict[str, Any],
) -> tuple[str, str] | None:
    """Resolve (label, rendered_value) for a GitHub Issue Form field."""
    ftype = str(item.get("type") or "")
    if ftype == "markdown":
        return None

    fid = str(item.get("id") or "").lower()
    attrs = item.get("attributes") or {}
    label = str(attrs.get("label") or fid or "Details").strip()
    label_low = label.lower()
    desc_low = str(attrs.get("description") or "").lower()

    if ftype == "dropdown":
        opts = [str(o) for o in (attrs.get("options") or [])]
        if any(k in fid or k in label_low for k in ("install", "installation")):
            return label, _match_dropdown_option(opts, [ctx["ha_install_type"]])
        if any(
            k in fid or k in label_low for k in ("app", "addon", "add-on", "component")
        ):
            return label, _match_dropdown_option(
                opts, [ctx["target_short_name"], ctx["target_name"]]
            )
        if any(
            k in fid or k in label_low
            for k in ("connection", "setup_type", "setup type")
        ):
            cands = [ctx["connection_method"]] if ctx["connection_method"] else []
            return label, _match_dropdown_option(opts, [*cands, "Other"])
        if "variant" in fid or "variant" in label_low:
            cands = [ctx["variant"]] if ctx["variant"] else []
            return label, _match_dropdown_option(opts, [*cands, "Other"])
        if any(k in fid or k in label_low for k in ("plan", "tier")):
            cands = [ctx["plan"]] if ctx["plan"] else []
            return label, _match_dropdown_option(opts, [*cands, "Other"])
        if "departure_type" in fid or "departure type" in label_low:
            cands = [ctx["departure_type"]] if ctx["departure_type"] else []
            return label, _match_dropdown_option(opts, [*cands, "Other"])
        return label, _match_dropdown_option(
            opts, [ctx["target_channel"], ctx["severity"]]
        )

    if ftype == "checkboxes":
        opts = attrs.get("options") or []
        rendered_opts: list[str] = []
        for opt in opts:
            opt_lbl = (
                str(opt.get("label") or "").strip()
                if isinstance(opt, dict)
                else str(opt)
            )
            opt_low = opt_lbl.lower()
            checked = False
            if any(
                k in opt_low
                for k in ("beta", "pre-release", "prerelease", "dev", "edge")
            ):
                checked = bool(ctx["is_prerelease"])
            elif any(
                k in opt_low
                for k in (
                    "duplicate",
                    "existing",
                    "free time",
                    "understand",
                    "latest",
                    "version",
                    "redacted",
                )
            ):
                checked = True
            rendered_opts.append(f"- [{'x' if checked else ' '}] {opt_lbl}")
        return label, "\n".join(rendered_opts)

    if ftype == "input":
        is_ha_ver = (
            (
                fid in ("ha_version", "core_version", "homeassistant_version")
                or "home assistant" in label_low
            )
            and "integration" not in label_low
            and "app" not in label_low
        )
        if fid in ("env_version", "environment"):
            return label, (
                f"Home Assistant {ctx['ha_version']} "
                f"({ctx['ha_install_type']}, Python {ctx['python_version']})"
            )
        if is_ha_ver:
            return label, ctx["ha_version"]
        if fid == "addon_version" and ctx["target_kind"] != TARGET_ADDON:
            return label, (
                ctx["related_addon_version"]
                or "_Not installed / External setup (automated log report)_"
            )
        is_target_ver = (
            fid
            in (
                "version",
                "integration_version",
                "version_integration",
                "addon_version",
                "component_version",
                "app_version",
            )
            or label_low in ("version", "version / release")
            or any(
                phrase in label_low
                for phrase in (
                    "integration version",
                    "app version",
                    "add-on version",
                    "component version",
                    "version of the app",
                    "version of this repository",
                )
            )
        )
        if is_target_ver:
            return label, ctx["target_version"]
        if any(
            k in fid or k in label_low
            for k in ("valetudo_version", "openwrt_version", "firmware_version")
        ) or ("version" in fid and ctx["app_sw_version"]):
            return label, (
                ctx["app_sw_version"]
                or "_Not automatically detected (automated log report)_"
            )
        if any(
            k in fid or k in label_low
            for k in (
                "robot_model",
                "router_model",
                "device_model",
                "model / brand",
                "robot model",
                "router model",
            )
        ):
            return label, (
                ctx["device_model"]
                or "_Not automatically detected (automated log report)_"
            )
        if "variant" in fid or "variant" in label_low:
            return label, (
                ctx["variant"] or "_Not automatically detected (automated log report)_"
            )
        if any(
            k in fid or k in label_low
            for k in ("connection", "setup_type", "setup type")
        ):
            return label, (
                ctx["connection_method"]
                or "_Not automatically detected (automated log report)_"
            )
        if any(k in fid or k in label_low for k in ("plan", "tier")):
            return label, (
                ctx["plan"] or "_Not automatically detected (automated log report)_"
            )
        if "num_departures" in fid or "number of departures" in label_low:
            return label, (
                ctx["num_departures"]
                or "_Not automatically detected (automated log report)_"
            )
        if "api_endpoint" in fid or "api endpoint" in label_low:
            return label, (
                ctx["api_endpoint"]
                or "_Not automatically detected (automated log report)_"
            )
        return label, "_Not automatically detected (automated log report)_"

    if ftype == "textarea":
        render_lang = str(attrs.get("render") or "").strip()
        if any(
            k in fid or k in label_low for k in ("log", "traceback", "stack")
        ) or render_lang in ("shell", "txt", "text", "log", "python"):
            lang = render_lang or "text"
            return label, f"```{lang}\n{ctx['logs_block']}\n```"
        if any(k in fid or k in label_low for k in ("reproduc", "steps")):
            return label, (
                f"1. Run {ctx['target_kind_label']} **{ctx['target_name']}** "
                f"(`{ctx['target_version']}` / channel `{ctx['target_channel']}`) "
                f"on Home Assistant `{ctx['ha_version']}`.\n"
                f"2. Observed `{ctx['severity']}` in `{ctx['logger_name']}` "
                f"({ctx['occurrences']}x between {ctx['first_seen']} and {ctx['last_seen']})."
            )
        if any(k in fid or k in label_low for k in ("expected",)):
            return label, (
                f"{ctx['target_name']} should operate without logging `{ctx['severity']}` errors."
            )
        if any(k in fid or k in label_low for k in ("diagnostic",)):
            return label, ctx["additional_context"]
        if any(
            k in fid or k in label_low
            for k in ("problem", "describe", "description", "bug")
        ):
            return label, ctx["problem_summary"]
        if "additional" in label_low or "context" in desc_low:
            return label, ctx["additional_context"]
        return label, ctx["problem_summary"]

    return None


