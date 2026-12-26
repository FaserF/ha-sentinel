"""YAML Issue Form prefill and normalization helpers for Manual Reporter."""

from __future__ import annotations

import platform
from typing import TYPE_CHECKING, Any

import yaml
from homeassistant.const import __version__ as HA_VERSION
from homeassistant.core import HomeAssistant
from homeassistant.helpers.system_info import async_get_system_info

from .const import LOGGER, TARGET_ADDON
from .dedup import is_dev_or_edge
from .ha_context import collect_ha_target_context
from .models import TargetInfo
from .template_engine import _infer_install_type, _match_dropdown_option

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator


def _build_manual_context(
    sys_info: dict[str, Any],
    ha_ctx: dict[str, Any],
    target: TargetInfo,
) -> dict[str, Any]:
    """Build prefill context for manual YAML Issue Forms."""
    return {
        "ha_version": HA_VERSION,
        "ha_install_type": _infer_install_type(sys_info),
        "python_version": platform.python_version(),
        "target_name": target.name,
        "target_short_name": target.short_name,
        "target_kind": target.kind,
        "target_version": target.version,
        "target_channel": target.channel,
        "is_prerelease": is_dev_or_edge(target),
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


def _prefill_input(fid: str, label_low: str, ctx: dict[str, Any], default: str) -> str:
    """Return a clean prefill string for a manual input field (empty if unknown)."""
    if default:
        return default
    is_ha_ver = (
        (
            fid in ("ha_version", "core_version", "homeassistant_version")
            or "home assistant" in label_low
        )
        and "integration" not in label_low
        and "app" not in label_low
    )
    if fid in ("env_version", "environment"):
        return (
            f"Home Assistant {ctx['ha_version']} "
            f"({ctx['ha_install_type']}, Python {ctx['python_version']})"
        )
    if is_ha_ver:
        return str(ctx["ha_version"])
    if fid == "addon_version" and ctx["target_kind"] != TARGET_ADDON:
        return str(ctx["related_addon_version"])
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
        return str(ctx["target_version"])
    if any(
        k in fid or k in label_low
        for k in ("valetudo_version", "openwrt_version", "firmware_version")
    ) or ("version" in fid and ctx["app_sw_version"]):
        return str(ctx["app_sw_version"])
    if any(
        k in fid or k in label_low
        for k in ("robot_model", "router_model", "device_model", "model / brand")
    ):
        return str(ctx["device_model"])
    if "variant" in fid or "variant" in label_low:
        return str(ctx["variant"])
    if any(
        k in fid or k in label_low for k in ("connection", "setup_type", "setup type")
    ):
        return str(ctx["connection_method"])
    if any(k in fid or k in label_low for k in ("plan", "tier")):
        return str(ctx["plan"])
    if "departure_type" in fid or "departure type" in label_low:
        return str(ctx["departure_type"])
    if "num_departures" in fid or "number of departures" in label_low:
        return str(ctx["num_departures"])
    if "api_endpoint" in fid or "api endpoint" in label_low:
        return str(ctx["api_endpoint"])
    return ""


def _prefill_dropdown(
    fid: str, label_low: str, options: list[str], ctx: dict[str, Any]
) -> str:
    """Return best matching dropdown option for manual form prefill."""
    if not options:
        return ""
    if any(k in fid or k in label_low for k in ("install", "installation")):
        return _match_dropdown_option(options, [ctx["ha_install_type"]])
    if any(k in fid or k in label_low for k in ("app", "addon", "add-on", "component")):
        return _match_dropdown_option(
            options, [ctx["target_short_name"], ctx["target_name"]]
        )
    if any(
        k in fid or k in label_low for k in ("connection", "setup_type", "setup type")
    ):
        cands = [ctx["connection_method"]] if ctx["connection_method"] else []
        return (
            _match_dropdown_option(options, [*cands, "Other"]) if cands else options[0]
        )
    if "variant" in fid or "variant" in label_low:
        cands = [ctx["variant"]] if ctx["variant"] else []
        return (
            _match_dropdown_option(options, [*cands, "Other"]) if cands else options[0]
        )
    if any(k in fid or k in label_low for k in ("plan", "tier")):
        cands = [ctx["plan"]] if ctx["plan"] else []
        return (
            _match_dropdown_option(options, [*cands, "Other"]) if cands else options[0]
        )
    return options[0]


def _normalize_form_fields(
    body: list[Any], ctx: dict[str, Any]
) -> list[dict[str, Any]]:
    """Normalize YAML Issue Form body items into UI-renderable field descriptors."""
    fields: list[dict[str, Any]] = []
    for idx, item in enumerate(body):
        if not isinstance(item, dict):
            continue
        ftype = str(item.get("type") or "").strip().lower()
        if ftype not in ("markdown", "input", "textarea", "dropdown", "checkboxes"):
            continue
        fid = str(item.get("id") or f"field_{idx}").strip()
        attrs = (
            item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
        )
        validations = (
            item.get("validations") if isinstance(item.get("validations"), dict) else {}
        )
        label = str(attrs.get("label") or fid).strip()
        label_low = label.lower()
        fid_low = fid.lower()
        required = bool(validations.get("required", False))

        field: dict[str, Any] = {
            "id": fid,
            "type": ftype,
            "label": label,
            "description": str(attrs.get("description") or ""),
            "placeholder": str(attrs.get("placeholder") or ""),
            "required": required,
            "render": str(attrs.get("render") or ""),
        }

        if ftype == "markdown":
            field["value"] = str(attrs.get("value") or "")
        elif ftype == "input":
            default = str(attrs.get("value") or "")
            field["value"] = _prefill_input(fid_low, label_low, ctx, default)
        elif ftype == "textarea":
            field["value"] = str(attrs.get("value") or "")
        elif ftype == "dropdown":
            opts = [str(o) for o in (attrs.get("options") or [])]
            field["options"] = opts
            field["value"] = _prefill_dropdown(fid_low, label_low, opts, ctx)
        elif ftype == "checkboxes":
            raw_opts = attrs.get("options") or []
            norm_opts: list[dict[str, Any]] = []
            checked_list: list[bool] = []
            for opt in raw_opts:
                if isinstance(opt, dict):
                    opt_lbl = str(opt.get("label") or "").strip()
                    opt_req = bool(opt.get("required", False))
                else:
                    opt_lbl = str(opt).strip()
                    opt_req = False
                opt_low = opt_lbl.lower()
                is_checked = any(
                    k in opt_low
                    for k in ("beta", "pre-release", "prerelease", "dev", "edge")
                ) and bool(ctx["is_prerelease"])
                norm_opts.append({"label": opt_lbl, "required": opt_req})
                checked_list.append(is_checked)
            field["options"] = norm_opts
            field["value"] = checked_list

        fields.append(field)
    return fields


async def async_get_target_forms(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    target_key: str,
) -> dict[str, Any]:
    """Fetch and parse modern YAML Issue Forms for a target repository."""
    target = coord.targets.get(target_key)
    if target is None or not target.repo_owner or not target.repo_name:
        raise ValueError(f"Unknown or non-GitHub target: {target_key}")

    sys_info = await async_get_system_info(hass)
    ha_ctx = collect_ha_target_context(hass, target)
    ctx = _build_manual_context(sys_info, ha_ctx, target)

    raw_forms = await coord.github.async_fetch_issue_forms(
        target.repo_owner, target.repo_name
    )
    parsed_forms: list[dict[str, Any]] = []
    for raw in raw_forms:
        try:
            data = yaml.safe_load(raw["content"])
        except yaml.YAMLError as err:
            LOGGER.debug("Skipping invalid YAML form %s: %s", raw["path"], err)
            continue
        if not isinstance(data, dict) or not isinstance(data.get("body"), list):
            continue
        raw_labels = data.get("labels")
        labels = (
            [str(lbl) for lbl in raw_labels if str(lbl).strip()]
            if isinstance(raw_labels, list)
            else []
        )
        parsed_forms.append(
            {
                "path": raw["path"],
                "name": str(data.get("name") or raw["name"]),
                "description": str(data.get("description") or ""),
                "title": str(data.get("title") or ""),
                "labels": labels,
                "fields": _normalize_form_fields(data["body"], ctx),
            }
        )

    return {
        "target": {
            "target_key": target.target_key,
            "name": target.name,
            "short_name": target.short_name,
            "domain": target.identifier,
            "kind": target.kind,
            "repo": target.full_repo,
            "version": target.version,
            "channel": target.channel,
        },
        "has_modern_forms": bool(parsed_forms),
        "forms": parsed_forms,
    }


