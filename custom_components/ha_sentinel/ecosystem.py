"""Universal Integration <-> Supervisor Add-on ecosystem correlation & diagnostics."""

from __future__ import annotations

import asyncio
import re
from typing import TYPE_CHECKING, Any

from homeassistant.components.hassio import get_supervisor_client
from homeassistant.core import HomeAssistant
from homeassistant.helpers.hassio import is_hassio

from .const import LOGGER, TARGET_ADDON, TARGET_INTEGRATION
from .models import TargetInfo

if TYPE_CHECKING:
    from .redactor import PrivacyRedactor

_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_GENERIC_TOKENS = frozenset(
    {"ha", "hass", "home", "assistant", "app", "addon", "agent"}
)
_COMPANION_ALIASES: dict[str, tuple[str, ...]] = {
    "agy_headless": ("antigravity", "agy"),
    "db_infoscreen": ("dbf", "infoscreen"),
    "webserver_app": ("apache", "nginx", "webserver"),
    "hermes_agent": ("hermes",),
}
_BAILEYS_OR_ADDON_ERR_RE = re.compile(
    r"(?:ERROR|WARN|CRITICAL|FATAL|baileys|Stream Errored|loggedOut|restartRequired|"
    r"disconnect|statusCode|Connection Closed|Traceback|Exception|Failed)",
    re.IGNORECASE,
)


def _norm_tokens(text: str) -> set[str]:
    """Extract meaningful normalized tokens from domain/slug/repo name."""
    raw = {t for t in _TOKEN_SPLIT_RE.split(text.lower()) if len(t) >= 2}
    return raw - _GENERIC_TOKENS


def find_companion_targets(
    target: TargetInfo,
    all_targets: dict[str, TargetInfo],
) -> list[TargetInfo]:
    """Dynamically find Supervisor add-ons or integrations paired with `target`."""
    wanted_kind = (
        TARGET_ADDON if target.kind == TARGET_INTEGRATION else TARGET_INTEGRATION
    )
    t_tokens = _norm_tokens(target.short_name)
    if target.repo_name:
        t_tokens.update(_norm_tokens(target.repo_name))
    for alias in _COMPANION_ALIASES.get(target.short_name.lower(), ()):
        t_tokens.add(alias)

    companions: list[TargetInfo] = []
    for cand in all_targets.values():
        if cand.kind != wanted_kind:
            continue
        c_tokens = _norm_tokens(cand.short_name)
        if cand.repo_name:
            c_tokens.update(_norm_tokens(cand.repo_name))
        for alias in _COMPANION_ALIASES.get(cand.short_name.lower(), ()):
            c_tokens.add(alias)

        if (
            cand.short_name.lower() == target.short_name.lower()
            or bool(t_tokens & c_tokens)
            or (
                target.full_repo
                and cand.full_repo
                and target.full_repo.lower() == cand.full_repo.lower()
            )
        ):
            companions.append(cand)
    return companions


def build_ecosystem_pairs(targets: dict[str, TargetInfo]) -> list[dict[str, Any]]:
    """Build UI-friendly summary of correlated integration <-> add-on pairs."""
    pairs: list[dict[str, Any]] = []
    for target in sorted(targets.values(), key=lambda t: t.name.lower()):
        if target.kind != TARGET_INTEGRATION:
            continue
        companions = find_companion_targets(target, targets)
        if not companions:
            continue
        pairs.append(
            {
                "integration": target.target_key,
                "integration_name": target.name,
                "integration_version": target.version,
                "companions": [
                    {
                        "target_key": c.target_key,
                        "name": c.name,
                        "version": c.version,
                        "channel": c.channel,
                    }
                    for c in companions
                ],
            }
        )
    return pairs


async def async_collect_ecosystem_context(
    hass: HomeAssistant,
    target: TargetInfo,
    all_targets: dict[str, TargetInfo],
    redactor: PrivacyRedactor,
) -> dict[str, Any]:
    """Collect redacted diagnostic & log context from correlated companion services."""
    companions = find_companion_targets(target, all_targets)
    if not companions:
        return {"companions": [], "bullets": [], "log_excerpt": ""}

    bullets: list[str] = []
    log_excerpts: list[str] = []
    companion_meta: list[dict[str, Any]] = []

    supervisor = get_supervisor_client(hass) if is_hassio(hass) else None
    hassio = hass.data.get("hassio") if is_hassio(hass) else None

    for comp in companions[:3]:
        meta: dict[str, Any] = {
            "target_key": comp.target_key,
            "kind": comp.kind,
            "name": comp.name,
            "version": comp.version,
            "channel": comp.channel,
        }
        bullets.append(
            f"- Correlated {comp.kind}: **{comp.name}** (`{comp.short_name}` v`{comp.version}`, channel `{comp.channel}`)"
        )

        if comp.kind == TARGET_ADDON and is_hassio(hass):
            try:
                raw_logs = ""
                if hassio is not None and hasattr(hassio, "send_command"):
                    raw_logs = str(
                        await hassio.send_command(
                            f"/addons/{comp.identifier}/logs/latest",
                            method="get",
                            return_text=True,
                            timeout=10,
                            params={"lines": 120},
                        )
                        or ""
                    )
                elif supervisor is not None:
                    logs_fn = getattr(supervisor.addons, "addon_logs", None) or getattr(
                        supervisor.addons, "logs", None
                    )
                    if logs_fn is not None:
                        async with asyncio.timeout(10.0):
                            raw_logs = str(await logs_fn(comp.identifier) or "")
                lines = [
                    ln.strip() for ln in (raw_logs or "").splitlines() if ln.strip()
                ]
                relevant = [
                    ln for ln in lines[-120:] if _BAILEYS_OR_ADDON_ERR_RE.search(ln)
                ][-15:]
                if relevant:
                    sanitized = redactor.redact("\n".join(relevant)).text
                    log_excerpts.append(
                        f"[{comp.name} ({comp.short_name} {comp.version})]\n{sanitized}"
                    )
                    meta["relevant_log_lines"] = len(relevant)
            except Exception as err:
                LOGGER.debug(
                    "Could not fetch companion add-on logs for %s: %s",
                    comp.identifier,
                    err,
                )
        elif comp.kind == TARGET_INTEGRATION:
            entries = list(hass.config_entries.async_entries(comp.short_name))
            states = [str(getattr(e, "state", "")) for e in entries]
            if states:
                bullets.append(
                    f"  - Companion config entry states: `{', '.join(states)}`"
                )
        companion_meta.append(meta)

    return {
        "companions": companion_meta,
        "bullets": bullets,
        "log_excerpt": "\n\n".join(log_excerpts),
    }
