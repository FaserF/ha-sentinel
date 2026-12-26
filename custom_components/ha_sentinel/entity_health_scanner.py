"""Local-only scanner for duplicate update.*_[2-9] entities and failing self-updates."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, LOGGER

ISSUE_ID_DUPLICATE_UPDATES = "cleanup_duplicate_update_entities"
ISSUE_ID_SELF_UPDATE_FAILURE = "self_update_failure"
_DUP_UPDATE_RE = re.compile(r"^(update\.[a-z0-9_]+)_([2-9])$")


@dataclass(frozen=True)
class DuplicateUpdatePair:
    """Orphaned base update entity paired with surviving _2.._9 duplicate."""

    base_entity_id: str
    duplicate_entity_id: str


@dataclass(frozen=True)
class SelfUpdateFailure:
    """Persisted .faserf_update cache failure entry."""

    domain: str
    repo: str
    error: str


def find_duplicate_update_entities(hass: HomeAssistant) -> list[DuplicateUpdatePair]:
    """Detect update.*_[2-9] entities whose base entity is orphaned/unavailable."""
    try:
        ent_reg = er.async_get(hass)
        entities = dict(ent_reg.entities)
    except (AttributeError, KeyError, RuntimeError, TypeError) as err:
        LOGGER.debug("Skipping duplicate update entity scan: %s", err)
        return []

    pairs: list[DuplicateUpdatePair] = []
    for dup_id in sorted(entities.keys()):
        match = _DUP_UPDATE_RE.match(dup_id)
        if not match:
            continue
        base_id = match.group(1)
        if base_id not in entities:
            continue
        dup_state = hass.states.get(dup_id)
        if dup_state is None or dup_state.state in ("unavailable", "unknown"):
            continue
        base_state = hass.states.get(base_id)
        base_orphaned = base_state is None or bool(
            base_state.attributes.get("restored")
        ) or base_state.state == "unavailable"
        if base_orphaned:
            pairs.append(DuplicateUpdatePair(base_id, dup_id))
    return pairs


def scan_self_update_failures(config_dir: Path) -> list[SelfUpdateFailure]:
    """Inspect .faserf_update/*-cache.json for persistent self-update errors."""
    cache_dir = config_dir / ".faserf_update"
    if not cache_dir.is_dir():
        return []
    failures: list[SelfUpdateFailure] = []
    for path in sorted(cache_dir.glob("*-cache.json")):
        domain = path.name.removesuffix("-cache.json")
        try:
            raw: Any = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, ValueError) as err:
            LOGGER.debug("Skipping unreadable self-update cache %s: %s", path.name, err)
            continue
        repos = raw.get("repos") if isinstance(raw, dict) else None
        if not isinstance(repos, dict):
            continue
        for repo_name, entry in repos.items():
            if not isinstance(entry, dict):
                continue
            last_error = entry.get("last_error")
            if isinstance(last_error, str) and last_error.strip():
                failures.append(
                    SelfUpdateFailure(domain, str(repo_name), last_error.strip()[:160])
                )
    return failures


def cleanup_duplicate_update_pairs(
    hass: HomeAssistant, pairs: list[DuplicateUpdatePair]
) -> int:
    """Remove orphaned base update entities and rename surviving _[2-9] entries back."""
    ent_reg = er.async_get(hass)
    fixed = 0
    for pair in pairs:
        if pair.base_entity_id in ent_reg.entities:
            ent_reg.async_remove(pair.base_entity_id)
        if pair.duplicate_entity_id in ent_reg.entities:
            ent_reg.async_update_entity(
                pair.duplicate_entity_id, new_entity_id=pair.base_entity_id
            )
            fixed += 1
    return fixed


async def async_scan_entity_health(
    hass: HomeAssistant, *, config_dir: Path | None = None
) -> dict[str, Any]:
    """Scan duplicate update entities and failing .faserf_update self-updates."""
    pairs = find_duplicate_update_entities(hass)
    if pairs:
        details = "\n".join(
            f"- `{p.duplicate_entity_id}` → `{p.base_entity_id}`" for p in pairs[:15]
        )
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_ID_DUPLICATE_UPDATES,
            is_fixable=True,
            is_persistent=True,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_ID_DUPLICATE_UPDATES,
            translation_placeholders={
                "count": str(len(pairs)),
                "details": details,
            },
            data={
                "kind": ISSUE_ID_DUPLICATE_UPDATES,
                "pairs": json.dumps(
                    [
                        {
                            "base_entity_id": p.base_entity_id,
                            "duplicate_entity_id": p.duplicate_entity_id,
                        }
                        for p in pairs
                    ]
                ),
            },
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_DUPLICATE_UPDATES)

    base_dir = config_dir or Path(hass.config.config_dir)
    failures = await hass.async_add_executor_job(scan_self_update_failures, base_dir)
    if failures:
        bullets = [
            f"- `{f.domain}` (`{f.repo}`): {f.error}" for f in failures[:10]
        ]
        ir.async_create_issue(
            hass,
            DOMAIN,
            ISSUE_ID_SELF_UPDATE_FAILURE,
            is_fixable=False,
            is_persistent=True,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_ID_SELF_UPDATE_FAILURE,
            translation_placeholders={
                "count": str(len(failures)),
                "details": "\n".join(bullets),
            },
        )
    else:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_SELF_UPDATE_FAILURE)

    return {"duplicate_updates": pairs, "self_update_failures": failures}
