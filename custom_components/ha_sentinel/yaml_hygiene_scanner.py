"""Local-only YAML hygiene scanner for [REDACTED_*] corruption and initial: state wipes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .const import DOMAIN, LOGGER

ISSUE_ID_YAML_HYGIENE = "yaml_hygiene_summary"
MAX_YAML_BYTES = 1024 * 1024
INPUT_HELPER_DOMAINS = frozenset(
    {
        "input_boolean",
        "input_number",
        "input_select",
        "input_text",
        "input_datetime",
        "input_button",
    }
)
SKIP_DIRS = frozenset(
    {
        ".git",
        ".github",
        ".ha_mcp",
        ".ha_sentinel_rollback",
        ".storage",
        ".cloud",
        ".cache",
        "custom_components",
        "deps",
        "tts",
        "www",
        "backups",
        "blueprints",
        "audio_cache",
        "dummy_files",
    }
)
SKIP_DIR_PREFIXES = (".backups_", "backups_", "backups_audit_")
SKIP_FILES = frozenset({"secrets.fake.yaml"})
_REDACTED_RE = re.compile(r"\[REDACTED(?:_[A-Z0-9]+)?\]")


class _SafeHaYamlLoader(yaml.SafeLoader):
    """YAML SafeLoader ignoring HA custom tags (!secret, !include, !lambda)."""


def _ignore_ha_tag(
    loader: yaml.SafeLoader, _tag_suffix: str, node: yaml.Node
) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    return None


_SafeHaYamlLoader.add_multi_constructor("!", _ignore_ha_tag)


@dataclass(frozen=True)
class YamlHygieneFinding:
    """Single YAML hygiene finding reported locally without modifying files."""

    path: str
    line: int
    category: str
    detail: str


def _scan_redacted_placeholders(rel: str, text: str) -> list[YamlHygieneFinding]:
    """Detect [REDACTED_*] tokens written into active YAML lines."""
    hits: list[YamlHygieneFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code_part = line.split(" #", 1)[0]
        if _REDACTED_RE.search(code_part):
            hits.append(
                YamlHygieneFinding(
                    rel,
                    lineno,
                    "redacted_corruption",
                    "Contains [REDACTED_*] placeholder in YAML value",
                )
            )
    return hits


def _scan_input_initial(rel: str, text: str) -> list[YamlHygieneFinding]:
    """Detect input_* helpers defining initial:, which resets persisted state on restart."""
    try:
        parsed = yaml.load(text, Loader=_SafeHaYamlLoader)  # nosec B506 - subclasses yaml.SafeLoader
    except yaml.YAMLError as err:
        LOGGER.debug("Skipping unparseable YAML %s during hygiene scan: %s", rel, err)
        return []
    if not isinstance(parsed, dict):
        return []

    hits: list[YamlHygieneFinding] = []
    for domain in INPUT_HELPER_DOMAINS:
        section = parsed.get(domain)
        if not isinstance(section, dict):
            continue
        for helper_key, helper_cfg in section.items():
            if isinstance(helper_cfg, dict) and "initial" in helper_cfg:
                hits.append(
                    YamlHygieneFinding(
                        rel,
                        1,
                        "input_initial_wipe",
                        f"{domain}.{helper_key} defines initial: (resets state on restart)",
                    )
                )
    return hits


def scan_yaml_hygiene(config_dir: Path) -> list[YamlHygieneFinding]:
    """Scan /config/**/*.yaml synchronously for corruption and state-wipe helpers."""
    if not config_dir.is_dir():
        return []
    findings: list[YamlHygieneFinding] = []
    for path in sorted(config_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in (".yaml", ".yml"):
            continue
        rel = path.relative_to(config_dir).as_posix()
        parts = PurePosixPath(rel).parts
        if (
            any(p in SKIP_DIRS or p.startswith(SKIP_DIR_PREFIXES) for p in parts)
            or path.name.lower() in SKIP_FILES
        ):
            continue
        try:
            if path.stat().st_size > MAX_YAML_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError as err:
            LOGGER.debug("Skipping unreadable YAML %s: %s", rel, err)
            continue
        findings.extend(_scan_redacted_placeholders(rel, text))
        findings.extend(_scan_input_initial(rel, text))
    return findings


async def async_scan_yaml_hygiene(
    hass: HomeAssistant, *, config_dir: Path | None = None
) -> list[YamlHygieneFinding]:
    """Run local YAML hygiene scan and maintain consolidated Repair issue."""
    base_dir = config_dir or Path(hass.config.config_dir)
    findings = await hass.async_add_executor_job(scan_yaml_hygiene, base_dir)
    if not findings:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_ID_YAML_HYGIENE)
        return []

    bullets = [
        f"- `{f.category}` in `{f.path}:{f.line}` — {f.detail}" for f in findings[:15]
    ]
    if len(findings) > 15:
        bullets.append(f"- … and {len(findings) - 15} more finding(s).")
    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_ID_YAML_HYGIENE,
        is_fixable=False,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key=ISSUE_ID_YAML_HYGIENE,
        translation_placeholders={
            "count": str(len(findings)),
            "details": "\n".join(bullets),
        },
    )
    return findings
