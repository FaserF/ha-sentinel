"""Allowlist-first config file collector, hard secret denylist, and pre-push guard."""

from __future__ import annotations

import fnmatch
import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .redactor import PrivacyRedactor

REDACTED_TOKEN_RE = re.compile(r"\[REDACTED(?:_[A-Z0-9]+)?\]")
_YAML_BARE_REDACTED_RE = re.compile(
    r"^(\s*(?:-\s+|[^:#\n]+:\s+))(\[REDACTED(?:_[A-Z0-9]+)?\])(\s*(?:#.*)?)$",
    re.MULTILINE,
)

HARD_DENY_PATTERNS: tuple[str, ...] = (
    "secrets.yaml",
    ".storage",
    ".storage/**",
    ".cloud",
    ".cloud/**",
    ".git",
    ".git/**",
    ".github",
    ".github/**",
    ".ha_mcp",
    ".ha_mcp/**",
    ".ha_sentinel_rollback",
    ".ha_sentinel_rollback/**",
    ".ha_run.lock",
    ".cache",
    ".cache/**",
    "audio_cache",
    "audio_cache/**",
    "*.db",
    "*.db-shm",
    "*.db-wal",
    "*.log",
    "*.log.*",
    "*token*",
    "*cookie*",
    "SERVICE_ACCOUNT.json",
    "Homeassistant_google_assistant.json",
    "ip_bans.yaml",
    "known_devices.yaml",
    "google_calendars.yaml",
    "bt-mqtt-gateway.yaml",
    "config_ic3.yaml",
    "o365*.yaml",
    ".google_maps_location_sharing*",
    "*.bak*",
    "*.backup*",
    "backups/**",
    "backups_*",
    "backups_*/**",
    ".backups_*",
    ".backups_*/**",
    "backups_audit_*",
    "backups_audit_*/**",
    "blueprints/**",
    "*.md",
    "*.MD",
    "custom_components/**",
    "deps/**",
    "tts/**",
    "www/**",
    "*.tar",
    "*.tar.gz",
    "*.zip",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
)

DEFAULT_ALLOW_PATTERNS: tuple[str, ...] = (
    "*.yaml",
    "*.yml",
    "sensor/**",
    "switch/**",
    "light/**",
    "automation/**",
    "device_tracker/**",
    "notify/**",
    "scripts/**",
    "templates/**",
    "themes/**",
    "dummy_files/**",
    "secrets.fake.yaml",
    ".gitignore",
)

DEFAULT_PULL_EXCLUDE_PATTERNS: tuple[str, ...] = (
    ".github/**",
    ".pages.yml",
    ".gitattributes",
    ".markdownlint-cli2.jsonc",
    "README.md",
    "README.MD",
    "AGENTS.md",
    "LICENSE",
    "SECURITY.md",
    "HA_Antigravity_Protocol.md",
    "secrets.fake.yaml",
    "dummy_files/**",
)

MAX_CONFIG_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per config file


class ConfigSecretLeakError(Exception):
    """Raised when secret scanning blocks a config backup push."""

    def __init__(self, findings: list[str]) -> None:
        self.findings = findings
        joined = ", ".join(findings[:10])
        super().__init__(f"Config backup blocked by secret leak guard: {joined}")


@dataclass
class ConfigCollectionResult:
    """Sanitized config file payload ready for Git Data API commit."""

    files: dict[str, bytes] = field(default_factory=dict)
    redacted_paths: list[str] = field(default_factory=list)
    skipped_paths: list[str] = field(default_factory=list)


def find_new_redacted_tokens(
    config_dir: Path,
    remote_files: dict[str, bytes],
) -> dict[str, list[str]]:
    """Return remote files introducing [REDACTED_*] tokens absent from local files."""
    flagged: dict[str, list[str]] = {}
    for rel, remote_bytes in sorted(remote_files.items()):
        try:
            remote_text = remote_bytes.decode("utf-8")
        except UnicodeDecodeError:
            continue
        remote_counts = Counter(REDACTED_TOKEN_RE.findall(remote_text))
        if not remote_counts:
            continue
        local_path = config_dir / rel
        local_counts: Counter[str] = Counter()
        if local_path.is_file():
            local_text = local_path.read_text(encoding="utf-8", errors="ignore")
            local_counts = Counter(REDACTED_TOKEN_RE.findall(local_text))
        added = sorted(
            tok for tok, count in remote_counts.items() if count > local_counts.get(tok, 0)
        )
        if added:
            flagged[rel] = added
    return flagged


def _quote_redacted_yaml_tokens(text: str) -> str:
    """Ensure bare [REDACTED_*] placeholders are quoted strings in YAML, not lists."""
    return _YAML_BARE_REDACTED_RE.sub(r'\1"\2"\3', text)


def git_blob_sha(content: bytes) -> str:
    """Compute canonical Git blob SHA-1 for content bytes."""
    header = f"blob {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content, usedforsecurity=False).hexdigest()


def _matches_pattern(rel_posix: str, pattern: str) -> bool:
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return False
    if pat.startswith("/"):
        pat = pat.lstrip("/")
    if pat.endswith("/"):
        prefix = pat.rstrip("/")
        return rel_posix == prefix or rel_posix.startswith(f"{prefix}/")
    if pat.endswith("/**"):
        prefix = pat[:-3]
        return rel_posix == prefix or rel_posix.startswith(f"{prefix}/")
    name = PurePosixPath(rel_posix).name
    lower_rel = rel_posix.lower()
    lower_name = name.lower()
    lower_pat = pat.lower()
    if "/" not in lower_pat:
        return fnmatch.fnmatch(lower_name, lower_pat) or fnmatch.fnmatch(
            lower_rel, lower_pat
        )
    return fnmatch.fnmatch(lower_rel, lower_pat)


def is_hard_denied(rel_path: str) -> bool:
    """Return True if rel_path matches the non-overridable secret/system denylist."""
    norm = rel_path.replace("\\", "/").lstrip("/")
    parts = PurePosixPath(norm).parts
    if not norm or ".." in parts:
        return True
    for pat in HARD_DENY_PATTERNS:
        if _matches_pattern(norm, pat):
            return True
    return False


def is_safe_pull_path(
    rel_path: str,
    *,
    exclude_patterns: tuple[str, ...] | list[str] = DEFAULT_PULL_EXCLUDE_PATTERNS,
) -> bool:
    """Return True only when remote path is safe runtime config for HA config_dir."""
    norm = rel_path.replace("\\", "/")
    if not norm or norm.startswith("/") or ":" in norm.split("/", 1)[0]:
        return False
    parts = PurePosixPath(norm).parts
    if any(p in ("", ".", "..") for p in parts):
        return False
    if is_hard_denied(norm):
        return False
    return not any(_matches_pattern(norm, pat) for pat in exclude_patterns)


def _parse_gitignore(gitignore_path: Path) -> list[tuple[bool, str]]:
    """Parse .gitignore lines into ordered (is_allow, pattern) rules."""
    if not gitignore_path.is_file():
        return []
    rules: list[tuple[bool, str]] = []
    for raw in gitignore_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("!"):
            rules.append((True, line[1:].strip()))
        else:
            rules.append((False, line))
    return rules


def _is_allowed_by_rules(
    rel_posix: str,
    gitignore_rules: list[tuple[bool, str]],
    extra_include: list[str],
    extra_exclude: list[str],
) -> bool:
    allowed = False
    if gitignore_rules:
        # Evaluate gitignore rules in order (allowlist-first when file starts with '*').
        allowed = True
        for is_allow, pat in gitignore_rules:
            if _matches_pattern(rel_posix, pat):
                allowed = is_allow
    else:
        allowed = any(
            _matches_pattern(rel_posix, pat) for pat in DEFAULT_ALLOW_PATTERNS
        )

    if any(_matches_pattern(rel_posix, pat) for pat in extra_include):
        allowed = True
    if any(_matches_pattern(rel_posix, pat) for pat in extra_exclude):
        allowed = False
    return allowed


def collect_sanitized_config_files(
    config_dir: Path,
    *,
    use_gitignore: bool = True,
    extra_include: list[str] | None = None,
    extra_exclude: list[str] | None = None,
    redactor: PrivacyRedactor | None = None,
    secret_action: str = "block",
    remote_blobs: dict[str, str] | None = None,
) -> ConfigCollectionResult:
    """Collect, filter, and secret-scan Home Assistant config files synchronously."""
    result = ConfigCollectionResult()
    if not config_dir.is_dir():
        return result

    gi_rules = _parse_gitignore(config_dir / ".gitignore") if use_gitignore else []
    inc = [p.strip() for p in (extra_include or []) if p.strip()]
    exc = [p.strip() for p in (extra_exclude or []) if p.strip()]
    blocked_findings: list[str] = []

    skip_top_dirs = {
        ".git",
        ".github",
        ".ha_mcp",
        ".storage",
        ".cloud",
        ".ha_sentinel_rollback",
        ".cache",
        "custom_components",
        "deps",
        "tts",
        "www",
        "backups",
        "blueprints",
        "audio_cache",
    }

    for path in sorted(config_dir.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(config_dir).as_posix()
        top = PurePosixPath(rel).parts[0] if PurePosixPath(rel).parts else ""
        if top in skip_top_dirs:
            continue
        if is_hard_denied(rel):
            result.skipped_paths.append(rel)
            continue
        if not _is_allowed_by_rules(rel, gi_rules, inc, exc):
            continue
        if path.stat().st_size > MAX_CONFIG_FILE_BYTES:
            result.skipped_paths.append(rel)
            continue

        raw_bytes = path.read_bytes()
        if remote_blobs is not None and remote_blobs.get(rel) == git_blob_sha(
            raw_bytes
        ):
            result.files[rel] = raw_bytes
            continue
        try:
            text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            result.files[rel] = raw_bytes
            continue

        if redactor is not None:
            safe, reasons = redactor.verify_no_leaks(rel, text)
            if not safe and PurePosixPath(rel).name.lower() == "secrets.fake.yaml":
                # Keep real token/pattern/custom checks on placeholder file, ignore harvested collisions.
                reasons = [
                    r for r in reasons if not r.startswith("harvested_secret_survived")
                ]
                safe = len(reasons) == 0
            if not safe:
                if secret_action == "redact":
                    redacted_text = redactor.redact(text).text
                    if PurePosixPath(rel).suffix.lower() in (".yaml", ".yml"):
                        redacted_text = _quote_redacted_yaml_tokens(redacted_text)
                    result.files[rel] = redacted_text.encode("utf-8")
                    result.redacted_paths.append(rel)
                    continue
                blocked_findings.append(f"{rel} ({', '.join(reasons)})")
                continue

        result.files[rel] = raw_bytes

    if blocked_findings:
        raise ConfigSecretLeakError(blocked_findings)
    return result
