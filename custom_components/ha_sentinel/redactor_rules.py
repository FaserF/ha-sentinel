"""Static regex rules, keyword lists, and stopwords for PrivacyRedactor."""

from __future__ import annotations

import re
from collections.abc import Iterable

from .shared_specs import load_shared_spec

_REDACTOR_SPEC = load_shared_spec("redactor-rules.json")

SENSITIVE_KEY_KEYWORDS: tuple[str, ...] = tuple(
    _REDACTOR_SPEC.get("sensitive_key_keywords")
    or (
        "password",
        "passwd",
        "pwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "key",
        "auth",
        "cookie",
        "session",
        "bearer",
        "pin",
        "passphrase",
        "webhook",
        "email",
        "mail",
        "phone",
        "mobile",
        "username",
        "user",
        "login",
        "host",
        "hostname",
        "ip",
        "url",
        "uri",
        "endpoint",
        "dsn",
        "cert",
        "private",
        "client_id",
        "client_secret",
        "iban",
        "account",
        "latitude",
        "longitude",
        "lat",
        "lon",
    )
)

SAFE_HARVEST_STOPWORDS: frozenset[str] = frozenset(
    _REDACTOR_SPEC.get("safe_harvest_stopwords", [])
) | frozenset(
    {
        "homeassistant",
        "home-assistant",
        "entities",
        "entity",
        "sensor",
        "update",
        "sqlite",
        "android",
        "iphone",
        "tablet",
        "mobile",
        "custom",
        "addons",
        "latest",
        "binary_sensor",
        "switch",
        "location",
        "secret",
        "config",
        "storage",
        "scripts",
        "backups",
        "workflows",
        "github",
        "automation",
        "script",
        "scene",
        "group",
        "template",
        "light",
        "cover",
        "climate",
        "media_player",
        "device_tracker",
        "calendar",
        "weather",
        "notify",
        "timer",
        "button",
        "number",
        "select",
        "input_boolean",
        "input_number",
        "input_select",
        "input_text",
        "input_datetime",
        "www.googleapis.com",
        "googleapis.com",
    }
)

PLACEHOLDER_TOKENS: frozenset[str] = frozenset(
    {
        "[REDACTED_SECRET]",
        "[REDACTED_TOKEN]",
        "[REDACTED_PRIVATE_KEY]",
        "[REDACTED_CRED]",
        "[REDACTED_HOST]",
        "[REDACTED_EMAIL]",
        "[REDACTED_PHONE]",
        "[REDACTED_IBAN]",
        "[REDACTED_IP]",
        "[REDACTED_MAC]",
        "[REDACTED_GPS]",
        "[REDACTED_UUID]",
        "[REDACTED_PATH]",
        "[REDACTED_MEDIA_PATH]",
        "[REDACTED_CUSTOM]",
        "[REDACTED]",
    }
)

SCRUBBER_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        "jwt",
        re.compile(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        "known_api_token",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|\d{8,10}:[A-Za-z0-9_-]{35})\b"
        ),
        "[REDACTED_TOKEN]",
    ),
    (
        "auth_header",
        re.compile(
            r"((?:Authorization|X-Api-Key|X-Auth-Token|Cookie|Set-Cookie)\s*[:=]\s*(?:Bearer|Basic|Token)?\s*)([^\r\n;\"']+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "bearer_inline",
        re.compile(r"(\bBearer\s+)([A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE),
        r"\1[REDACTED_TOKEN]",
    ),
    (
        "url_credentials",
        re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.-]*://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED_CRED]@",
    ),
    (
        "kv_secret",
        re.compile(
            r"((?:password|passwd|pwd|secret|token|api[_-]?key|access_token|refresh_token|client_secret|pin|passphrase|session_id|session_token|cookie)\s*[:=]\s*['\"]?)([^\s'\",;}\]]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_SECRET]",
    ),
    (
        "private_domain",
        re.compile(
            r"\b[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)*\.(?:tailnet\.[a-zA-Z0-9.-]+|ts\.net|local|lan|home\.arpa|internal|fritz\.box)\b",
            re.IGNORECASE,
        ),
        "[REDACTED_HOST]",
    ),
    (
        "email_full",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "email_partial",
        re.compile(r"(?<=[\s>:(])[A-Za-z0-9][A-Za-z0-9._%+-]{2,}@(?=\s|$|[,;)\]])"),
        "[REDACTED_EMAIL]",
    ),
    (
        "phone_e164",
        re.compile(r"(?<!\w)\+[1-9]\d{1,2}[\s.-]?\d{2,4}[\s.-]?\d{3,10}\b"),
        "[REDACTED_PHONE]",
    ),
    (
        "iban",
        re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
        "[REDACTED_IBAN]",
    ),
    (
        "ipv4",
        re.compile(
            r"(?<![vV\d.])\b(?!0\.0\.0\.0\b)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b(?![\d.])"
        ),
        "[REDACTED_IP]",
    ),
    (
        "ipv6",
        re.compile(
            r"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F:]{1,20}(?![:\w])"
        ),
        "[REDACTED_IP]",
    ),
    (
        "mac",
        re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b"),
        "[REDACTED_MAC]",
    ),
    (
        "gps",
        re.compile(
            r"((?:lat(?:itude)?|lon(?:gitude)?)\s*[:=]\s*['\"]?)(-?\d{1,3}\.\d{4,})",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_GPS]",
    ),
    (
        "uuid",
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
        "[REDACTED_UUID]",
    ),
    (
        "os_user_path",
        re.compile(r"(?:/home/|/Users/|C:\\Users\\)([^/\\\s'\"]+)", re.IGNORECASE),
        r"/home/[REDACTED_PATH]",
    ),
    (
        "media_path",
        re.compile(
            r"/data/(?:tv|movies|youtube|anime|animekai|emby|merged|mediathek|music|books|podcasts|recordings)[^\r\n\"'<>`]+",
            re.IGNORECASE,
        ),
        "[REDACTED_MEDIA_PATH]",
    ),
    (
        "docker_internal_host",
        re.compile(
            r"((?:tcp|postgres(?:ql)?|mysql|mariadb|redis|amqp|https?)://)([a-zA-Z0-9_-]*(?:postgres|mariadb|mysql|redis|consumet|mcphub|omniroute|hermes|agx|paseo|komodo|shielddns|jellyfin)[a-zA-Z0-9_-]*)(:\d+)?(?=[/?#:\s\"'<>`]|$)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED_HOST]\3",
    ),
    (
        "url_query_pii",
        re.compile(
            r"([?&](?:via|station|eva|from|to|origin|dest|lat|lon|address|city|zip|plz|user|email|phone|key|token|secret|auth|sig|signature|api[_-]?key)=)([^&\s\"'<>\)\]]+)",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
)

LEAK_CHECK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_marker", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}"
        ),
    ),
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    ),
    (
        "bearer",
        re.compile(r"\bBearer\s+(?!\[REDACTED)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    ),
    ("url_cred", re.compile(r"://[^:@/\s\[]+:[^@/\s\]]+@")),
    (
        "tailnet_host",
        re.compile(r"\.(?:tailnet\.[a-zA-Z0-9.-]+|ts\.net)\b", re.IGNORECASE),
    ),
    (
        "private_ip",
        re.compile(
            r"(?<![vV\d.])\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})\b(?![\d.])"
        ),
    ),
)

HIGH_ENTROPY_CANDIDATE_RE = re.compile(r"(?<![/\w.-])[A-Za-z0-9+/_=-]{28,}(?![\w./-])")
PUBLIC_GITHUB_REPO_URL_RE = re.compile(
    r"https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/(?:issues|pull|releases|blob|tree)/[^\s)>\"']*)?",
    re.IGNORECASE,
)

NON_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "ha_version",
        "domain",
        "name",
        "title",
        "slug",
        "channel",
        "github_user",
        "github_username",
        "github_owner",
        "github_repo",
        "github_url",
        "fallback_user",
        "owner",
        "owner_allowlist",
        "repo",
        "repo_owner",
        "repo_name",
        "repo_url",
        "repository",
        "repository_url",
        "issue_tracker",
        "documentation",
        "homepage",
        "source",
        "source_url",
        "integration",
        "integration_name",
        "component",
        "addon",
        "add_on",
        "target_overrides",
        "author",
        "maintainer",
    }
)

IGNORED_PUBLIC_HOSTS: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "localhost",
        "0.0.0.0",
        "::1",
        "googleapis.com",
        "github.com",
        "githubusercontent.com",
        "home-assistant.io",
        "nabu.casa",
    }
)
IGNORED_PUBLIC_SUFFIXES: tuple[str, ...] = (
    ".googleapis.com",
    ".github.com",
    ".githubusercontent.com",
    ".home-assistant.io",
    ".nabu.casa",
)


def is_ignored_public_host(host: str) -> bool:
    """Return True for loopback or well-known public API hosts."""
    h = host.strip().lower()
    return h in IGNORED_PUBLIC_HOSTS or h.endswith(IGNORED_PUBLIC_SUFFIXES)


_NON_SENSITIVE_SCHEMA_KEYS: frozenset[str] = frozenset(
    {
        "status_key",
        "state_key",
        "attribute_key",
        "entity_key",
        "unique_key",
        "translation_key",
        "config_key",
        "icon_key",
        "user_id",
        "server_type",
    }
)


def is_non_sensitive_key(key: str) -> bool:
    """Return True if dict key holds public metadata such as owner/repo/domain."""
    lowered = key.lower()
    if lowered in NON_SENSITIVE_KEYS or lowered in _NON_SENSITIVE_SCHEMA_KEYS:
        return True
    return lowered.endswith(
        (
            "_repo",
            "_repository",
            "_repo_url",
            "_repository_url",
            "_owner",
            "_status_key",
            "_state_key",
            "_entity_key",
            "_attribute_key",
            "_type",
            "_mode",
            "_format",
        )
    )


def is_sensitive_key(key: str) -> bool:
    """Return True if dict key matches a sensitive keyword on token boundaries."""
    if is_non_sensitive_key(key):
        return False
    tokens = re.findall(
        r"[a-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key).lower()
    )
    if not tokens:
        return False
    token_set = set(tokens)
    for kw in SENSITIVE_KEY_KEYWORDS:
        if "_" in kw:
            parts = kw.split("_")
            plen = len(parts)
            if "".join(parts) in token_set or any(
                tokens[i : i + plen] == parts for i in range(len(tokens) - plen + 1)
            ):
                return True
        elif kw in token_set:
            return True
    return False


_SHORT_WORD_RE = re.compile(r"^[A-Za-z0-9_]+$")
_VERSION_4PART_RE = re.compile(
    r"(?i)\b(?:version|targetabi|v)[\s:=*`\"']{0,8}\d+\.\d+\.\d+\.\d+\b"
)
_LOOPBACK_IP_RE = re.compile(r"\b(?:0\.0\.0\.0|127\.0\.0\.1)\b")


def filter_harvested_literals(literals: Iterable[str]) -> set[str]:
    """Filter harvested literals to avoid stopwords and short lowercase words."""
    filtered: set[str] = set()
    for lit in literals:
        if lit.lower() in SAFE_HARVEST_STOPWORDS:
            continue
        min_len = 6 if (lit.isascii() and lit.isalpha() and lit.islower()) else 4
        if len(lit) >= min_len:
            filtered.add(lit)
    return filtered


def harvest_literal_pattern(lit: str) -> str:
    """Return boundary-guarded regex for short alphanumeric literals."""
    escaped = re.escape(lit)
    if len(lit) < 12 and _SHORT_WORD_RE.fullmatch(lit):
        return rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])"
    return escaped


def strip_non_ip_literals(text: str) -> str:
    """Strip HA proxy CIDRs, 4-part versions, and loopback bind literals before IP leak check."""
    cleaned = re.sub(r"\b172\.30\.3[23]\.0/2[34]\b", "", text)
    cleaned = _VERSION_4PART_RE.sub("", cleaned)
    return _LOOPBACK_IP_RE.sub("", cleaned)


_HA_ENTITY_PREFIX_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])(?:person|sensor|binary_sensor|device_tracker|switch|light|climate|"
    r"cover|media_player|notify|input_boolean|input_text|input_number|input_select|"
    r"input_datetime|automation|script|scene|zone|group|camera|lock|vacuum|fan|"
    r"button|number|select|calendar|weather|update|todo)\.$",
    re.IGNORECASE,
)


def harvested_literal_matches(lit: str, text: str) -> bool:
    """Return True if a harvested literal survives in text using boundary matching."""
    if len(lit) < 12 and _SHORT_WORD_RE.fullmatch(lit):
        pat = re.compile(harvest_literal_pattern(lit))
        for match in pat.finditer(text):
            start, end = match.start(), match.end()
            # Skip matches that are HA entity IDs (e.g. person.<name>, sensor.<name>)
            prefix = text[max(0, start - 24) : start]
            if _HA_ENTITY_PREFIX_RE.search(prefix):
                continue
            # Skip bare YAML mapping keys (e.g. "  <lit>:")
            line_start = text.rfind("\n", 0, start) + 1
            after = text[end : end + 2]
            if after.startswith(":") and not text[line_start:start].strip():
                continue
            return True
        return False
    return lit in text
