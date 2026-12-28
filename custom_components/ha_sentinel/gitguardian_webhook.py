"""GitGuardian secret-incident webhook verifier, router, and API poller."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import aiohttp
from homeassistant.core import HomeAssistant

from .const import (
    CONF_GITGUARDIAN_API_KEY,
    CONF_GITGUARDIAN_POLL_ENABLED,
    CONF_GITGUARDIAN_POLL_MINUTES,
    DEFAULT_GITGUARDIAN_POLL_ENABLED,
    DEFAULT_GITGUARDIAN_POLL_MINUTES,
    LOGGER,
)
from .github_webhook_security import async_emit_unified_security_alert
from .scrum_bridge import async_forward_to_agy_scrum

GITGUARDIAN_API_BASE = "https://api.gitguardian.com/v1"
_GG_MAX_PAGES = 5
_GG_OPEN_ACTIONS = frozenset(
    {
        "incident_triggered",
        "occurrence_created",
        "incident_reopened",
        "incident_severity_changed",
    }
)
_GG_CLOSED_ACTIONS = frozenset({"incident_resolved", "incident_ignored"})
_GITHUB_REPO_RE = re.compile(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/|$)")
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
_FORBIDDEN_FIELDS = frozenset({"match", "secret", "pre_line_context", "post_line_context"})


async def async_resolve_infisical_secret(hass: HomeAssistant, key: str) -> str:
    """Resolve a secret value via ha-infisical runtime service without logging it."""
    services = getattr(hass, "services", None)
    if services is None or not services.has_service("infisical", "get_secret"):
        return ""
    try:
        resp = await services.async_call(
            "infisical",
            "get_secret",
            {"key": key},
            blocking=True,
            return_response=True,
        )
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(resp, dict):
        return str(resp.get("value") or resp.get("secret") or "").strip()
    return ""


async def async_resolve_gitguardian_webhook_secret(
    hass: HomeAssistant, config: dict[str, Any], *, fallback: str = ""
) -> str:
    """Resolve GitGuardian webhook HMAC secret: config -> Infisical -> fallback."""
    configured = str(config.get("gitguardian_webhook_secret") or "").strip()
    if configured:
        return configured
    from_infisical = await async_resolve_infisical_secret(hass, "GITGUARDIAN_WEBHOOK_SECRET")
    if from_infisical:
        return from_infisical
    return str(fallback or "").strip()


def _extract_mcphub_incidents_payload(resp: Any) -> tuple[list[dict[str, Any]], str | None]:
    """Parse list_incidents result across dict/list/MCP-text envelopes."""
    payload: Any = resp
    if isinstance(payload, dict) and "result" in payload and not any(
        k in payload for k in ("incidents", "results", "data", "content")
    ):
        payload = payload["result"]
    if isinstance(payload, dict) and isinstance(payload.get("content"), list):
        for item in payload["content"]:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                try:
                    payload = json.loads(item["text"])
                    break
                except ValueError:
                    continue
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            return [], None
    if isinstance(payload, list):
        return [i for i in payload if isinstance(i, dict)], None
    if isinstance(payload, dict):
        items = payload.get("incidents") or payload.get("results") or payload.get("data") or []
        nxt = payload.get("next_cursor")
        return ([i for i in items if isinstance(i, dict)] if isinstance(items, list) else []), (str(nxt) if nxt else None)
    return [], None


def is_gitguardian_request(headers: Mapping[str, str]) -> bool:
    """Return True if HTTP headers identify a GitGuardian custom webhook request."""
    for key in headers:
        low = key.lower()
        if low in ("gitguardian-signature", "x-gitguardian-signature"):
            return True
    return False


def _header_value(headers: Mapping[str, str], *names: str) -> str:
    targets = {n.lower() for n in names}
    for key, val in headers.items():
        if key.lower() in targets and val is not None:
            return str(val).strip()
    return ""


def _parse_timestamp_epoch(raw_ts: str) -> float | None:
    text = str(raw_ts or "").strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        normalized = text.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.timestamp()
    except ValueError:
        return None


def verify_gitguardian_signature(
    secret: str,
    timestamp: str,
    raw_body: bytes,
    signature: str | None,
    *,
    now: float | None = None,
    max_skew_s: float = 300.0,
) -> bool:
    """Verify GitGuardian HMAC-SHA256 signature with timestamp replay protection."""
    if not secret or not timestamp or not signature:
        return False
    sig = signature.strip()
    if not sig.startswith("sha256="):
        return False
    parsed_ts = _parse_timestamp_epoch(timestamp)
    if parsed_ts is None:
        return False
    current = time.time() if now is None else now
    if abs(current - parsed_ts) > max_skew_s:
        return False
    received_hex = sig.split("sha256=", 1)[1].strip()
    hmac_key = f"{timestamp}{secret}".encode()
    expected_hex = hmac.new(hmac_key, raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_hex, received_hex)


def extract_gitguardian_headers(headers: Mapping[str, str]) -> tuple[str, str]:
    """Return (signature, timestamp) supporting current and legacy header names."""
    sig = _header_value(headers, "Gitguardian-Signature", "X-GitGuardian-Signature")
    ts = _header_value(headers, "Timestamp", "X-GitGuardian-Timestamp")
    return sig, ts


def _parse_repo_from_payload(incident: dict[str, Any], occurrence: dict[str, Any]) -> str:
    src = incident.get("source")
    if isinstance(src, dict):
        full = str(src.get("full_name") or "").strip()
        if "/" in full:
            return full
    for url in (
        occurrence.get("url"),
        incident.get("gitguardian_url"),
        incident.get("url"),
    ):
        if isinstance(url, str):
            m = _GITHUB_REPO_RE.search(url)
            if m:
                return m.group(1)
    return ""


def _map_gg_severity(raw_severity: str, validity: str) -> tuple[str, str, str, bool]:
    sev = str(raw_severity or "medium").strip().lower()
    val = str(validity or "").strip().lower()
    if val == "valid" or sev == "critical":
        return "critical", "P0", "planned", True
    if sev == "high":
        return "high", "P1", "planned", True
    if sev == "low":
        return "low", "P3", "backlog", False
    return "medium", "P2", "backlog", False


def _sanitize_incident_meta(raw: dict[str, Any]) -> dict[str, Any]:
    """Strip any forbidden secret-bearing fields defensively."""
    return {k: v for k, v in raw.items() if str(k).lower() not in _FORBIDDEN_FIELDS}


async def process_gitguardian_event(
    hass: HomeAssistant,
    config: dict[str, Any],
    payload: dict[str, Any],
    *,
    source: str = "gitguardian_webhook",
) -> dict[str, Any]:
    """Process a verified GitGuardian webhook or polled incident without storing secrets."""
    del config
    if not isinstance(payload, dict):
        return {"ok": False, "error": "invalid_payload"}

    action = str(payload.get("action") or "").strip().lower()
    incident_raw = payload.get("incident") if isinstance(payload.get("incident"), dict) else payload
    occ_raw = payload.get("occurrence") if isinstance(payload.get("occurrence"), dict) else {}
    incident = _sanitize_incident_meta(incident_raw)
    occurrence = _sanitize_incident_meta(occ_raw)

    incident_id = incident.get("id")
    if incident_id is None:
        return {"ok": True, "ignored": "missing_incident_id"}
    inc_id_str = str(incident_id).strip()

    status_raw = str(incident.get("status") or "").strip().lower()
    is_closed = action in _GG_CLOSED_ACTIONS or (
        not action and status_raw in ("resolved", "ignored")
    )
    is_open = action in _GG_OPEN_ACTIONS or (
        not action and status_raw in ("triggered", "assigned")
    )
    if not is_open and not is_closed:
        return {"ok": True, "ignored": f"unhandled:gitguardian:{action or status_raw}"}

    detector_obj = incident.get("detector")
    if isinstance(detector_obj, dict):
        det_name = str(detector_obj.get("name") or "secret").strip()
        det_display = str(detector_obj.get("display_name") or det_name).strip()
    else:
        det_name = str(detector_obj or "secret").strip()
        det_display = det_name

    validity = str(incident.get("validity") or "unknown").strip().lower()
    raw_sev = str(incident.get("severity") or "high").strip().lower()
    norm_sev, prio, scrum_status, auto_plan = _map_gg_severity(raw_sev, validity)
    repo_full = _parse_repo_from_payload(incident, occurrence)
    gg_url = str(incident.get("gitguardian_url") or occurrence.get("url") or "").strip()
    file_path = str(occurrence.get("file_path") or "").strip()
    line_no = occurrence.get("line_number")
    loc = f"{file_path}:{line_no}" if file_path and line_no else file_path
    commit_sha = str(occurrence.get("commit_sha") or "")[:12]
    dedup_key = f"gg-alert:{inc_id_str}"

    if is_closed:
        eff_action = action or f"incident_{status_raw}"
        cmt = f"GitGuardian incident #{inc_id_str} (`{det_name}`) {eff_action}."
        title = f"[GitGuardian] {det_display} #{inc_id_str}"[:200]
        ok = await async_forward_to_agy_scrum(
            hass,
            title=title,
            body=cmt,
            repo_full_name=repo_full,
            source="gitguardian_secret_alert",
            dedup_key=dedup_key,
            issue_url=gg_url,
            status="done",
            comment_body=cmt,
            comment_visibility="internal",
            auto_plan=False,
        )
        await async_emit_unified_security_alert(
            hass,
            provider="gitguardian",
            alert_type="secret",
            repo_full_name=repo_full,
            alert_id=inc_id_str,
            action=eff_action,
            severity=norm_sev,
            priority=prio,
            status="done",
            title=title,
            url=gg_url,
            summary=cmt,
        )
        return {"ok": ok, "event": "gitguardian_secret_alert", "action": eff_action, "status": "done"}

    eff_action = action or "incident_triggered"
    title = f"[GitGuardian {norm_sev.upper()}] {det_display} (#{inc_id_str})"[:200]
    details = [
        f"Incident: {gg_url}" if gg_url else f"Incident #{inc_id_str}",
        f"Detector: `{det_name}` ({det_display}) | Validity: `{validity}` | Severity: `{norm_sev}` | Priority: `{prio}`",
    ]
    if repo_full:
        details.append(f"Repository: `{repo_full}`")
    if loc:
        details.append(f"Location: `{loc}`" + (f" @ `{commit_sha}`" if commit_sha else ""))
    details.extend(
        [
            "",
            "Remediation steps (NEVER print, log, or commit the raw secret):",
            "1. Rotate/revoke the exposed credential at the provider immediately.",
            "2. Remove hardcoded secret references from code/config.",
            f"3. Resolve or ignore GitGuardian incident #{inc_id_str} once verified.",
        ]
    )
    body = "\n".join(details)
    ok = await async_forward_to_agy_scrum(
        hass,
        title=title,
        body=body,
        repo_full_name=repo_full,
        severity=norm_sev,
        priority=prio,
        source="gitguardian_secret_alert",
        dedup_key=dedup_key,
        issue_url=gg_url,
        status=scrum_status,
        comment_body=f"GitGuardian `{eff_action}` via `{source}` (raw secret omitted):\n{body[:1200]}",
        comment_visibility="internal",
        auto_plan=auto_plan,
    )
    await async_emit_unified_security_alert(
        hass,
        provider="gitguardian",
        alert_type="secret",
        repo_full_name=repo_full,
        alert_id=inc_id_str,
        action=eff_action,
        severity=norm_sev,
        priority=prio,
        status=scrum_status,
        title=title,
        url=gg_url,
        summary=f"{det_display} ({validity}) in {repo_full or 'workspace'}",
    )
    return {
        "ok": ok,
        "event": "gitguardian_secret_alert",
        "action": eff_action,
        "severity": norm_sev,
        "priority": prio,
        "status": scrum_status,
        "auto_plan": auto_plan,
    }


class GitGuardianSecurityPoller:
    """Optional API reconciliation poller (direct key, Infisical, or MCPHub fallback)."""

    def __init__(self, hass: HomeAssistant, session: aiohttp.ClientSession, config: dict[str, Any]) -> None:
        self._hass = hass
        self._session = session
        self._config = config
        self._last_poll_monotonic: float | None = None
        self._tracked_open_ids: set[str] = set()

    @property
    def enabled(self) -> bool:
        if not bool(self._config.get(CONF_GITGUARDIAN_POLL_ENABLED, DEFAULT_GITGUARDIAN_POLL_ENABLED)):
            return False
        if str(self._config.get(CONF_GITGUARDIAN_API_KEY) or "").strip():
            return True
        services = getattr(self._hass, "services", None)
        if services is None:
            return False
        return bool(
            services.has_service("infisical", "get_secret")
            or services.has_service("mcphub", "call_tool")
        )

    def is_due(self, *, now_mono: float | None = None) -> bool:
        if not self.enabled:
            return False
        if self._last_poll_monotonic is None:
            return True
        interval_s = max(5, int(self._config.get(CONF_GITGUARDIAN_POLL_MINUTES, DEFAULT_GITGUARDIAN_POLL_MINUTES))) * 60
        cur = time.monotonic() if now_mono is None else now_mono
        return (cur - self._last_poll_monotonic) >= interval_s

    async def _fetch_via_rest(self, api_key: str) -> tuple[list[dict[str, Any]] | None, str | None]:
        headers = {"Authorization": f"Token {api_key}", "Accept": "application/json"}
        url: str | None = f"{GITGUARDIAN_API_BASE}/incidents/secrets?status=TRIGGERED&per_page=50"
        found: list[dict[str, Any]] = []
        pages = 0
        while url and pages < _GG_MAX_PAGES:
            pages += 1
            try:
                async with self._session.get(
                    url, headers=headers, timeout=aiohttp.ClientTimeout(total=15)
                ) as resp:
                    if resp.status != 200:
                        LOGGER.warning("GitGuardian API poll HTTP %s", resp.status)
                        return None, f"http_{resp.status}"
                    data = await resp.json()
                    if isinstance(data, list):
                        found.extend(item for item in data if isinstance(item, dict))
                    m = _LINK_NEXT_RE.search(str(resp.headers.get("Link") or ""))
                    url = m.group(1) if m else None
            except (aiohttp.ClientError, TimeoutError, OSError, ValueError) as err:
                LOGGER.warning("GitGuardian API poll failed: %s", type(err).__name__)
                return None, type(err).__name__
        return found, None

    async def _fetch_via_mcphub(self) -> tuple[list[dict[str, Any]] | None, str | None]:
        services = getattr(self._hass, "services", None)
        if services is None or not services.has_service("mcphub", "call_tool"):
            return None, "no_backend"
        found: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(_GG_MAX_PAGES):
            args: dict[str, Any] = {"status": "TRIGGERED", "per_page": 50}
            if cursor:
                args["cursor"] = cursor
            try:
                resp = await services.async_call(
                    "mcphub",
                    "call_tool",
                    {
                        "server": "gitguardian",
                        "tool_name": "gitguardian-gitguardian_list_incidents",
                        "arguments": args,
                    },
                    blocking=True,
                    return_response=True,
                )
            except Exception as err:  # noqa: BLE001
                LOGGER.warning("GitGuardian MCPHub poll failed: %s", type(err).__name__)
                return None, type(err).__name__
            batch, nxt = _extract_mcphub_incidents_payload(resp)
            found.extend(batch)
            if not nxt or not batch:
                break
            cursor = nxt
        return found, None

    async def async_poll_if_due(self, *, force: bool = False) -> dict[str, Any]:
        if not self.enabled or (not force and not self.is_due()):
            return {"ok": True, "skipped": True}
        self._last_poll_monotonic = time.monotonic()
        api_key = str(self._config.get(CONF_GITGUARDIAN_API_KEY) or "").strip()
        if not api_key:
            api_key = await async_resolve_infisical_secret(self._hass, "GITGUARDIAN_API_KEY")
        if api_key:
            found, err = await self._fetch_via_rest(api_key)
            backend = "rest"
        else:
            found, err = await self._fetch_via_mcphub()
            backend = "mcphub"
        if found is None:
            if err == "no_backend":
                return {"ok": True, "skipped": True, "reason": "no_backend"}
            return {"ok": False, "error": err or "unknown", "backend": backend}

        current_ids: set[str] = set()
        opened = 0
        for inc in found:
            inc_id = inc.get("id")
            if inc_id is None:
                continue
            inc_id_str = str(inc_id).strip()
            current_ids.add(inc_id_str)
            if inc_id_str not in self._tracked_open_ids:
                await process_gitguardian_event(
                    self._hass,
                    self._config,
                    {"action": "incident_triggered", "incident": inc},
                    source=f"gitguardian_poll_{backend}",
                )
                opened += 1

        closed_ids = self._tracked_open_ids - current_ids
        for cid in sorted(closed_ids):
            await process_gitguardian_event(
                self._hass,
                self._config,
                {"action": "incident_resolved", "incident": {"id": cid, "status": "resolved"}},
                source=f"gitguardian_poll_{backend}",
            )
        self._tracked_open_ids = current_ids
        return {
            "ok": True,
            "backend": backend,
            "open": len(current_ids),
            "newly_forwarded": opened,
            "reconciled_closed": len(closed_ids),
        }
