"""GitHub Webhook SSoT receiver (Direct + Fan-Out & Relay/Slave modes)."""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import hmac
import json
import time
from collections import OrderedDict
from typing import TYPE_CHECKING, Any

import aiohttp
from aiohttp import web
from homeassistant.components import webhook as ha_webhook
from homeassistant.core import HomeAssistant

from .const import (
    CONF_GITGUARDIAN_WEBHOOK_SECRET,
    CONF_GITHUB_WEBHOOK_FANOUT_TARGETS,
    CONF_GITHUB_WEBHOOK_ID,
    CONF_GITHUB_WEBHOOK_MODE,
    CONF_GITHUB_WEBHOOK_ONLY,
    CONF_GITHUB_WEBHOOK_RELAY_SOURCE,
    CONF_GITHUB_WEBHOOK_SAFETY_POLL_HOURS,
    CONF_GITHUB_WEBHOOK_SECRET,
    CONF_GITHUB_WEBHOOK_STALE_HOURS,
    DEFAULT_GITHUB_WEBHOOK_MODE,
    DEFAULT_GITHUB_WEBHOOK_ONLY,
    DEFAULT_GITHUB_WEBHOOK_SAFETY_POLL_HOURS,
    DEFAULT_GITHUB_WEBHOOK_STALE_HOURS,
    DOMAIN,
    LOGGER,
    SENTINEL_GITHUB_PROVIDER_KEY,
    WEBHOOK_EVENT_NAME,
)
from .gitguardian_webhook import (
    async_resolve_gitguardian_webhook_secret,
    extract_gitguardian_headers,
    is_gitguardian_request,
    process_gitguardian_event,
    verify_gitguardian_signature,
)
from .github_webhook_scrum import SCRUM_WEBHOOK_EVENTS, process_github_scrum_event
from .github_webhook_security import SECURITY_ALERT_EVENTS

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator

SUPPORTED_EVENTS: tuple[str, ...] = (
    "ping",
    "release",
    "package",
    "workflow_run",
    "push",
)
VALID_MODES: tuple[str, ...] = ("disabled", "direct", "relay")
_DEDUP_MAX = 256
_FANOUT_MAX_RETRIES = 3
_FANOUT_TIMEOUT_S = 20.0
_BODY_SUMMARY_LIMIT = 1000


def compute_hub_signature(secret: str, body: bytes) -> str:
    """Compute GitHub X-Hub-Signature-256 HMAC header value."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hub_signature(secret: str, body: bytes, signature: str | None) -> bool:
    """Verify X-Hub-Signature-256 using constant-time comparison."""
    if not secret or not signature or not signature.startswith("sha256="):
        return False
    expected = compute_hub_signature(secret, body)
    return hmac.compare_digest(expected, signature.strip())


def _repo_matches(repo: str, patterns: list[str] | tuple[str, ...]) -> bool:
    if not patterns:
        return True
    norm = repo.strip().lower()
    return any(fnmatch.fnmatch(norm, p.strip().lower()) for p in patterns if p.strip())


def normalize_github_webhook(
    event_type: str,
    payload: dict[str, Any],
    *,
    delivery_id: str = "",
    relay_source: str = "",
    now: float | None = None,
) -> dict[str, Any]:
    """Normalize a GitHub webhook JSON payload into the faserf_update_webhook schema."""
    ts = time.time() if now is None else now
    repo_obj = payload.get("repository") or {}
    repo = str(repo_obj.get("full_name") or payload.get("repo") or "").strip().lower()
    action = str(payload.get("action") or "").strip().lower()
    out: dict[str, Any] = {
        "repo": repo,
        "event": event_type,
        "action": action,
        "delivery_id": delivery_id,
        "received_at": ts,
        "relay_source": relay_source,
        "source": "webhook",
    }

    if event_type == "release":
        rel = payload.get("release") or {}
        if isinstance(rel, dict) and rel:
            assets_out = [
                {"name": str(a["name"]), "size": int(a.get("size") or 0), "digest": a.get("digest"), "browser_download_url": str(a.get("browser_download_url") or "")}
                for a in rel.get("assets") or [] if isinstance(a, dict) and a.get("name")
            ]
            out.update({
                "tag_name": str(rel.get("tag_name") or "").strip(),
                "name": str(rel.get("name") or rel.get("tag_name") or "").strip(),
                "prerelease": bool(rel.get("prerelease", False)),
                "draft": bool(rel.get("draft", False)),
                "html_url": str(rel.get("html_url") or ""),
                "published_at": str(rel.get("published_at") or ""),
                "body_summary": str(rel.get("body") or "")[:_BODY_SUMMARY_LIMIT],
                "assets": assets_out,
            })
    elif event_type == "package":
        pkg = payload.get("package") or {}
        ver = (pkg.get("package_version") or {}) if isinstance(pkg, dict) else {}
        out.update({
            "package_name": str(pkg.get("name") or "").strip().lower(),
            "package_type": str(pkg.get("package_type") or "").strip().lower(),
            "package_version": str(ver.get("version") or ver.get("name") or "").strip(),
            "html_url": str(ver.get("html_url") or pkg.get("html_url") or ""),
        })
    elif event_type == "workflow_run":
        wf = payload.get("workflow_run") or {}
        if isinstance(wf, dict):
            out.update({"name": str(wf.get("name") or ""), "html_url": str(wf.get("html_url") or ""), "conclusion": str(wf.get("conclusion") or "")})
    elif event_type == "push":
        out["ref"] = str(payload.get("ref") or "")
        out["head_sha"] = str(payload.get("after") or "")

    return out


def map_webhook_to_update_entities(
    hass: HomeAssistant,
    normalized: dict[str, Any],
) -> list[str]:
    """Dynamically map a normalized webhook payload to matching HA update.* entities."""
    repo = str(normalized.get("repo") or "").strip().lower()
    pkg_name = str(normalized.get("package_name") or "").strip().lower()
    if not repo and not pkg_name:
        return []

    repo_name = repo.split("/", 1)[1] if "/" in repo else repo
    repo_slug = repo_name.replace("-", "_")
    needles: list[str] = []
    if repo:
        needles.append(f"/{repo}")
        needles.append(repo)
    if pkg_name:
        needles.append(pkg_name)
    slug_candidates = {
        s for s in (repo_name, repo_slug, pkg_name.replace("-", "_")) if len(s) >= 4
    }

    matched: list[str] = []
    states_obj = getattr(hass, "states", None)
    if states_obj is None or not hasattr(states_obj, "async_all"):
        return matched

    for state in states_obj.async_all("update"):
        eid = str(state.entity_id)
        eid_low = eid.lower()
        attrs = getattr(state, "attributes", {}) or {}
        haystack = " ".join(
            str(attrs.get(k) or "")
            for k in ("release_url", "entity_picture", "title", "friendly_name", "image", "package_name", "repository")
        ).lower()
        if any(n in haystack for n in needles if n):
            matched.append(eid)
            continue
        if any(slug in eid_low for slug in slug_candidates):
            matched.append(eid)

    return sorted(set(matched))


class HaSentinelGitHubWebhookManager:
    """Manages HA Sentinel's native webhook receiver, event bus, and fan-out relay."""

    def __init__(self, hass: HomeAssistant, coordinator: HaSentinelCoordinator) -> None:
        self._hass = hass
        self._coordinator = coordinator
        self._registered_webhook_id: str | None = None
        self._seen_deliveries: OrderedDict[str, float] = OrderedDict()
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._last_invalid_sig_warn_at: float = 0.0
        self._invalid_sig_suppressed: int = 0
        self._fanout_cooldown_until: dict[str, float] = {}
        self._fanout_sems: dict[str, asyncio.Semaphore] = {}
        self.last_received_at: float | None = None
        self.delivery_count: int = 0
        self.security_delivery_count: int = 0
        self.security_alerts: dict[str, dict[str, Any]] = {}
        self.dedup_hits: int = 0
        self.fanout_ok: int = 0
        self.fanout_failures: int = 0
        self.last_mapped_entities: list[str] = []

    @property
    def _cfg(self) -> dict[str, Any]:
        return self._coordinator.config

    @property
    def mode(self) -> str:
        raw = str(self._cfg.get(CONF_GITHUB_WEBHOOK_MODE, DEFAULT_GITHUB_WEBHOOK_MODE)).strip().lower()
        return raw if raw in VALID_MODES else DEFAULT_GITHUB_WEBHOOK_MODE

    @property
    def webhook_only(self) -> bool:
        return bool(self._cfg.get(CONF_GITHUB_WEBHOOK_ONLY, DEFAULT_GITHUB_WEBHOOK_ONLY))

    @property
    def webhook_id(self) -> str:
        return str(self._cfg.get(CONF_GITHUB_WEBHOOK_ID) or "").strip()

    @property
    def webhook_secret(self) -> str:
        return str(self._cfg.get(CONF_GITHUB_WEBHOOK_SECRET) or "").strip()

    @property
    def gitguardian_webhook_secret(self) -> str:
        return str(self._cfg.get(CONF_GITGUARDIAN_WEBHOOK_SECRET) or self.webhook_secret or "").strip()

    @property
    def relay_source(self) -> str:
        return str(self._cfg.get(CONF_GITHUB_WEBHOOK_RELAY_SOURCE) or "sentinel").strip()

    @property
    def fanout_targets(self) -> list[dict[str, Any]]:
        raw = self._cfg.get(CONF_GITHUB_WEBHOOK_FANOUT_TARGETS) or []
        if not isinstance(raw, list):
            return []
        return [t for t in raw if isinstance(t, dict) and t.get("enabled", True) and t.get("url")]

    def is_healthy(self, *, now: float | None = None) -> bool:
        if self.mode == "disabled" or not self.last_received_at:
            return False
        stale_h = float(self._cfg.get(CONF_GITHUB_WEBHOOK_STALE_HOURS, DEFAULT_GITHUB_WEBHOOK_STALE_HOURS))
        ts = time.time() if now is None else now
        return (ts - self.last_received_at) <= stale_h * 3600

    def health_snapshot(self) -> dict[str, Any]:
        """Return safe, secret-free telemetry for sensor/diagnostics."""
        return {
            "mode": self.mode,
            "webhook_only": self.webhook_only,
            "registered": bool(self._registered_webhook_id),
            "healthy": self.is_healthy(),
            "last_received_at": self.last_received_at,
            "delivery_count": self.delivery_count,
            "security_delivery_count": self.security_delivery_count,
            "security_alerts_open": sum(1 for a in self.security_alerts.values() if a.get("status") != "done"),
            "dedup_hits": self.dedup_hits,
            "fanout_target_count": len(self.fanout_targets) if self.mode == "direct" else 0,
            "fanout_ok": self.fanout_ok,
            "fanout_failures": self.fanout_failures,
            "safety_poll_hours": self._cfg.get(
                CONF_GITHUB_WEBHOOK_SAFETY_POLL_HOURS, DEFAULT_GITHUB_WEBHOOK_SAFETY_POLL_HOURS
            ),
            "last_mapped_count": len(self.last_mapped_entities),
        }

    def register(self) -> bool:
        """Register the HA native webhook if mode is direct/relay with id+secret."""
        self.unregister()
        if self.mode == "disabled":
            return False
        wid = self.webhook_id
        if not wid or not self.webhook_secret:
            LOGGER.warning("GitHub webhook mode '%s' enabled but id/secret missing", self.mode)
            return False
        ha_webhook.async_register(
            self._hass,
            DOMAIN,
            "HA Sentinel GitHub Webhook",
            wid,
            self.async_handle_webhook,
            allowed_methods=["POST"],
        )
        self._registered_webhook_id = wid
        LOGGER.info("Registered HA Sentinel GitHub webhook (mode=%s, webhook_only=%s)", self.mode, self.webhook_only)
        return True

    def unregister(self) -> None:
        """Unregister active HA webhook and cancel pending fan-out tasks."""
        if self._registered_webhook_id:
            try:
                ha_webhook.async_unregister(self._hass, self._registered_webhook_id)
            except Exception as err:  # noqa: BLE001
                LOGGER.debug("Error unregistering webhook: %s", err)
            self._registered_webhook_id = None
        for task in list(self._bg_tasks):
            task.cancel()
        self._bg_tasks.clear()

    def _is_duplicate(self, delivery_id: str) -> bool:
        if not delivery_id:
            return False
        if delivery_id in self._seen_deliveries:
            self.dedup_hits += 1
            return True
        self._seen_deliveries[delivery_id] = time.time()
        while len(self._seen_deliveries) > _DEDUP_MAX:
            self._seen_deliveries.popitem(last=False)
        return False

    async def _async_handle_gitguardian(
        self, hass: HomeAssistant, request: web.Request, raw_body: bytes
    ) -> web.Response:
        sig, ts = extract_gitguardian_headers(request.headers)
        secret = await async_resolve_gitguardian_webhook_secret(hass, self._cfg, fallback=self.webhook_secret)
        if not verify_gitguardian_signature(secret, ts, raw_body, sig):
            self._log_invalid_sig("gitguardian", bool(sig))
            return web.json_response({"ok": False, "error": "invalid_signature"}, status=401)
        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, ValueError):
            return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
        if not isinstance(payload, dict):
            return web.json_response({"ok": False, "error": "invalid_payload"}, status=400)
        inc_id = (payload.get("incident") or {}).get("id") if isinstance(payload.get("incident"), dict) else payload.get("id")
        dedup_id = f"gg:{ts}:{payload.get('action') or ''}:{inc_id or ''}"
        if self._is_duplicate(dedup_id):
            return web.json_response({"ok": True, "duplicate": True, "delivery_id": dedup_id})
        self.last_received_at = time.time()
        self.delivery_count += 1
        self.security_delivery_count += 1
        self._schedule_bg(process_gitguardian_event(hass, self._cfg, payload, source="gitguardian_webhook"))
        return web.json_response({"ok": True, "provider": "gitguardian", "scrum_routed": True})

    def _log_invalid_sig(self, evt: str, sig_present: bool) -> None:
        now_mono = time.monotonic()
        if (now_mono - self._last_invalid_sig_warn_at) >= 60.0:
            LOGGER.warning("Rejected webhook with invalid HMAC signature (event=%s, sig_present=%s, suppressed=%d)", evt, sig_present, self._invalid_sig_suppressed)
            self._last_invalid_sig_warn_at, self._invalid_sig_suppressed = now_mono, 0
        else:
            self._invalid_sig_suppressed += 1

    async def async_handle_webhook(
        self,
        hass: HomeAssistant,
        webhook_id: str,
        request: web.Request,
    ) -> web.Response:
        """Handle incoming GitHub, GitGuardian, or upstream-relayed HMAC-SHA256 webhook POST."""
        del webhook_id
        raw_body = await request.read()
        if is_gitguardian_request(request.headers):
            return await self._async_handle_gitguardian(hass, request, raw_body)
        sig = request.headers.get("X-Hub-Signature-256")
        if not verify_hub_signature(self.webhook_secret, raw_body, sig):
            self._log_invalid_sig(str(request.headers.get("X-GitHub-Event") or "unknown").strip().lower(), bool(sig))
            return web.json_response({"ok": False, "error": "invalid_signature"}, status=401)

        event_type = str(request.headers.get("X-GitHub-Event") or "").strip().lower()
        if event_type not in SUPPORTED_EVENTS and event_type not in SCRUM_WEBHOOK_EVENTS:
            return web.json_response({"ok": True, "ignored": event_type})

        delivery_id = str(request.headers.get("X-GitHub-Delivery") or "").strip()
        if self._is_duplicate(delivery_id):
            return web.json_response({"ok": True, "duplicate": True, "delivery_id": delivery_id})

        try:
            payload = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, ValueError):
            return web.json_response({"ok": False, "error": "invalid_json"}, status=400)
        if not isinstance(payload, dict):
            return web.json_response({"ok": False, "error": "invalid_payload"}, status=400)

        incoming_relay = str(request.headers.get("X-Sentinel-Relay-Source") or "").strip()
        if event_type in SCRUM_WEBHOOK_EVENTS:
            if event_type in SECURITY_ALERT_EVENTS:
                self.security_delivery_count += 1
            self._schedule_bg(process_github_scrum_event(hass, self._cfg, event_type, payload))
        if event_type not in SUPPORTED_EVENTS:
            self.last_received_at = time.time()
            self.delivery_count += 1
            return web.json_response({"ok": True, "mode": self.mode, "event": event_type, "scrum_routed": True})
        normalized = normalize_github_webhook(
            event_type,
            payload,
            delivery_id=delivery_id,
            relay_source=incoming_relay or self.relay_source,
        )
        self.last_received_at = normalized["received_at"]
        self.delivery_count += 1

        # Invalidate matching cached entries in Sentinel GitHub Proxy
        repo = str(normalized.get("repo") or "")
        provider = hass.data.get(SENTINEL_GITHUB_PROVIDER_KEY)
        if provider is not None and repo and hasattr(provider, "invalidate_repo"):
            provider.invalidate_repo(repo)

        # Dynamically map real webhook data to matching HA update.* entities
        mapped = map_webhook_to_update_entities(hass, normalized)
        normalized["matched_entity_ids"] = mapped
        self.last_mapped_entities = mapped

        # Emit unified bus event and trigger immediate refresh for mapped entities
        if getattr(hass, "bus", None) is not None:
            hass.bus.async_fire(WEBHOOK_EVENT_NAME, normalized)
        if event_type in ("release", "package", "workflow_run") and mapped:
            self._schedule_bg(self._async_refresh_mapped(hass, mapped))

        fanout_scheduled = 0
        if self.mode == "direct":
            for target in self.fanout_targets:
                target_events = [str(e).lower() for e in (target.get("events") or [])]
                if target_events and event_type not in target_events:
                    continue
                if repo and not _repo_matches(repo, list(target.get("repos") or [])):
                    continue
                fanout_scheduled += 1
                self._schedule_bg(self._async_fanout_one(target, raw_body, event_type=event_type, delivery_id=delivery_id))

        return web.json_response({"ok": True, "mode": self.mode, "event": event_type, "repo": repo, "mapped_entities": len(mapped), "fanout_scheduled": fanout_scheduled})

    def _schedule_bg(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _async_refresh_mapped(self, hass: HomeAssistant, entity_ids: list[str]) -> None:
        services = getattr(hass, "services", None)
        if services is not None and hasattr(services, "async_call"):
            try:
                await services.async_call(
                    "homeassistant",
                    "update_entity",
                    {"entity_id": entity_ids},
                    blocking=False,
                )
            except Exception as err:  # noqa: BLE001
                LOGGER.debug("Webhook entity refresh failed: %s", err)
        update_mgr = getattr(self._coordinator, "update_manager", None)
        if update_mgr is not None and hasattr(update_mgr, "async_evaluate"):
            try:
                await update_mgr.async_evaluate()
            except Exception as err:  # noqa: BLE001
                LOGGER.debug("Webhook update_manager evaluate failed: %s", err)

    async def _async_fanout_one(
        self, target: dict[str, Any], raw_body: bytes, *, event_type: str, delivery_id: str,
    ) -> None:
        name = str(target.get("name") or target.get("url"))
        url = str(target.get("url") or "").strip()
        if time.monotonic() < self._fanout_cooldown_until.get(url, 0.0):
            return
        sem = self._fanout_sems.setdefault(url, asyncio.Semaphore(2))
        headers = {
            "Content-Type": "application/json",
            "X-GitHub-Event": event_type,
            "X-GitHub-Delivery": delivery_id,
            "X-Sentinel-Relay-Source": self.relay_source,
            "X-Hub-Signature-256": compute_hub_signature(str(target.get("secret") or self.webhook_secret).strip(), raw_body),
        }
        session: aiohttp.ClientSession = self._coordinator.auth._session
        last_err: str | None = None
        async with sem:
            if time.monotonic() < self._fanout_cooldown_until.get(url, 0.0):
                return
            for attempt in range(1, _FANOUT_MAX_RETRIES + 1):
                try:
                    async with session.post(url, data=raw_body, headers=headers, timeout=aiohttp.ClientTimeout(total=_FANOUT_TIMEOUT_S)) as resp:
                        if 200 <= resp.status < 300:
                            self.fanout_ok += 1
                            self._fanout_cooldown_until.pop(url, None)
                            return
                        last_err = f"HTTP {resp.status}"
                        if resp.status == 429:
                            break
                except (aiohttp.ClientError, TimeoutError, OSError) as err:
                    last_err = f"{type(err).__name__}: {err}" if str(err) else type(err).__name__
                if time.monotonic() < self._fanout_cooldown_until.get(url, 0.0):
                    return
                if attempt < _FANOUT_MAX_RETRIES:
                    await asyncio.sleep(0.5 * (2 ** (attempt - 1)))
            self.fanout_failures += 1
            self._fanout_cooldown_until[url] = time.monotonic() + 300.0
            LOGGER.warning("Webhook fan-out to '%s' failed (%s); cooling down 300s", name, last_err)
