"""HTTP action endpoint, notification parsing, and Rclone offload helpers for AutonomousUpdateManager."""

from __future__ import annotations

import hmac
import html
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from aiohttp import web
from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .const import (
    CONF_RCLONE_CONFIG_ENTRY_ID,
    CONF_RCLONE_LOCAL_KEEP_COUNT,
    CONF_RCLONE_MIRROR_HA_CONFIG,
    CONF_RCLONE_OFFLOAD_MODE,
    CONF_RCLONE_REMOTE_RETENTION_DAYS,
    CONF_RCLONE_REMOTE_SUBPATH,
    DOMAIN,
    UPDATE_ACTION_URL_PATH,
)

if TYPE_CHECKING:
    from .coordinator import HaSentinelCoordinator


def parse_notify_services(raw: Any) -> list[tuple[str, str]]:
    """Parse newline/comma separated notify services into (domain, service) tuples."""
    items: list[str] = []
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw if str(x).strip()]
    elif isinstance(raw, str):
        items = [x.strip() for x in raw.replace(",", "\n").splitlines() if x.strip()]
    parsed: list[tuple[str, str]] = []
    for item in items:
        dom, svc = item.split(".", 1) if "." in item else ("notify", item)
        if dom.strip() and svc.strip():
            parsed.append((dom.strip(), svc.strip()))
    return parsed


def render_update_result_html(title: str, body: str) -> str:
    """Render minimal escaped HTML response for signed update approval links."""
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:640px;margin:2rem auto;padding:0 1rem;background:#111827;color:#f3f4f6}"
        ".card{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:1.5rem}</style></head>"
        f"<body><div class='card'><h2>{html.escape(title)}</h2><p>{html.escape(body)}</p></div></body></html>"
    )


class UpdateActionView(HomeAssistantView):
    """Signed HTTP endpoint for approving/deferring/skipping pending updates from notifications."""

    url = UPDATE_ACTION_URL_PATH
    name = "api:ha_sentinel:update_action"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        """Handle interactive GET click from notification link."""
        hass: HomeAssistant = request.app["hass"]
        token = str(request.query.get("token", "")).strip()
        entity_id = str(request.query.get("entity_id", "")).strip()
        decision = str(request.query.get("decision", "")).strip().lower()
        entries = hass.config_entries.async_entries(DOMAIN)
        coord = getattr(entries[0], "runtime_data", None) if entries else None
        mgr = getattr(coord, "update_manager", None)
        if mgr is None:
            return web.Response(
                status=503,
                content_type="text/html",
                text=render_update_result_html("Unavailable", "HA Sentinel is not ready."),
            )
        approval = mgr._state.get("pending_approvals", {}).get(entity_id)
        if not isinstance(approval, dict) or not hmac.compare_digest(
            token, str(approval.get("token") or "")
        ):
            return web.Response(
                status=403,
                content_type="text/html",
                text=render_update_result_html("Forbidden", "Invalid or expired update approval token."),
            )
        if decision == "approve":
            res = await mgr.async_approve_update(entity_id)
            return web.Response(
                status=200,
                content_type="text/html",
                text=render_update_result_html(
                    "Update Approved", f"{entity_id}: {res.get('status')} ({res.get('message')})"
                ),
            )
        if decision == "defer":
            await mgr.async_defer_update(entity_id, hours=24)
            return web.Response(
                status=200,
                content_type="text/html",
                text=render_update_result_html("Update Deferred", f"{entity_id} deferred for 24 hours."),
            )
        if decision == "skip":
            await mgr.async_skip_version(entity_id, str(approval.get("version") or ""))
            return web.Response(
                status=200,
                content_type="text/html",
                text=render_update_result_html(
                    "Version Skipped", f"Skipped {approval.get('version')} for {entity_id}."
                ),
            )
        return web.Response(
            status=400,
            content_type="text/html",
            text=render_update_result_html("Invalid Action", "Expected decision=approve|defer|skip."),
        )


async def async_offload_single_backup(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    state: dict[str, Any],
    *,
    file_path: str,
    domain: str,
    sha256: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Forward a single local backup artifact to ha-rclone-backup with retry outbox fallback."""
    if not hass.services.has_service("rclone_backup", "upload_backup_artifact"):
        return {"uploaded": False, "reason": "rclone_backup_not_loaded"}
    cfg = coord.config
    svc_data: dict[str, Any] = {
        "file_path": file_path,
        "domain": domain,
        "remote_subpath": str(cfg.get(CONF_RCLONE_REMOTE_SUBPATH) or "/backups/integrations"),
        "mode": str(cfg.get(CONF_RCLONE_OFFLOAD_MODE) or "smart_offload"),
        "local_keep_count": int(cfg.get(CONF_RCLONE_LOCAL_KEEP_COUNT, 2)),
        "remote_retention_days": int(cfg.get(CONF_RCLONE_REMOTE_RETENTION_DAYS, 90)),
    }
    entry_id = str(cfg.get(CONF_RCLONE_CONFIG_ENTRY_ID) or "").strip()
    if entry_id:
        svc_data["config_entry_id"] = entry_id
    if sha256:
        svc_data["sha256"] = sha256
    if metadata:
        svc_data["metadata"] = metadata
    try:
        resp = await hass.services.async_call(
            "rclone_backup", "upload_backup_artifact", svc_data, blocking=True, return_response=True
        )
        stats = state.setdefault("rclone_offload_stats", {})
        stats["last_sync_at"] = datetime.now(UTC).isoformat()
        stats["last_domain"] = domain
        stats["total_uploaded"] = int(stats.get("total_uploaded", 0)) + 1
        stats["last_error"] = None
        coord.store.dirty = True
        return dict(resp) if isinstance(resp, dict) else {"uploaded": True}
    except Exception as err:
        stats = state.setdefault("rclone_offload_stats", {})
        stats["last_error"] = str(err)[:200]
        coord.store.dirty = True
        await coord.retry_outbox.async_execute_with_retry(
            service="rclone_backup.upload_backup_artifact",
            data=svc_data,
            idempotency_key=f"rclone:{domain}:{Path(file_path).name}",
        )
        return {"uploaded": False, "queued_retry": True, "error": str(err)}


async def async_offload_all_backups(
    hass: HomeAssistant,
    coord: HaSentinelCoordinator,
    state: dict[str, Any],
    *,
    domains: list[str] | None = None,
) -> dict[str, Any]:
    """Trigger bulk sync of /config/backups/ (and optional HA config backup) to Rclone."""
    if not hass.services.has_service("rclone_backup", "sync_integration_backups"):
        return {"uploaded_count": 0, "reason": "rclone_backup_not_loaded"}
    cfg = coord.config
    svc_data: dict[str, Any] = {
        "remote_subpath": str(cfg.get(CONF_RCLONE_REMOTE_SUBPATH) or "/backups/integrations"),
        "mode": str(cfg.get(CONF_RCLONE_OFFLOAD_MODE) or "smart_offload"),
        "local_keep_count": int(cfg.get(CONF_RCLONE_LOCAL_KEEP_COUNT, 2)),
        "remote_retention_days": int(cfg.get(CONF_RCLONE_REMOTE_RETENTION_DAYS, 90)),
    }
    entry_id = str(cfg.get(CONF_RCLONE_CONFIG_ENTRY_ID) or "").strip()
    if entry_id:
        svc_data["config_entry_id"] = entry_id
    if domains:
        svc_data["domains"] = domains
    resp = await hass.services.async_call(
        "rclone_backup", "sync_integration_backups", svc_data, blocking=True, return_response=True
    )
    if bool(cfg.get(CONF_RCLONE_MIRROR_HA_CONFIG, True)) and hass.config.config_dir:
        stats = state.setdefault("rclone_offload_stats", {})
        stats["last_sync_at"] = datetime.now(UTC).isoformat()
        coord.store.dirty = True
    return dict(resp) if isinstance(resp, dict) else {"ok": True}
