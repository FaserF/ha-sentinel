"""Service handlers for HA Sentinel."""

from __future__ import annotations

from typing import Any

import voluptuous as vol
from homeassistant.core import HomeAssistant, ServiceCall, SupportsResponse
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError
from homeassistant.helpers import config_validation as cv

from .const import (
    CONF_UPDATE_ENTITY_OVERRIDES,
    CONF_UPDATE_MANAGER_ENABLED,
    CONF_UPDATE_MANAGER_PRESET,
    DOMAIN,
    SERVICE_APPROVE_DRAFT,
    SERVICE_APPROVE_UPDATE,
    SERVICE_BACKUP_CONFIG,
    SERVICE_CLEAR_COOLDOWNS,
    SERVICE_DEFER_UPDATE,
    SERVICE_DISMISS_DRAFT,
    SERVICE_EVALUATE_UPDATES,
    SERVICE_EXECUTE_WITH_RETRY,
    SERVICE_FLUSH_RETRY_OUTBOX,
    SERVICE_OFFLOAD_BACKUPS_NOW,
    SERVICE_PREVIEW_DRAFT,
    SERVICE_PULL_CONFIG,
    SERVICE_REFRESH_DEP_PRS,
    SERVICE_REPORT_ANALYTICS,
    SERVICE_RUN_SECURITY_SCAN,
    SERVICE_RUN_UPDATE_NOW,
    SERVICE_SCAN_NOW,
    SERVICE_SET_UPDATE_POLICY,
    SERVICE_TEST_REDACTION,
    SERVICE_UNQUARANTINE_UPDATE,
)


def _get_coordinator(hass: HomeAssistant) -> Any:
    """Return active HaSentinelCoordinator or raise HomeAssistantError."""
    entries = hass.config_entries.async_entries(DOMAIN)
    if not entries:
        raise HomeAssistantError(
            translation_domain=DOMAIN,
            translation_key="not_configured",
        )
    coordinator = getattr(entries[0], "runtime_data", None)
    if coordinator is None:
        raise HomeAssistantError(
            translation_domain=DOMAIN,
            translation_key="not_loaded",
        )
    return coordinator


def async_register_services(hass: HomeAssistant) -> None:
    """Register HA Sentinel domain services."""
    if hass.services.has_service(DOMAIN, SERVICE_SCAN_NOW):
        return

    async def handle_scan_now(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        await coordinator.async_scan_now()

    async def handle_test_redaction(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        text = str(call.data["text"])
        result = coordinator.redactor.redact(text)
        safe, reasons = coordinator.redactor.verify_no_leaks("", result.text)
        return {
            "redacted_text": result.text,
            "replacements_count": result.replacements_count,
            "matched_categories": result.matched_categories,
            "leak_guard_passed": safe,
            "leak_guard_reasons": reasons,
        }

    async def handle_preview_draft(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        try:
            return await coordinator.async_preview_draft(
                draft_id=call.data.get("draft_id"),
                target_key=call.data.get("target_key"),
                sample_message=call.data.get("sample_message"),
                severity=str(call.data.get("severity", "ERROR")),
            )
        except ValueError as err:
            raise ServiceValidationError(str(err)) from err

    async def handle_approve_draft(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        try:
            await coordinator.async_approve_draft(str(call.data["draft_id"]))
        except ValueError as err:
            raise ServiceValidationError(str(err)) from err
        except Exception as err:
            raise HomeAssistantError(f"Failed publishing draft: {err}") from err

    async def handle_dismiss_draft(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        await coordinator.async_dismiss_draft(str(call.data["draft_id"]))

    async def handle_clear_cooldowns(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        await coordinator.async_clear_cooldowns(call.data.get("target_key"))

    async def handle_run_security_scan(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        findings = await coordinator.async_run_security_scan(force=True)
        return {
            "findings_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }

    async def handle_report_analytics(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        force = bool(call.data.get("force", False))
        sent = await coordinator.async_report_analytics(force=force)
        return {"reports_sent": sent}

    async def handle_backup_config(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        reason = str(call.data.get("reason", "service"))
        try:
            res = await coordinator.config_backup.async_backup_config(reason=reason)
        except Exception as err:
            raise HomeAssistantError(f"Config backup failed: {err}") from err
        coordinator.async_set_updated_data(coordinator._build_snapshot())
        return {
            "changed": res.changed,
            "commit_sha": res.commit_sha,
            "files_count": res.files_count,
            "uploaded_blobs": res.uploaded_blobs,
            "message": res.message,
        }

    async def handle_pull_config(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        commit_sha = call.data.get("commit_sha")
        try:
            res = await coordinator.config_backup.async_pull_config(
                commit_sha=str(commit_sha) if commit_sha else None
            )
        except Exception as err:
            raise HomeAssistantError(f"Config pull failed: {err}") from err
        coordinator.async_set_updated_data(coordinator._build_snapshot())
        return {
            "applied": res.applied,
            "rolled_back": res.rolled_back,
            "commit_sha": res.commit_sha,
            "files_updated": res.files_updated,
            "error": res.error,
        }

    async def handle_execute_with_retry(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        try:
            return await coordinator.retry_outbox.async_execute_with_retry(
                service=str(call.data["service"]),
                data=call.data.get("data"),
                target=call.data.get("target"),
                fallback_service=call.data.get("fallback_service"),
                fallback_data=call.data.get("fallback_data"),
                fallback_target=call.data.get("fallback_target"),
                idempotency_key=call.data.get("idempotency_key"),
                replace_tag=call.data.get("replace_tag"),
                triage_tier=str(call.data.get("triage_tier", "normal")),
                topic=str(call.data.get("topic", "assistant")),
                emit_pre_triage=bool(call.data.get("emit_pre_triage", False)),
            )
        except ValueError as err:
            raise ServiceValidationError(str(err)) from err
        except Exception as err:
            raise HomeAssistantError(f"Execute with retry failed: {err}") from err

    async def handle_flush_retry_outbox(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        force = bool(call.data.get("force", True))
        try:
            return await coordinator.retry_outbox.async_flush_outbox(
                force=force, reason="service"
            )
        except Exception as err:
            raise HomeAssistantError(f"Flush retry outbox failed: {err}") from err

    hass.services.async_register(DOMAIN, SERVICE_SCAN_NOW, handle_scan_now)
    hass.services.async_register(
        DOMAIN,
        SERVICE_TEST_REDACTION,
        handle_test_redaction,
        schema=vol.Schema({vol.Required("text"): cv.string}),
        supports_response=SupportsResponse.ONLY,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_PREVIEW_DRAFT,
        handle_preview_draft,
        schema=vol.Schema(
            {
                vol.Optional("draft_id"): cv.string,
                vol.Optional("target_key"): cv.string,
                vol.Optional("sample_message"): cv.string,
                vol.Optional("severity", default="ERROR"): cv.string,
            }
        ),
        supports_response=SupportsResponse.ONLY,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_APPROVE_DRAFT,
        handle_approve_draft,
        schema=vol.Schema({vol.Required("draft_id"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_DISMISS_DRAFT,
        handle_dismiss_draft,
        schema=vol.Schema({vol.Required("draft_id"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_CLEAR_COOLDOWNS,
        handle_clear_cooldowns,
        schema=vol.Schema({vol.Optional("target_key"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_RUN_SECURITY_SCAN,
        handle_run_security_scan,
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_REPORT_ANALYTICS,
        handle_report_analytics,
        schema=vol.Schema({vol.Optional("force", default=False): cv.boolean}),
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_BACKUP_CONFIG,
        handle_backup_config,
        schema=vol.Schema({vol.Optional("reason", default="service"): cv.string}),
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_PULL_CONFIG,
        handle_pull_config,
        schema=vol.Schema({vol.Optional("commit_sha"): cv.string}),
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_EXECUTE_WITH_RETRY,
        handle_execute_with_retry,
        schema=vol.Schema(
            {
                vol.Required("service"): cv.string,
                vol.Optional("data"): dict,
                vol.Optional("target"): dict,
                vol.Optional("fallback_service"): cv.string,
                vol.Optional("fallback_data"): dict,
                vol.Optional("fallback_target"): dict,
                vol.Optional("idempotency_key"): cv.string,
                vol.Optional("replace_tag"): cv.string,
                vol.Optional("triage_tier", default="normal"): cv.string,
                vol.Optional("topic", default="assistant"): cv.string,
                vol.Optional("emit_pre_triage", default=False): cv.boolean,
            }
        ),
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN,
        SERVICE_FLUSH_RETRY_OUTBOX,
        handle_flush_retry_outbox,
        schema=vol.Schema({vol.Optional("force", default=True): cv.boolean}),
        supports_response=SupportsResponse.OPTIONAL,
    )

    async def handle_evaluate_updates(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        return await coordinator.update_manager.async_evaluate_all(
            execute=bool(call.data.get("execute", True))
        )

    async def handle_run_update_now(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        return await coordinator.update_manager.async_approve_update(
            str(call.data["entity_id"]), dry_run=bool(call.data.get("dry_run", False))
        )

    async def handle_defer_update(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        await coordinator.update_manager.async_defer_update(
            str(call.data["entity_id"]), hours=int(call.data.get("hours", 24))
        )

    async def handle_unquarantine_update(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        await coordinator.update_manager.async_unquarantine(str(call.data["entity_id"]))

    async def handle_set_update_policy(call: ServiceCall) -> None:
        coordinator = _get_coordinator(hass)
        opts = dict(coordinator.entry.options)
        if "enabled" in call.data:
            opts[CONF_UPDATE_MANAGER_ENABLED] = bool(call.data["enabled"])
        if "preset" in call.data:
            opts[CONF_UPDATE_MANAGER_PRESET] = str(call.data["preset"])
        if "entity_id" in call.data and (call.data.get("action") or call.data.get("window")):
            ov = dict(opts.get(CONF_UPDATE_ENTITY_OVERRIDES) or {})
            entry_ov = dict(ov.get(str(call.data["entity_id"])) or {})
            if call.data.get("action"):
                entry_ov["action"] = str(call.data["action"])
            if call.data.get("window"):
                entry_ov["window"] = str(call.data["window"])
            ov[str(call.data["entity_id"])] = entry_ov
            opts[CONF_UPDATE_ENTITY_OVERRIDES] = ov
        hass.config_entries.async_update_entry(coordinator.entry, options=opts)
        coordinator.config.update(opts)

    async def handle_offload_backups_now(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        return await coordinator.update_manager.async_offload_all_backups(
            domains=call.data.get("domains")
        )

    async def handle_refresh_dependency_prs(call: ServiceCall) -> dict[str, Any]:
        coordinator = _get_coordinator(hass)
        return await coordinator.dependency_prs.async_refresh(
            force=bool(call.data.get("force", True))
        )

    hass.services.async_register(
        DOMAIN, SERVICE_EVALUATE_UPDATES, handle_evaluate_updates,
        schema=vol.Schema({vol.Optional("execute", default=True): cv.boolean}),
        supports_response=SupportsResponse.OPTIONAL,
    )
    for svc_name in (SERVICE_RUN_UPDATE_NOW, SERVICE_APPROVE_UPDATE):
        hass.services.async_register(
            DOMAIN, svc_name, handle_run_update_now,
            schema=vol.Schema({vol.Required("entity_id"): cv.string, vol.Optional("dry_run", default=False): cv.boolean}),
            supports_response=SupportsResponse.OPTIONAL,
        )
    hass.services.async_register(
        DOMAIN, SERVICE_DEFER_UPDATE, handle_defer_update,
        schema=vol.Schema({vol.Required("entity_id"): cv.string, vol.Optional("hours", default=24): vol.All(vol.Coerce(int), vol.Range(min=1, max=720))}),
    )
    hass.services.async_register(
        DOMAIN, SERVICE_UNQUARANTINE_UPDATE, handle_unquarantine_update,
        schema=vol.Schema({vol.Required("entity_id"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN, SERVICE_SET_UPDATE_POLICY, handle_set_update_policy,
        schema=vol.Schema({vol.Optional("enabled"): cv.boolean, vol.Optional("preset"): cv.string, vol.Optional("entity_id"): cv.string, vol.Optional("action"): cv.string, vol.Optional("window"): cv.string}),
    )
    hass.services.async_register(
        DOMAIN, SERVICE_OFFLOAD_BACKUPS_NOW, handle_offload_backups_now,
        schema=vol.Schema({vol.Optional("domains"): vol.All(cv.ensure_list, [cv.string])}),
        supports_response=SupportsResponse.OPTIONAL,
    )
    hass.services.async_register(
        DOMAIN, SERVICE_REFRESH_DEP_PRS, handle_refresh_dependency_prs,
        schema=vol.Schema({vol.Optional("force", default=True): cv.boolean}),
        supports_response=SupportsResponse.OPTIONAL,
    )
