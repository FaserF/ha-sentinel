"""Config- and env-gated Hermes pre-triage webhook emission helper."""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .const import (
    CONF_AGY_SCRUM_ENABLED,
    CONF_HERMES_NOTIFY_ONLY_WHEN_SCRUM,
    CONF_HERMES_PRETRIAGE_ENABLED,
    CONF_HERMES_TOPIC_IDS,
    CONF_HERMES_WEBHOOK_TOKEN,
    CONF_HERMES_WEBHOOK_URL,
    DEFAULT_AGY_SCRUM_ENABLED,
    DEFAULT_HERMES_NOTIFY_ONLY_WHEN_SCRUM,
    DOMAIN,
    LOGGER,
)

try:
    from faserf_ha_templates.automation_events import (
        async_emit_hermes_domain_event as _emit_domain_event,
    )
except ImportError:
    _emit_domain_event = None

try:
    from faserf_ha_templates.notify_base import CANONICAL_TOPIC_SLUGS, TRIAGE_TIERS
except ImportError:
    CANONICAL_TOPIC_SLUGS = (
        "infra",
        "code",
        "smarthome",
        "comms",
        "qa",
        "finance",
        "devices",
        "commute",
        "janitor",
        "assistant",
    )
    TRIAGE_TIERS = ("normal", "digest", "urgent")

ENV_PRETRIAGE_ENABLED = "HA_SENTINEL_HERMES_PRETRIAGE_ENABLED"
ENV_WEBHOOK_URL = "HA_SENTINEL_HERMES_WEBHOOK_URL"
ENV_WEBHOOK_URL_FALLBACK = "HERMES_PRETRIAGE_WEBHOOK_URL"
ENV_WEBHOOK_TOKEN = "HA_SENTINEL_HERMES_WEBHOOK_TOKEN"
ENV_WEBHOOK_TOKEN_FALLBACK = "HERMES_WEBHOOK_TOKEN"
ENV_TOPIC_IDS = "HA_SENTINEL_HERMES_TOPIC_IDS"
ENV_TOPIC_ID_PREFIX = "HA_SENTINEL_HERMES_TOPIC_ID_"

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


@dataclass(slots=True)
class HermesTriageResult:
    """Result of a Hermes pre-triage webhook emission attempt."""

    emitted: bool
    reason: str
    status_code: int | None = None
    event_data: dict[str, Any] | None = None
    error: str | None = None


def _parse_topic_id_map(raw: Any) -> dict[str, int]:
    """Parse topic slug -> integer Telegram thread ID mapping without hardcoding IDs."""
    parsed: dict[str, int] = {}
    source: Any = raw
    if isinstance(raw, str) and raw.strip():
        try:
            source = json.loads(raw)
        except json.JSONDecodeError:
            return parsed
    if isinstance(source, Mapping):
        for key, val in source.items():
            slug = str(key).strip().lower()
            if slug in CANONICAL_TOPIC_SLUGS:
                try:
                    parsed[slug] = int(val)
                except (TypeError, ValueError):
                    continue
    return parsed


def resolve_hermes_triage_settings(
    config: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> tuple[bool, str, str, dict[str, int]]:
    """Resolve (enabled, webhook_url, webhook_token, topic_ids) from config or env."""
    cfg = config or {}
    environ = env if env is not None else os.environ

    url = str(
        cfg.get(CONF_HERMES_WEBHOOK_URL)
        or environ.get(ENV_WEBHOOK_URL)
        or environ.get(ENV_WEBHOOK_URL_FALLBACK)
        or ""
    ).strip()
    token = str(
        cfg.get(CONF_HERMES_WEBHOOK_TOKEN)
        or environ.get(ENV_WEBHOOK_TOKEN)
        or environ.get(ENV_WEBHOOK_TOKEN_FALLBACK)
        or ""
    ).strip()

    if CONF_HERMES_PRETRIAGE_ENABLED in cfg:
        enabled = bool(cfg.get(CONF_HERMES_PRETRIAGE_ENABLED))
    elif (raw_env := environ.get(ENV_PRETRIAGE_ENABLED)) is not None:
        lowered = raw_env.strip().lower()
        enabled = lowered in _TRUTHY and lowered not in _FALSY
    else:
        enabled = bool(url)

    topic_ids = _parse_topic_id_map(environ.get(ENV_TOPIC_IDS))
    for slug in CANONICAL_TOPIC_SLUGS:
        env_val = environ.get(f"{ENV_TOPIC_ID_PREFIX}{slug.upper()}")
        if env_val:
            try:
                topic_ids[slug] = int(env_val)
            except ValueError:
                LOGGER.debug("Ignoring invalid integer topic ID for %s", slug)
    topic_ids.update(_parse_topic_id_map(cfg.get(CONF_HERMES_TOPIC_IDS)))

    if not url:
        return False, "", token, topic_ids
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        LOGGER.warning("Ignoring invalid Hermes pre-triage webhook URL scheme")
        return False, "", token, topic_ids
    return enabled, url, token, topic_ids


def build_hermes_pretriage_payload(
    *,
    event_kind: str,
    title: str,
    message: str,
    severity: str = "normal",
    triage_tier: str = "normal",
    topic: str = "assistant",
    topic_id: int | None = None,
    target_key: str = "",
    idempotency_key: str = "",
    metadata: Mapping[str, Any] | None = None,
    redactor: Any | None = None,
) -> dict[str, Any]:
    """Construct a redacted Hermes pre-triage webhook payload."""
    norm_topic = topic.strip().lower()
    if norm_topic not in CANONICAL_TOPIC_SLUGS:
        norm_topic = "assistant"
    norm_tier = triage_tier.strip().lower()
    if norm_tier not in TRIAGE_TIERS:
        norm_tier = "normal"

    clean_title = redactor.redact(title).text if redactor is not None else title
    clean_message = redactor.redact(message).text if redactor is not None else message

    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "source": DOMAIN,
        "event_kind": event_kind.strip() or "sentinel_alert",
        "target_key": target_key,
        "severity": severity.strip().lower() or "normal",
        "triage_tier": norm_tier,
        "topic": norm_topic,
        "title": clean_title,
        "message": clean_message,
        "timestamp": datetime.now(tz=UTC).isoformat(),
    }
    if topic_id is not None:
        payload["topic_id"] = int(topic_id)
    if idempotency_key:
        payload["idempotency_key"] = idempotency_key
    if metadata:
        payload["metadata"] = dict(metadata)
    return payload


async def async_emit_hermes_pretriage(
    hass: HomeAssistant | None,
    *,
    event_kind: str,
    title: str,
    message: str,
    severity: str = "normal",
    triage_tier: str = "normal",
    topic: str = "assistant",
    topic_id: int | None = None,
    target_key: str = "",
    idempotency_key: str = "",
    metadata: Mapping[str, Any] | None = None,
    config: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
    redactor: Any | None = None,
    session: aiohttp.ClientSession | None = None,
    timeout_s: float = 10.0,
) -> HermesTriageResult:
    """Emit pre-triage webhook to Hermes only when env/config-gated and URL is configured."""
    enabled, url, token, topic_map = resolve_hermes_triage_settings(config, env)
    resolved_topic_id = (
        topic_id if topic_id is not None else topic_map.get(topic.strip().lower())
    )
    payload = build_hermes_pretriage_payload(
        event_kind=event_kind,
        title=title,
        message=message,
        severity=severity,
        triage_tier=triage_tier,
        topic=topic,
        topic_id=resolved_topic_id,
        target_key=target_key,
        idempotency_key=idempotency_key,
        metadata=metadata,
        redactor=redactor,
    )
    cfg = config or {}
    if cfg.get(CONF_AGY_SCRUM_ENABLED, DEFAULT_AGY_SCRUM_ENABLED) and cfg.get(
        CONF_HERMES_NOTIFY_ONLY_WHEN_SCRUM, DEFAULT_HERMES_NOTIFY_ONLY_WHEN_SCRUM
    ):
        payload["dispatch_mode"] = "notify_only"
        payload["handled_by"] = "agy_scrum"

    if hass is not None and _emit_domain_event is not None:
        await _emit_domain_event(
            hass,
            DOMAIN,
            payload["event_kind"],
            payload=payload,
            severity=payload["severity"],
            idempotency_key=idempotency_key or None,
        )

    if not enabled or not url:
        return HermesTriageResult(
            emitted=False,
            reason="disabled_or_unconfigured",
            event_data=payload,
        )

    client = session or (async_get_clientsession(hass) if hass is not None else None)
    if client is None:
        return HermesTriageResult(
            emitted=False,
            reason="no_http_session",
            event_data=payload,
        )

    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    try:
        async with client.post(
            url,
            json=payload,
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=timeout_s),
        ) as resp:
            if 200 <= resp.status < 300:
                return HermesTriageResult(
                    emitted=True,
                    reason="sent",
                    status_code=resp.status,
                    event_data=payload,
                )
            body = await resp.text()
            err = f"HTTP {resp.status}: {body[:200]}"
            LOGGER.warning("Hermes pre-triage webhook rejected payload: %s", err)
            return HermesTriageResult(
                emitted=False,
                reason="http_error",
                status_code=resp.status,
                event_data=payload,
                error=err,
            )
    except (aiohttp.ClientError, TimeoutError, OSError) as exc:
        LOGGER.warning("Hermes pre-triage webhook request failed: %s", exc)
        return HermesTriageResult(
            emitted=False,
            reason="network_error",
            event_data=payload,
            error=str(exc),
        )


__all__ = [
    "CANONICAL_TOPIC_SLUGS",
    "HermesTriageResult",
    "async_emit_hermes_pretriage",
    "build_hermes_pretriage_payload",
    "resolve_hermes_triage_settings",
]
