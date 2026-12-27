"""Unit tests for HA Sentinel AGY Scrum bridge and Project v2 enrollment."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from custom_components.ha_sentinel.scrum_bridge import (
    async_enroll_issue_in_project,
    async_forward_to_agy_scrum,
    async_sync_project_item_status,
    severity_to_priority,
)


def test_severity_to_priority() -> None:
    assert severity_to_priority("critical") == "P0"
    assert severity_to_priority("error") == "P1"
    assert severity_to_priority("warning") == "P2"
    assert severity_to_priority("info") == "P3"


def test_forward_to_agy_scrum_prefers_intake_service() -> None:
    hass = MagicMock()
    hass.services.has_service = MagicMock(side_effect=lambda d, s: (d, s) == ("agy_headless", "intake_sentinel_scrum_task"))
    hass.services.async_call = AsyncMock()
    ok = asyncio.run(
        async_forward_to_agy_scrum(
            hass,
            title="Boom",
            body="Traceback",
            repo_full_name="FaserF/demo",
            dedup_key="gh:FaserF/demo#1",
            executor="paseo",
        )
    )
    assert ok is True
    hass.services.async_call.assert_awaited_once()
    domain, service, payload = hass.services.async_call.await_args.args
    assert domain == "agy_headless"
    assert service == "intake_sentinel_scrum_task"
    assert payload["dedup_key"] == "gh:FaserF/demo#1"
    assert payload["executor"] == "paseo"


def test_forward_to_agy_scrum_fallback_and_absent() -> None:
    hass_absent = MagicMock()
    hass_absent.services.has_service = MagicMock(return_value=False)
    assert asyncio.run(async_forward_to_agy_scrum(hass_absent, title="T", body="B", repo_full_name="FaserF/demo")) is False

    hass_fb = MagicMock()
    hass_fb.services.has_service = MagicMock(side_effect=lambda d, s: (d, s) == ("agy_headless", "create_scrum_task"))
    hass_fb.services.async_call = AsyncMock()
    assert asyncio.run(async_forward_to_agy_scrum(hass_fb, title="T", body="B", repo_full_name="FaserF/demo", auto_plan=True)) is True
    assert hass_fb.services.async_call.await_args.args[1] == "create_scrum_task"


class _Resp:
    def __init__(self, status: int, payload: dict[str, Any]) -> None:
        self.status = status
        self._payload = payload

    async def json(self) -> dict[str, Any]:
        return self._payload

    async def __aenter__(self) -> _Resp:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None


class _Session:
    def __init__(self, resps: list[_Resp]) -> None:
        self._resps = list(resps)

    def post(self, *_args: Any, **_kwargs: Any) -> _Resp:
        return self._resps.pop(0)


def test_enroll_and_sync_project_success_and_scope_error() -> None:
    sess = _Session([
        _Resp(200, {"data": {"user": {"projectV2": {"id": "PVT_1"}}}}),
        _Resp(200, {"data": {"addProjectV2ItemById": {"item": {"id": "PVTI_9"}}}}),
    ])
    item_id = asyncio.run(
        async_enroll_issue_in_project(sess, "tok", owner="FaserF", project_number=1, issue_node_id="I_1")  # type: ignore[arg-type]
    )
    assert item_id == "PVTI_9"

    sess_sync = _Session([
        _Resp(200, {"data": {"user": {"projectV2": {"id": "PVT_1", "field": {"id": "F_1", "options": [{"id": "O_1", "name": "In Review"}]}}}}}),
        _Resp(200, {"data": {"updateProjectV2ItemFieldValue": {"projectV2Item": {"id": "PVTI_9"}}}}),
    ])
    assert asyncio.run(
        async_sync_project_item_status(sess_sync, "tok", owner="FaserF", project_number=1, item_id="PVTI_9", status_name="In Review")  # type: ignore[arg-type]
    ) is True

    sess_403 = _Session([_Resp(403, {"message": "Forbidden"})])
    assert asyncio.run(
        async_enroll_issue_in_project(sess_403, "tok", owner="FaserF", project_number=1, issue_node_id="I_1")  # type: ignore[arg-type]
    ) is None
