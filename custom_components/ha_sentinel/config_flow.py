"""Config flow for HA Sentinel (Device Flow default, Integration Discovery, Subentries)."""

from __future__ import annotations

import asyncio
from typing import Any

from .config_flow_base import BaseConfigFlow
from .config_flow_bulk import _HaSentinelConfigFlowBulkMixin
from .config_flow_part1 import _HaSentinelConfigFlowPart1Mixin
from .config_flow_part2 import _HaSentinelConfigFlowPart2Mixin
from .const import (
    DOMAIN,
)


class HaSentinelConfigFlow(
    _HaSentinelConfigFlowBulkMixin,
    _HaSentinelConfigFlowPart1Mixin,
    _HaSentinelConfigFlowPart2Mixin,
    BaseConfigFlow,
    domain=DOMAIN,
):
    """Handle initial setup, universal integration discovery, reauth, and subentries."""

    VERSION = 1
    COMMUNITY_OPT_IN_ENABLED = False

    def __init__(self) -> None:
        """Initialize transient flow state."""
        self._data: dict[str, Any] = {}
        self._options: dict[str, Any] = {}
        self._device_info: dict[str, Any] = {}
        self._device_for_fallback: bool = False
        self._device_for_reauth: bool = False
        self._device_task: asyncio.Task[None] | None = None
        self._device_error: str | None = None
        self._device_error_code: str = "device_flow_error"
        self._discovery_info: dict[str, Any] | None = None
        self._bulk_candidates: list[dict[str, str]] = []
