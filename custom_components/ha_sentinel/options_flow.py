"""Global Options Flow for HA Sentinel (profiles, filters, analytics, security, accounts)."""

from __future__ import annotations

import re
from typing import Any

from .config_flow_base import BaseOptionsFlow


def split_csv_or_lines(raw: Any) -> list[str]:
    """Split comma or newline separated entries into clean non-empty strings."""
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        return [x.strip() for x in re.split(r"[,\n]+", raw) if x.strip()]
    return []


from .options_flow_part1 import _HaSentinelOptionsFlowPart1Mixin  # noqa: E402
from .options_flow_part2 import _HaSentinelOptionsFlowPart2Mixin  # noqa: E402


class HaSentinelOptionsFlow(
    _HaSentinelOptionsFlowPart1Mixin, _HaSentinelOptionsFlowPart2Mixin, BaseOptionsFlow
):
    """Menu-based Global Options Flow for HA Sentinel."""

    def __init__(self) -> None:
        """Initialize options flow state."""
        self._selected_target: str | None = None
