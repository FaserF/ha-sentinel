"""Modular operational profiles for HA Sentinel."""

from __future__ import annotations

from .base import ProfileMetadata, SentinelProfile
from .config_backup import PROFILE_CONFIG_BACKUP, ConfigBackupProfile
from .data_analytics import (
    PROFILE_AUTOMATED_DATA_ANALYTICS,
    AutomatedDataAnalyticsProfile,
)
from .developer import PROFILE_DEVELOPER, DeveloperProfile
from .error_reporting import (
    PROFILE_AUTOMATED_ERROR_REPORTING,
    AutomatedErrorReportingProfile,
)
from .registry import ProfileRegistry

DEFAULT_PROFILES: tuple[str, ...] = (PROFILE_AUTOMATED_ERROR_REPORTING,)


def create_default_profile_registry() -> ProfileRegistry:
    """Create and populate the default HA Sentinel profile registry."""
    registry = ProfileRegistry()
    registry.register(AutomatedErrorReportingProfile())
    registry.register(AutomatedDataAnalyticsProfile())
    registry.register(DeveloperProfile())
    registry.register(ConfigBackupProfile())
    return registry


PROFILE_REGISTRY = create_default_profile_registry()

__all__ = [
    "AutomatedDataAnalyticsProfile",
    "AutomatedErrorReportingProfile",
    "ConfigBackupProfile",
    "DEFAULT_PROFILES",
    "DeveloperProfile",
    "PROFILE_AUTOMATED_DATA_ANALYTICS",
    "PROFILE_AUTOMATED_ERROR_REPORTING",
    "PROFILE_CONFIG_BACKUP",
    "PROFILE_DEVELOPER",
    "PROFILE_REGISTRY",
    "ProfileMetadata",
    "ProfileRegistry",
    "SentinelProfile",
    "create_default_profile_registry",
]
