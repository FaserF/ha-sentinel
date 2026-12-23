"""Config backup profile for sanitized Home Assistant YAML backup & auto-pull."""

from __future__ import annotations

from typing import Any

from ..const import (
    CONF_BACKUP_AUTO_PUSH,
    CONF_BACKUP_AUTO_RELOAD,
    CONF_BACKUP_BRANCH,
    CONF_BACKUP_PULL_MODE,
    CONF_BACKUP_SECRET_ACTION,
    CONF_BACKUP_USE_GITIGNORE,
    DEFAULT_BACKUP_AUTO_PUSH,
    DEFAULT_BACKUP_AUTO_RELOAD,
    DEFAULT_BACKUP_BRANCH,
    DEFAULT_BACKUP_PULL_MODE,
    DEFAULT_BACKUP_SECRET_ACTION,
    DEFAULT_BACKUP_USE_GITIGNORE,
)
from ..models import TargetInfo
from .base import ProfileMetadata, SentinelProfile

PROFILE_CONFIG_BACKUP = "config_backup"


class ConfigBackupProfile(SentinelProfile):
    """Profile enabling GitHub config-only backup and validated auto-pull."""

    metadata = ProfileMetadata(
        profile_id=PROFILE_CONFIG_BACKUP,
        name="Config Backup & Auto-Sync",
        description=(
            "Back up only sanitized Home Assistant configuration files to GitHub "
            "via Device Flow or the Official HA GitHub integration, and pull "
            "validated changes back safely."
        ),
        capabilities=frozenset({"config_backup", "config_pull"}),
        default_options={
            CONF_BACKUP_BRANCH: DEFAULT_BACKUP_BRANCH,
            CONF_BACKUP_USE_GITIGNORE: DEFAULT_BACKUP_USE_GITIGNORE,
            CONF_BACKUP_SECRET_ACTION: DEFAULT_BACKUP_SECRET_ACTION,
            CONF_BACKUP_PULL_MODE: DEFAULT_BACKUP_PULL_MODE,
            CONF_BACKUP_AUTO_PUSH: DEFAULT_BACKUP_AUTO_PUSH,
            CONF_BACKUP_AUTO_RELOAD: DEFAULT_BACKUP_AUTO_RELOAD,
        },
    )

    def applies_to_target(self, target: TargetInfo, config: dict[str, Any]) -> bool:
        """Config backup applies at the instance level rather than per target."""
        return False
