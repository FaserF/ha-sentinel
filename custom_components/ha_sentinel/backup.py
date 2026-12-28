"""Home Assistant BackupAgent platform for sanitized GitHub config-only backups."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from typing import TYPE_CHECKING, Any, override

from homeassistant.components.backup import (
    AgentBackup,
    BackupAgent,
    BackupAgentError,
    BackupNotFound,
)
from homeassistant.core import HomeAssistant, callback

from .const import (
    CONF_BACKUP_PULL_MODE,
    DATA_BACKUP_AGENT_LISTENERS,
    DEFAULT_BACKUP_PULL_MODE,
    DOMAIN,
    LOGGER,
)

if TYPE_CHECKING:
    from homeassistant.components.backup import OnProgressCallback


async def async_get_backup_agents(hass: HomeAssistant) -> list[BackupAgent]:
    """Return active HA Sentinel config-only backup agents."""
    agents: list[BackupAgent] = []
    for entry in hass.config_entries.async_entries(DOMAIN):
        coord = getattr(entry, "runtime_data", None)
        if coord is not None and coord.config_backup.is_enabled:
            agents.append(HaSentinelBackupAgent(coord, entry))
    return agents


@callback
def async_register_backup_agents_listener(
    hass: HomeAssistant,
    *,
    listener: Callable[[], None],
    **kwargs: Any,
) -> Callable[[], None]:
    """Register a listener notified when backup agents change."""
    listeners: list[Callable[[], None]] = hass.data.setdefault(
        DATA_BACKUP_AGENT_LISTENERS, []
    )
    listeners.append(listener)

    @callback
    def remove_listener() -> None:
        if listener in listeners:
            listeners.remove(listener)

    return remove_listener


@callback
def async_notify_backup_listeners(hass: HomeAssistant) -> None:
    """Notify Home Assistant Backup manager about agent availability changes."""
    for listener in list(hass.data.get(DATA_BACKUP_AGENT_LISTENERS) or ()):
        listener()


class HaSentinelBackupAgent(BackupAgent):
    """BackupAgent that strictly backs up ONLY sanitized HA config files to GitHub.

    Even if the user selects full backups (add-ons, database, media, .storage) in the
    Home Assistant Backup UI, the incoming archive stream is drained and ignored; only
    sanitized configuration files from ``hass.config.config_dir`` are committed.
    """

    domain = DOMAIN

    def __init__(self, coordinator: Any, entry: Any) -> None:
        super().__init__()
        self._coordinator = coordinator
        self._entry = entry
        self.name = f"{entry.title or 'HA Sentinel'} (Config Only)"
        self.unique_id = f"{entry.entry_id}_config_backup"

    @override
    async def async_upload_backup(
        self,
        *,
        open_stream: Callable[[], Coroutine[Any, Any, AsyncIterator[bytes]]],
        backup: AgentBackup,
        on_progress: OnProgressCallback,
        **kwargs: Any,
    ) -> None:
        """Drain incoming HA backup stream (ignoring non-config data) and push config."""
        drained = 0
        try:
            stream = await open_stream()
            async for chunk in stream:
                drained += len(chunk)
                on_progress(bytes_uploaded=drained)
        except Exception as err:
            LOGGER.debug("Stream drain notice during config-only backup: %s", err)

        try:
            await self._coordinator.config_backup.async_backup_config(
                reason="ha_backup_agent",
                backup_id=backup.backup_id,
            )
            cfg = getattr(self._coordinator, "config", None) or {}
            pull_mode = str(
                cfg.get(CONF_BACKUP_PULL_MODE) or DEFAULT_BACKUP_PULL_MODE
            ).lower()
            sync_fn = getattr(
                self._coordinator.config_backup, "async_sync_bidirectional", None
            )
            if pull_mode == "auto" and callable(sync_fn):
                await sync_fn()
            self._coordinator.async_set_updated_data(
                self._coordinator._build_snapshot()
            )
        except Exception as err:
            raise BackupAgentError(
                f"HA Sentinel config-only backup failed for {backup.backup_id}: {err}"
            ) from err

    @override
    async def async_list_backups(self, **kwargs: Any) -> list[AgentBackup]:
        """List recent config backup commits from GitHub as AgentBackup entries."""
        try:
            commits = await self._coordinator.config_backup.async_list_backup_commits(
                limit=20
            )
        except Exception as err:
            raise BackupAgentError(
                f"Failed listing GitHub config backups: {err}"
            ) from err

        ha_version = getattr(self._coordinator.hass.config, "version", "unknown")
        backups: list[AgentBackup] = []
        for item in commits:
            sha = str(item.get("sha") or "")
            if not sha:
                continue
            commit_info = item.get("commit") or {}
            author_info = commit_info.get("author") or {}
            date_str = str(author_info.get("date") or "")
            msg = str(commit_info.get("message") or "").splitlines()[0][:80]
            backups.append(
                AgentBackup(
                    addons=[],
                    backup_id=sha[:12],
                    database_included=False,
                    date=date_str,
                    extra_metadata={"commit_sha": sha, "config_only": True},
                    folders=[],
                    homeassistant_included=True,
                    homeassistant_version=str(ha_version),
                    name=msg or f"HA Config {sha[:7]}",
                    protected=False,
                    size=0,
                )
            )
        return backups

    @override
    async def async_get_backup(  # type: ignore[override]
        self, backup_id: str, **kwargs: Any
    ) -> AgentBackup | None:
        """Return matching config backup metadata by commit SHA prefix."""
        for backup in await self.async_list_backups():
            if backup.backup_id == backup_id or backup_id.startswith(backup.backup_id):
                return backup
        return None

    @override
    async def async_download_backup(
        self, backup_id: str, **kwargs: Any
    ) -> AsyncIterator[bytes]:
        """Download a config-only tar.gz archive synthesized from GitHub commit."""
        backup = await self.async_get_backup(backup_id)
        if backup is None:
            raise BackupNotFound(f"Config backup {backup_id} not found")
        sha = str((backup.extra_metadata or {}).get("commit_sha") or backup_id)
        try:
            tar_bytes = await self._coordinator.config_backup.async_download_commit_tar(
                sha
            )
        except Exception as err:
            raise BackupAgentError(
                f"Failed downloading config backup {sha}: {err}"
            ) from err

        async def _iter_bytes() -> AsyncIterator[bytes]:
            chunk_size = 64 * 1024
            for offset in range(0, len(tar_bytes), chunk_size):
                yield tar_bytes[offset : offset + chunk_size]

        return _iter_bytes()

    @override
    async def async_delete_backup(self, backup_id: str, **kwargs: Any) -> None:
        """No-op retention deletion because Git history backups are append-only."""
        LOGGER.info(
            "Git history config backups are immutable; skipping retention delete for %s",
            backup_id,
        )
