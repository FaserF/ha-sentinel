"""DataUpdateCoordinator and orchestration pipeline for HA Sentinel."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .analytics import GitHubAnalyticsReporter
from .auth import GitHubAuthManager
from .catalog_loader import CatalogLoader
from .config_backup_manager import ConfigBackupManager
from .const import (
    CONF_ADDON_POLL_MINUTES,
    DEFAULT_ADDON_POLL_MINUTES,
    DOMAIN,
    LOGGER,
)
from .dependency_prs import DependencyPRManager
from .event_pipeline import (
    is_deterministic_deprecation_warning,
)
from .filters import ErrorFilter
from .gitguardian_webhook import GitGuardianSecurityPoller
from .github_client import GitHubClient
from .learning import AdaptiveLearningEngine
from .log_monitor import (
    IntegrationLogHandler,
)
from .models import TargetInfo
from .redactor import PrivacyRedactor
from .retry_outbox_adapter import SentinelRetryOutboxAdapter
from .security_analyzer import DynamicSecurityAnalyzer
from .state_store import ReporterStateStore
from .template_engine import IssueTemplateEngine
from .update_manager import AutonomousUpdateManager

_is_deterministic_deprecation_warning = is_deterministic_deprecation_warning


from .coordinator_part1 import _HaSentinelCoordinatorPart1Mixin  # noqa: E402
from .coordinator_part2 import _HaSentinelCoordinatorPart2Mixin  # noqa: E402


class HaSentinelCoordinator(
    _HaSentinelCoordinatorPart1Mixin,
    _HaSentinelCoordinatorPart2Mixin,
    DataUpdateCoordinator[dict[str, Any]],
):
    """Coordinates log monitoring, catalog opt-in, redaction, dedup, analytics, and security."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Initialize the coordinator and sub-components."""
        self.entry = entry
        self.config: dict[str, Any] = {**entry.data, **entry.options}
        poll_minutes = max(
            1, int(self.config.get(CONF_ADDON_POLL_MINUTES, DEFAULT_ADDON_POLL_MINUTES))
        )
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            name=DOMAIN,
            update_interval=timedelta(minutes=poll_minutes),
        )
        session = async_get_clientsession(hass)
        self.auth = GitHubAuthManager(session, self.config)
        self.github = GitHubClient(session, self.auth)
        self.catalog = CatalogLoader(session)
        self.redactor = PrivacyRedactor(self.config)
        self.error_filter = ErrorFilter(self.config)
        self.template_engine = IssueTemplateEngine(self.github)
        self.store = ReporterStateStore(hass, self.config)
        self.learning = AdaptiveLearningEngine(self.store.learned_rules)
        self.analytics = GitHubAnalyticsReporter(
            session, self.auth, self.catalog, self.store
        )
        self.security_analyzer = DynamicSecurityAnalyzer(
            session, self.github, self.config
        )
        self.gitguardian_poller = GitGuardianSecurityPoller(
            hass, session, self.config
        )
        self.config_backup = ConfigBackupManager(hass, self)
        self.retry_outbox = SentinelRetryOutboxAdapter(hass, self)
        self.update_manager = AutonomousUpdateManager(hass, self)
        self.dependency_prs = DependencyPRManager(hass, self)

        self.instance_id: str = ""
        self.targets: dict[str, TargetInfo] = {}
        self._log_handler = IntegrationLogHandler(hass.loop, self._schedule_log_drain)
        self._drain_task: asyncio.Task[None] | None = None
        self._discovery_refresh_task: asyncio.Task[None] | None = None
        self._process_lock = asyncio.Lock()
        self._in_flight_fps: set[str] = set()
        self._unsub_dispatcher: CALLBACK_TYPE | None = None
        self._unsub_service_registered: CALLBACK_TYPE | None = None
        self._handler_attached = False
        self._last_discovery_at: datetime | None = None
        self._addon_startup_counts: dict[str, int] = {}
        self._unavailable_repos: set[str] = set()
