"""Constants for the HA Sentinel integration."""

from __future__ import annotations

import logging
from typing import Final

DOMAIN: Final = "ha_sentinel"
INTEGRATION_NAME: Final = "HA Sentinel"
LOGGER = logging.getLogger(__package__)

STORAGE_KEY: Final = "ha_sentinel.state"
STORAGE_VERSION: Final = 1

# Official repository & catalog endpoints
OFFICIAL_OWNER: Final = "FaserF"
OFFICIAL_REPO_NAME: Final = "ha-sentinel"
OFFICIAL_REPO: Final = f"{OFFICIAL_OWNER}/{OFFICIAL_REPO_NAME}"
CATALOG_RAW_BASE_URL: Final = (
    f"https://raw.githubusercontent.com/{OFFICIAL_REPO}/main/catalog"
)
DOCS_PRIVACY_URL: Final = (
    f"https://github.com/{OFFICIAL_REPO}/blob/main/docs/PRIVACY_AND_REDACTION.md"
)
DOCS_SUPPORTED_URL: Final = (
    f"https://github.com/{OFFICIAL_REPO}/blob/main/SUPPORTED_INTEGRATIONS.md"
)
DOCS_DISCOVERY_URL: Final = (
    f"https://github.com/{OFFICIAL_REPO}/blob/main/docs/INTEGRATION_DISCOVERY.md"
)

# Authentication methods (Device Code Flow is the out-of-the-box default)
AUTH_DEVICE_FLOW: Final = "device_flow"
AUTH_OFFICIAL_GITHUB: Final = "official_github"
AUTH_PAT: Final = "pat"
AUTH_GITHUB_APP: Final = "github_app"
AUTH_NONE: Final = "none"
DEFAULT_AUTH_METHOD: Final = AUTH_DEVICE_FLOW

# Public GitHub OAuth App Client ID (RFC 8628 Device Flow; no client secret required)
DEFAULT_OAUTH_CLIENT_ID: Final = "Ov23liE95Rkax0xQLKIe"
DEFAULT_OAUTH_SCOPES: Final = "gist project read:org read:packages repo workflow"

# Config / Auth / Multi-account keys
CONF_AUTH_METHOD: Final = "auth_method"
CONF_GITHUB_TOKEN: Final = "github_token"
CONF_GITHUB_USER: Final = "github_user"
CONF_OAUTH_CLIENT_ID: Final = "oauth_client_id"
CONF_APP_ID: Final = "app_id"
CONF_INSTALLATION_ID: Final = "installation_id"
CONF_PRIVATE_KEY: Final = "private_key"

# Centralized Cevlon Scrum Hub integration
CONF_ISSUE_TARGET: Final = "issue_target"
DEFAULT_ISSUE_TARGET: Final = "github"
CONF_SCRUM_HUB_URL: Final = "scrum_hub_url"
DEFAULT_SCRUM_HUB_URL: Final = ""
CONF_SCRUM_HUB_TOKEN: Final = "scrum_hub_token"
DEFAULT_SCRUM_HUB_TOKEN: Final = ""

CONF_FALLBACK_AUTH_METHOD: Final = "fallback_auth_method"
CONF_FALLBACK_TOKEN: Final = "fallback_token"
CONF_FALLBACK_USER: Final = "fallback_user"
CONF_ACCOUNTS: Final = "accounts"
CONF_DEFAULT_ACCOUNT_ID: Final = "default_account_id"
CONF_REPO_ACCOUNT_MAP: Final = "repo_account_map"

# Profiles
CONF_PROFILES: Final = "profiles"

# Subentries
SUBENTRY_TYPE_REPOSITORY: Final = "repository"
CONF_SUBENTRY_REPO: Final = "repo"
CONF_SUBENTRY_DOMAIN: Final = "domain"
CONF_SUBENTRY_TARGET_KEY: Final = "target_key"
CONF_SUBENTRY_AUTO_REPORTING: Final = "auto_reporting"
CONF_SUBENTRY_DIAGNOSTIC_REPORTING: Final = "diagnostic_reporting"
CONF_SUBENTRY_NOTIFY_CREATED: Final = "notify_issue_created"
CONF_SUBENTRY_NOTIFY_RESOLVED: Final = "notify_issue_resolved"
CONF_SUBENTRY_ANALYTICS: Final = "analytics_enabled"
CONF_SUBENTRY_ACCOUNT_ID: Final = "account_id"
CONF_SUBENTRY_UNTESTED_CONFIRMED: Final = "untested_repo_confirmed"

# Scope & Owner filtering
OWNER_FILTER_OFFICIAL_AND_SELF: Final = "official_and_self"
OWNER_FILTER_SELF: Final = "self"
OWNER_FILTER_CUSTOM: Final = "custom"
OWNER_FILTER_MANUAL: Final = "manual"
DEFAULT_OWNER_FILTER_MODE: Final = OWNER_FILTER_OFFICIAL_AND_SELF

CONF_OWNER_FILTER_MODE: Final = "owner_filter_mode"
CONF_OWNER_ALLOWLIST: Final = "owner_allowlist"
CONF_DRY_RUN: Final = "dry_run"
CONF_REQUIRE_APPROVAL: Final = "require_approval"
CONF_DRAFT_NOTIFICATION_MODE: Final = "draft_notification_mode"
CONF_DRAFT_NOTIFY_SERVICE: Final = "draft_notify_service"
CONF_NOTIFY_ISSUE_CREATED: Final = "notify_issue_created"
CONF_NOTIFY_ISSUE_RESOLVED: Final = "notify_issue_resolved"
CONF_DIAGNOSTIC_REPORTING: Final = "diagnostic_reporting"
CONF_MIN_SEVERITY: Final = "min_severity"
CONF_CUSTOM_REDACTIONS: Final = "custom_redactions"
CONF_CUSTOM_REDACTION_REGEXES: Final = "custom_redaction_regexes"
CONF_STRICT_ENTROPY_GUARD: Final = "strict_entropy_guard"

# Analytics & Security Analysis
CONF_ANALYTICS_ENABLED: Final = "analytics_enabled"
CONF_ANALYTICS_COOLDOWN_DAYS: Final = "analytics_cooldown_days"
DEFAULT_ANALYTICS_COOLDOWN_DAYS: Final = 14
ANALYTICS_COOLDOWN_OPTIONS: Final[tuple[int, ...]] = (7, 14, 30)
ANALYTICS_DISCUSSION_CATEGORY: Final = "Analytics"

CONF_SECURITY_SCAN_ENABLED: Final = "security_scan_enabled"
CONF_SECURITY_SCAN_INTERVAL_HOURS: Final = "security_scan_interval_hours"
CONF_SECURITY_INCLUDE_MAINTENANCE: Final = "security_include_maintenance_findings"
DEFAULT_SECURITY_SCAN_ENABLED: Final = True
DEFAULT_SECURITY_SCAN_INTERVAL_HOURS: Final = 24
DEFAULT_SECURITY_INCLUDE_MAINTENANCE: Final = False
OSV_QUERYBATCH_URL: Final = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL_TEMPLATE: Final = "https://api.osv.dev/v1/vulns/{vuln_id}"

# Target submission modes
MODE_AUTO: Final = "auto"
MODE_APPROVAL: Final = "approval"
MODE_DRY_RUN: Final = "dry_run"

# Pending draft & issue alert channels
DRAFT_ALERT_REPAIR: Final = "repair"
DRAFT_ALERT_NOTIFICATION: Final = "notification"
DRAFT_ACTION_URL_PATH: Final = "/api/ha_sentinel/draft_action"
NOTIFICATION_ID_PREFIX: Final = "ha_sentinel_draft_"
ISSUE_CREATED_NOTIFICATION_PREFIX: Final = "ha_sentinel_created_"
ISSUE_RESOLVED_NOTIFICATION_PREFIX: Final = "ha_sentinel_resolved_"
MOBILE_ACTION_APPROVE_PREFIX: Final = "HA_SENTINEL_APPROVE_"
MOBILE_ACTION_DISMISS_PREFIX: Final = "HA_SENTINEL_DISMISS_"

# Target kinds
TARGET_INTEGRATION: Final = "integration"
TARGET_ADDON: Final = "addon"

# Severities
SEVERITY_WARNING: Final = "WARNING"
SEVERITY_ERROR: Final = "ERROR"
SEVERITY_CRITICAL: Final = "CRITICAL"

SEVERITY_LEVELS: Final[dict[str, int]] = {
    SEVERITY_WARNING: logging.WARNING,
    SEVERITY_ERROR: logging.ERROR,
    SEVERITY_CRITICAL: logging.CRITICAL,
}

# Deduplication, filters, and rate limits
CONF_MIN_OCCURRENCES_ERROR: Final = "min_occurrences_error"
CONF_MIN_OCCURRENCES_WARNING: Final = "min_occurrences_warning"
CONF_OCCURRENCE_WINDOW_MINUTES: Final = "occurrence_window_minutes"
CONF_COOLDOWN_HOURS: Final = "cooldown_hours"
CONF_MAX_ISSUES_PER_HOUR: Final = "max_issues_per_hour"
CONF_MAX_ISSUES_PER_REPO_DAY: Final = "max_issues_per_repo_day"
CONF_SKIP_OUTDATED: Final = "skip_outdated"
CONF_ALLOW_DEV_EDGE: Final = "allow_dev_edge"
CONF_COMMENT_ON_NEWER_VERSION: Final = "comment_on_newer_version"
CONF_FUZZY_THRESHOLD: Final = "fuzzy_similarity_threshold"
CONF_ADDON_POLL_MINUTES: Final = "addon_poll_minutes"
CONF_INCLUDE_CORE_ADDONS: Final = "include_core_addons"

CONF_IGNORE_NETWORK_ERRORS: Final = "ignore_network_errors"
CONF_IGNORE_AUTH_ERRORS: Final = "ignore_auth_errors"
CONF_IGNORE_RATE_LIMIT_ERRORS: Final = "ignore_rate_limit_errors"
CONF_IGNORE_LIFECYCLE_ERRORS: Final = "ignore_lifecycle_errors"
CONF_CUSTOM_IGNORE_PATTERNS: Final = "custom_ignore_patterns"

CONF_TARGET_OVERRIDES: Final = "target_overrides"

DEFAULT_DRY_RUN: Final = False
DEFAULT_REQUIRE_APPROVAL: Final = False
DEFAULT_NOTIFY_ISSUE_CREATED: Final = True
DEFAULT_NOTIFY_ISSUE_RESOLVED: Final = False
DEFAULT_DIAGNOSTIC_REPORTING: Final = True
DEFAULT_DRAFT_NOTIFICATION_MODE: Final = DRAFT_ALERT_REPAIR
DEFAULT_DRAFT_NOTIFY_SERVICE: Final = ""
DEFAULT_MIN_SEVERITY: Final = SEVERITY_ERROR
DEFAULT_MIN_OCCURRENCES_ERROR: Final = 1
DEFAULT_MIN_OCCURRENCES_WARNING: Final = 3
DEFAULT_MIN_OCCURRENCES_DEPRECATION: Final = 1
DEFAULT_OCCURRENCE_WINDOW_MINUTES: Final = 15
DEFAULT_COOLDOWN_HOURS: Final = 24
DEFAULT_MAX_ISSUES_PER_HOUR: Final = 5
DEFAULT_MAX_ISSUES_PER_DAY: Final = 15
DEFAULT_MAX_ISSUES_PER_REPO_DAY: Final = 2
DEFAULT_MAX_ISSUES_PER_MONOREPO_DAY: Final = 8
MIN_SUBMISSION_INTERVAL_SECONDS: Final = 30
FLOOD_BREAKER_MAX_UNIQUE: Final = 5
FLOOD_BREAKER_WINDOW_MINUTES: Final = 10
FLOOD_BREAKER_PAUSE_MINUTES: Final = 60
MAX_RETRY_QUEUE_SIZE: Final = 50
MAX_RETRY_ATTEMPTS: Final = 6
DEFAULT_SKIP_OUTDATED: Final = True
DEFAULT_ALLOW_DEV_EDGE: Final = True
DEFAULT_COMMENT_ON_NEWER_VERSION: Final = True
DEFAULT_FUZZY_THRESHOLD: Final = 0.65
DEFAULT_ADDON_POLL_MINUTES: Final = 10
DEFAULT_INCLUDE_CORE_ADDONS: Final = False
DEFAULT_STRICT_ENTROPY_GUARD: Final = True

DEFAULT_IGNORE_NETWORK_ERRORS: Final = True
DEFAULT_IGNORE_AUTH_ERRORS: Final = True
DEFAULT_IGNORE_RATE_LIMIT_ERRORS: Final = True
DEFAULT_IGNORE_LIFECYCLE_ERRORS: Final = True

FINGERPRINT_PREFIX: Final = "ha-sentinel:fingerprint="
INSTANCE_ID_PREFIX: Final = "ha-sentinel:instance="
ANALYTICS_MARKER_PREFIX: Final = "ha-sentinel:analytics"
MAX_LOG_QUEUE_SIZE: Final = 250
MAX_TRACEBACK_LINES: Final = 60
MAX_LOG_CHARS: Final = 8000
MAX_DRAFTS_STORED: Final = 50
MAX_SEEN_ADDON_LINES: Final = 400
GITHUB_API_BASE: Final = "https://api.github.com"
GITHUB_GRAPHQL_URL: Final = "https://api.github.com/graphql"
GITHUB_WEB_BASE: Final = "https://github.com"
CONF_SHARE_GITHUB_API: Final = "share_github_api"
DEFAULT_SHARE_GITHUB_API: Final = True
SENTINEL_GITHUB_PROVIDER_KEY: Final = f"{DOMAIN}_github_provider"
GITHUB_PROXY_API_PATH: Final = "/api/ha_sentinel/github_proxy"

# Opt-in centralized AGY Scrum bridge, GitHub webhook hub & Projects v2 sync
CONF_AGY_SCRUM_ENABLED: Final = "agy_scrum_enabled"
CONF_AGY_SCRUM_AUTO_PLAN: Final = "agy_scrum_auto_plan"
CONF_GITHUB_WEBHOOK_ENABLED: Final = "github_webhook_enabled"
CONF_GITHUB_PROJECT_ENABLED: Final = "github_project_enabled"
CONF_GITHUB_PROJECT_OWNER: Final = "github_project_owner"
CONF_GITHUB_PROJECT_NUMBER: Final = "github_project_number"
CONF_HERMES_NOTIFY_ONLY_WHEN_SCRUM: Final = "hermes_notify_only_when_scrum"

DEFAULT_AGY_SCRUM_ENABLED: Final = False
DEFAULT_AGY_SCRUM_AUTO_PLAN: Final = False
DEFAULT_GITHUB_WEBHOOK_ENABLED: Final = False
DEFAULT_GITHUB_PROJECT_ENABLED: Final = False
DEFAULT_HERMES_NOTIFY_ONLY_WHEN_SCRUM: Final = True

SERVICE_SCAN_NOW: Final = "scan_now"
SERVICE_TEST_REDACTION: Final = "test_redaction"
SERVICE_PREVIEW_DRAFT: Final = "preview_draft"
SERVICE_APPROVE_DRAFT: Final = "approve_draft"
SERVICE_DISMISS_DRAFT: Final = "dismiss_draft"
SERVICE_CLEAR_COOLDOWNS: Final = "clear_cooldowns"
SERVICE_RUN_SECURITY_SCAN: Final = "run_security_scan"
SERVICE_REPORT_ANALYTICS: Final = "report_analytics"
SERVICE_BACKUP_CONFIG: Final = "backup_config"
SERVICE_PULL_CONFIG: Final = "pull_config"
SERVICE_EXECUTE_WITH_RETRY: Final = "execute_with_retry"
SERVICE_FLUSH_RETRY_OUTBOX: Final = "flush_retry_outbox"
SERVICE_EVALUATE_UPDATES: Final = "evaluate_updates"
SERVICE_RUN_UPDATE_NOW: Final = "run_update_now"
SERVICE_APPROVE_UPDATE: Final = "approve_update"
SERVICE_DEFER_UPDATE: Final = "defer_update"
SERVICE_UNQUARANTINE_UPDATE: Final = "unquarantine_update"
SERVICE_SET_UPDATE_POLICY: Final = "set_update_policy"
SERVICE_OFFLOAD_BACKUPS_NOW: Final = "offload_backups_now"
SERVICE_REFRESH_DEP_PRS: Final = "refresh_dependency_prs"

# Opt-in GitHub Dependency PR Update Entities
DEP_PR_MANAGED_SOURCE: Final = "ha_sentinel_dependency_pr"
CONF_DEP_PRS_ENABLED: Final = "dependency_prs_enabled"
CONF_DEP_PRS_REPOS: Final = "dependency_prs_repos"
CONF_DEP_PRS_POLL_HOURS: Final = "dependency_prs_poll_hours"
CONF_DEP_PRS_MERGE_METHOD: Final = "dependency_prs_merge_method"
DEFAULT_DEP_PRS_ENABLED: Final = False
DEFAULT_DEP_PRS_POLL_HOURS: Final = 24
DEFAULT_DEP_PRS_MERGE_METHOD: Final = "squash"
DEP_PRS_MERGE_METHODS: Final[tuple[str, ...]] = ("squash", "merge", "rebase")

# Autonomous Update Manager (opt-in) & Rclone Backup Synergy (opt-in)
UPDATE_ACTION_URL_PATH: Final = "/api/ha_sentinel/update_action"
UPDATE_MOBILE_APPROVE_PREFIX: Final = "HA_SENTINEL_UPD_APPROVE_"
UPDATE_MOBILE_DEFER_PREFIX: Final = "HA_SENTINEL_UPD_DEFER_"
UPDATE_MOBILE_SKIP_PREFIX: Final = "HA_SENTINEL_UPD_SKIP_"

CONF_UPDATE_MANAGER_ENABLED: Final = "update_manager_enabled"
CONF_UPDATE_MANAGER_PRESET: Final = "update_manager_preset"
CONF_UPDATE_MANAGER_DRY_RUN: Final = "update_manager_dry_run"
CONF_UPDATE_MANAGER_PAUSED: Final = "update_manager_paused"
CONF_UPDATE_NOTIFY_SERVICES: Final = "update_notify_services"
CONF_UPDATE_NOTIFY_VERBOSITY: Final = "update_notify_verbosity"
CONF_UPDATE_NIGHTLY_START: Final = "update_nightly_start"
CONF_UPDATE_NIGHTLY_END: Final = "update_nightly_end"
CONF_UPDATE_WEEKEND_DAYS: Final = "update_weekend_days"
CONF_UPDATE_WEEKEND_START: Final = "update_weekend_start"
CONF_UPDATE_WEEKEND_END: Final = "update_weekend_end"
CONF_UPDATE_SOAK_PATCH_HOURS: Final = "update_soak_patch_hours"
CONF_UPDATE_SOAK_MINOR_HOURS: Final = "update_soak_minor_hours"
CONF_UPDATE_SOAK_MAJOR_HOURS: Final = "update_soak_major_hours"
CONF_UPDATE_PRESENCE_GUARD_ENTITY: Final = "update_presence_guard_entity"
CONF_UPDATE_PRESENCE_GUARD_BLOCK_STATES: Final = "update_presence_guard_block_states"
CONF_UPDATE_AUTO_RESTART: Final = "update_auto_restart"
CONF_UPDATE_CATEGORY_POLICIES: Final = "update_category_policies"
CONF_UPDATE_ENTITY_OVERRIDES: Final = "update_entity_overrides"
CONF_UPDATE_MAX_RETRIES: Final = "update_max_retries"
CONF_UPDATE_RETRY_DELAYS: Final = "update_retry_delays"

DEFAULT_UPDATE_MANAGER_PRESET: Final = "smart_autonomous"
DEFAULT_UPDATE_NOTIFY_VERBOSITY: Final = "balanced"

CONF_RCLONE_OFFLOAD_ENABLED: Final = "rclone_offload_enabled"
CONF_RCLONE_CONFIG_ENTRY_ID: Final = "rclone_config_entry_id"
CONF_RCLONE_REMOTE_SUBPATH: Final = "rclone_remote_subpath"
CONF_RCLONE_OFFLOAD_MODE: Final = "rclone_offload_mode"
CONF_RCLONE_LOCAL_KEEP_COUNT: Final = "rclone_local_keep_count"
CONF_RCLONE_REMOTE_RETENTION_DAYS: Final = "rclone_remote_retention_days"
CONF_RCLONE_MIRROR_HA_CONFIG: Final = "rclone_mirror_ha_config"
CONF_RCLONE_PRE_UPDATE_HA_BACKUP: Final = "rclone_pre_update_ha_backup"

DEFAULT_RCLONE_REMOTE_SUBPATH: Final = "/backups/integrations"
DEFAULT_RCLONE_OFFLOAD_MODE: Final = "smart_offload"
DEFAULT_RCLONE_LOCAL_KEEP_COUNT: Final = 2
DEFAULT_RCLONE_REMOTE_RETENTION_DAYS: Final = 90

# Hermes pre-triage webhook (env/config-gated; zero hardcoded URLs or chat IDs)
CONF_HERMES_PRETRIAGE_ENABLED: Final = "hermes_pretriage_enabled"
CONF_HERMES_WEBHOOK_URL: Final = "hermes_webhook_url"
CONF_HERMES_WEBHOOK_TOKEN: Final = "hermes_webhook_token"
CONF_HERMES_TOPIC_IDS: Final = "hermes_topic_ids"

# Config Backup & Auto-Sync (GitHub Git Data API)
DATA_BACKUP_AGENT_LISTENERS: Final = f"{DOMAIN}_backup_agent_listeners"
CONF_BACKUP_REPO: Final = "backup_repo"
CONF_BACKUP_BRANCH: Final = "backup_branch"
CONF_BACKUP_AUTH_SOURCE: Final = "backup_auth_source"
CONF_BACKUP_PRIVATE_REPO: Final = "backup_private_repo"
CONF_BACKUP_USE_GITIGNORE: Final = "backup_use_gitignore"
CONF_BACKUP_INCLUDE_PATTERNS: Final = "backup_include_patterns"
CONF_BACKUP_EXCLUDE_PATTERNS: Final = "backup_exclude_patterns"
CONF_BACKUP_SECRET_ACTION: Final = "backup_secret_action"
CONF_BACKUP_PULL_MODE: Final = "backup_pull_mode"
CONF_BACKUP_AUTO_PUSH: Final = "backup_auto_push"
CONF_BACKUP_AUTO_RELOAD: Final = "backup_auto_reload"
CONF_BACKUP_PULL_EXCLUDE_PATTERNS: Final = "backup_pull_exclude_patterns"

DEFAULT_BACKUP_BRANCH: Final = "main"
DEFAULT_BACKUP_USE_GITIGNORE: Final = True
DEFAULT_BACKUP_SECRET_ACTION: Final = "block"
DEFAULT_BACKUP_PULL_MODE: Final = "approval"
DEFAULT_BACKUP_AUTO_PUSH: Final = False
DEFAULT_BACKUP_AUTO_RELOAD: Final = True

# GitHub Webhook SSoT (Direct + Fan-Out / Relay Slave) & Add-on Proxy Token
WEBHOOK_EVENT_NAME: Final = "faserf_update_webhook"
SECURITY_ALERT_BUS_EVENT: Final = "ha_sentinel_security_alert"
SENTINEL_WEBHOOK_MANAGER_KEY: Final = f"{DOMAIN}_webhook_manager"
CONF_GITHUB_WEBHOOK_MODE: Final = "github_webhook_mode"
CONF_GITHUB_WEBHOOK_ID: Final = "github_webhook_id"
CONF_GITHUB_WEBHOOK_SECRET: Final = "github_webhook_secret"
CONF_GITHUB_WEBHOOK_ONLY: Final = "github_webhook_only"
CONF_GITHUB_WEBHOOK_FANOUT_TARGETS: Final = "github_webhook_fanout_targets"
CONF_GITHUB_WEBHOOK_SAFETY_POLL_HOURS: Final = "github_webhook_safety_poll_hours"
CONF_GITHUB_WEBHOOK_STALE_HOURS: Final = "github_webhook_stale_hours"
CONF_GITHUB_WEBHOOK_RELAY_SOURCE: Final = "github_webhook_relay_source"
CONF_GITHUB_PROXY_TOKEN: Final = "github_proxy_token"

# GitGuardian Unified Security Ingestion (Webhook + Optional API Poll)
CONF_GITGUARDIAN_WEBHOOK_SECRET: Final = "gitguardian_webhook_secret"
CONF_GITGUARDIAN_API_KEY: Final = "gitguardian_api_key"
CONF_GITGUARDIAN_POLL_ENABLED: Final = "gitguardian_poll_enabled"
CONF_GITGUARDIAN_POLL_MINUTES: Final = "gitguardian_poll_minutes"
DEFAULT_GITGUARDIAN_POLL_ENABLED: Final = True
DEFAULT_GITGUARDIAN_POLL_MINUTES: Final = 30

DEFAULT_GITHUB_WEBHOOK_MODE: Final = "disabled"
DEFAULT_GITHUB_WEBHOOK_ONLY: Final = False
DEFAULT_GITHUB_WEBHOOK_SAFETY_POLL_HOURS: Final = 24
DEFAULT_GITHUB_WEBHOOK_STALE_HOURS: Final = 48
