"""Data models for the HA Sentinel integration."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any


@dataclass
class GitHubAccount:
    """Configured GitHub credential account supporting multi-account routing."""

    account_id: str
    method: str  # device_flow | pat | github_app
    user: str = ""
    label: str = ""
    token: str = ""
    oauth_client_id: str = ""
    app_id: str = ""
    installation_id: str = ""
    private_key: str = ""

    def display_name(self) -> str:
        """Return safe human-readable account label without secrets."""
        if self.label:
            return self.label
        who = self.user or self.account_id
        return f"{self.method} ({who})"

    def to_dict(self) -> dict[str, Any]:
        """Serialize account for config entry storage."""
        return {
            "account_id": self.account_id,
            "method": self.method,
            "user": self.user,
            "label": self.label,
            "token": self.token,
            "oauth_client_id": self.oauth_client_id,
            "app_id": self.app_id,
            "installation_id": self.installation_id,
            "private_key": self.private_key,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GitHubAccount:
        """Deserialize account from stored config dict."""
        return cls(
            account_id=str(data.get("account_id") or "primary"),
            method=str(data.get("method") or "device_flow"),
            user=str(data.get("user") or ""),
            label=str(data.get("label") or ""),
            token=str(data.get("token") or ""),
            oauth_client_id=str(data.get("oauth_client_id") or ""),
            app_id=str(data.get("app_id") or ""),
            installation_id=str(data.get("installation_id") or ""),
            private_key=str(data.get("private_key") or ""),
        )


@dataclass
class TargetOverride:
    """Per-target user configuration overrides."""

    enabled: bool | None = None
    mode: str | None = None
    min_severity: str | None = None
    repo_override: str | None = None
    ignore_patterns: list[str] = field(default_factory=list)
    diagnostic_reporting: bool | None = None
    notify_issue_created: bool | None = None
    notify_issue_resolved: bool | None = None
    analytics_enabled: bool | None = None
    account_id: str | None = None
    untested_confirmed: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-safe dict."""
        return {
            "enabled": self.enabled,
            "mode": self.mode,
            "min_severity": self.min_severity,
            "repo_override": self.repo_override,
            "ignore_patterns": list(self.ignore_patterns),
            "diagnostic_reporting": self.diagnostic_reporting,
            "notify_issue_created": self.notify_issue_created,
            "notify_issue_resolved": self.notify_issue_resolved,
            "analytics_enabled": self.analytics_enabled,
            "account_id": self.account_id,
            "untested_confirmed": self.untested_confirmed,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> TargetOverride:
        """Deserialize from dict."""
        if not data:
            return cls()
        return cls(
            enabled=data.get("enabled"),
            mode=data.get("mode"),
            min_severity=data.get("min_severity"),
            repo_override=data.get("repo_override"),
            ignore_patterns=list(data.get("ignore_patterns") or []),
            diagnostic_reporting=data.get("diagnostic_reporting"),
            notify_issue_created=data.get("notify_issue_created"),
            notify_issue_resolved=data.get("notify_issue_resolved"),
            analytics_enabled=data.get("analytics_enabled"),
            account_id=data.get("account_id"),
            untested_confirmed=bool(data.get("untested_confirmed", False)),
        )


@dataclass
class TargetInfo:
    """Normalized metadata for a monitored integration or Supervisor add-on."""

    target_key: str
    kind: str  # "integration" | "addon"
    identifier: str  # domain or addon slug
    short_name: str  # domain or stripped addon slug (without repo hash)
    name: str
    version: str
    repo_owner: str | None
    repo_name: str | None
    repo_url: str | None
    channel: str = "stable"
    update_available: bool = False
    is_monorepo: bool = False
    is_core: bool = False
    owner_matched: bool = False
    is_faserf: bool = False
    is_official: bool = False
    untested_confirmed: bool = False
    enabled: bool = False
    mode: str = "approval"
    min_severity: str = "ERROR"
    latest_version: str | None = None
    diagnostic_reporting: bool = True
    notify_issue_created: bool = True
    notify_issue_resolved: bool = False
    analytics_supported: bool = False
    analytics_enabled: bool = False
    entry_issues_opt_in: bool | None = None
    entry_analytics_opt_in: bool | None = None
    account_id: str | None = None
    requirements: list[str] = field(default_factory=list)

    @property
    def full_repo(self) -> str | None:
        """Return owner/repo string if mapped."""
        if self.repo_owner and self.repo_name:
            return f"{self.repo_owner}/{self.repo_name}"
        return None


@dataclass
class LogEvent:
    """Captured error or warning event from HA Core logs or Supervisor add-ons."""

    target_key: str
    kind: str
    logger_name: str
    severity: str  # WARNING | ERROR | CRITICAL
    levelno: int
    message: str
    traceback: str = ""
    exception_type: str = ""
    location: str = ""
    timestamp: str = ""
    context_lines: list[str] = field(default_factory=list)
    origin: str = "backend"
    trace_id: str = ""


@dataclass
class RedactionResult:
    """Result of the multi-layer redaction pipeline."""

    text: str
    replacements_count: int = 0
    matched_categories: list[str] = field(default_factory=list)


@dataclass
class DuplicateMatch:
    """Result of GitHub duplicate & version-intelligence check."""

    action: str  # none | skip_open | comment_open | comment_exact | comment_similar | skip_closed | regression_new
    issue_number: int | None = None
    issue_url: str | None = None
    reason: str = ""
    similarity: float = 0.0
    comment_body: str = ""
    match_kind: str = "none"  # none | exact | similar


@dataclass
class RenderedIssue:
    """Rendered GitHub issue ready for Leak Guard and submission."""

    repo: str
    title: str
    body: str
    labels: list[str] = field(default_factory=list)
    template_used: str = "default"
    fingerprint: str = ""


@dataclass
class TrackedIssue:
    """Reported or commented issue tracked for issue-resolved notifications."""

    repo: str
    issue_number: int
    issue_url: str
    title: str
    target_key: str
    instance_id: str
    created_at: str
    resolved_notified: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize tracked issue."""
        return {
            "repo": self.repo,
            "issue_number": self.issue_number,
            "issue_url": self.issue_url,
            "title": self.title,
            "target_key": self.target_key,
            "instance_id": self.instance_id,
            "created_at": self.created_at,
            "resolved_notified": self.resolved_notified,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TrackedIssue:
        """Deserialize tracked issue."""
        return cls(
            repo=str(data["repo"]),
            issue_number=int(data["issue_number"]),
            issue_url=str(data.get("issue_url") or ""),
            title=str(data.get("title") or ""),
            target_key=str(data.get("target_key") or ""),
            instance_id=str(data.get("instance_id") or ""),
            created_at=str(data.get("created_at") or ""),
            resolved_notified=bool(data.get("resolved_notified", False)),
        )


@dataclass
class SecurityFinding:
    """Dynamic security or compatibility finding for an installed custom integration."""

    finding_id: str
    domain: str
    integration_name: str
    repo: str | None
    source: str  # osv | ghsa | release | hygiene
    severity: str  # critical | high | medium | low | info
    title: str
    summary: str
    advisory_url: str = ""
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding for sensors, WebSocket API, and diagnostics."""
        return {
            "finding_id": self.finding_id,
            "domain": self.domain,
            "integration_name": self.integration_name,
            "repo": self.repo,
            "source": self.source,
            "severity": self.severity,
            "title": self.title,
            "summary": self.summary,
            "advisory_url": self.advisory_url,
            "package": self.package,
            "installed_version": self.installed_version,
            "fixed_version": self.fixed_version,
            "recommendation": self.recommendation,
        }


@dataclass
class PendingDraft:
    """Pending or Dry-Run draft awaiting user review or preview."""

    draft_id: str
    target_key: str
    target_name: str
    kind: str
    repo: str
    title: str
    body: str
    labels: list[str]
    fingerprint: str
    severity: str
    version: str
    created_at: str
    occurrences: int
    template_used: str = "default"
    dry_run_only: bool = False
    action_token: str = field(default_factory=lambda: secrets.token_urlsafe(24))

    def to_dict(self) -> dict[str, Any]:
        """Serialize draft for persistent storage."""
        return {
            "draft_id": self.draft_id,
            "target_key": self.target_key,
            "target_name": self.target_name,
            "kind": self.kind,
            "repo": self.repo,
            "title": self.title,
            "body": self.body,
            "labels": list(self.labels),
            "fingerprint": self.fingerprint,
            "severity": self.severity,
            "version": self.version,
            "created_at": self.created_at,
            "occurrences": self.occurrences,
            "template_used": self.template_used,
            "dry_run_only": self.dry_run_only,
            "action_token": self.action_token,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PendingDraft:
        """Deserialize draft from persistent storage."""
        return cls(
            draft_id=str(data["draft_id"]),
            target_key=str(data["target_key"]),
            target_name=str(data.get("target_name", "")),
            kind=str(data.get("kind", "integration")),
            repo=str(data["repo"]),
            title=str(data["title"]),
            body=str(data["body"]),
            labels=list(data.get("labels") or []),
            fingerprint=str(data["fingerprint"]),
            severity=str(data.get("severity", "ERROR")),
            version=str(data.get("version", "")),
            created_at=str(data.get("created_at", "")),
            occurrences=int(data.get("occurrences", 1)),
            template_used=str(data.get("template_used", "default")),
            dry_run_only=bool(data.get("dry_run_only", False)),
            action_token=str(data.get("action_token") or secrets.token_urlsafe(24)),
        )


@dataclass
class QueuedSubmission:
    """Buffered GitHub issue or comment awaiting retry after network/rate-limit error."""

    queue_id: str
    kind: str  # "issue" | "comment"
    target_key: str
    repo: str
    fingerprint: str
    title: str
    body: str
    labels: list[str] = field(default_factory=list)
    issue_number: int | None = None
    created_at: str = ""
    next_retry_at: str = ""
    attempts: int = 0
    last_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize queued submission for persistent storage."""
        return {
            "queue_id": self.queue_id,
            "kind": self.kind,
            "target_key": self.target_key,
            "repo": self.repo,
            "fingerprint": self.fingerprint,
            "title": self.title,
            "body": self.body,
            "labels": list(self.labels),
            "issue_number": self.issue_number,
            "created_at": self.created_at,
            "next_retry_at": self.next_retry_at,
            "attempts": self.attempts,
            "last_error": self.last_error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> QueuedSubmission:
        """Deserialize queued submission from persistent storage."""
        return cls(
            queue_id=str(data["queue_id"]),
            kind=str(data.get("kind", "issue")),
            target_key=str(data.get("target_key", "")),
            repo=str(data["repo"]),
            fingerprint=str(data["fingerprint"]),
            title=str(data.get("title", "")),
            body=str(data.get("body", "")),
            labels=list(data.get("labels") or []),
            issue_number=(
                int(data["issue_number"])
                if data.get("issue_number") is not None
                else None
            ),
            created_at=str(data.get("created_at", "")),
            next_retry_at=str(data.get("next_retry_at", "")),
            attempts=int(data.get("attempts", 0)),
            last_error=str(data.get("last_error", "")),
        )


@dataclass
class ReporterStats:
    """Operational metrics exposed via diagnostic sensors & system health."""

    issues_created: int = 0
    comments_posted: int = 0
    duplicates_suppressed: int = 0
    outdated_suppressed: int = 0
    filtered_local: int = 0
    rate_limited_suppressed: int = 0
    leak_guard_blocks: int = 0
    retry_queue_size: int = 0
    api_circuit_open: bool = False
    last_issue_url: str | None = None
    last_scan_at: str | None = None
    last_error: str | None = None
    analytics_reports_sent: int = 0
    last_analytics_at: str | None = None
    security_findings_count: int = 0
    security_critical_count: int = 0
    last_security_scan_at: str | None = None
