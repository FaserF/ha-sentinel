<!-- readme:header-start -->
<!-- ha-marketplace:exclude-start -->
<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=03a9f4&height=200&section=header&text=HA%20Sentinel&fontSize=44&fontColor=ffffff&fontAlignY=40&desc=HA%20Sentinel%3A%20Home%20Assistant%20guardian%20for%20automated%20deduplicated%20issue%20%26%20diagnostic%20repo...&descAlignY=68&descSize=18" alt="HA Sentinel Banner" width="100%">
</p>
<!-- ha-marketplace:exclude-end -->

# HA Sentinel

<!-- ha-marketplace:exclude-start -->
[![CI](https://github.com/FaserF/ha-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/FaserF/ha-sentinel/actions/workflows/ci.yml)
[![Downloads (Current release)](https://img.shields.io/github/downloads/FaserF/ha-sentinel/latest/ha_sentinel.zip?label=Downloads%20(Current%20release)&style=flat-square)](https://github.com/FaserF/ha-sentinel/releases)
[![GitHub Release](https://img.shields.io/github/v/release/FaserF/ha-sentinel?style=flat-square)](https://github.com/FaserF/ha-sentinel/releases)
[![License](https://img.shields.io/github/license/FaserF/ha-sentinel.svg?style=flat-square)](LICENSE)
[![Home Assistant Marketplace (fka HACS)](https://img.shields.io/badge/HA-Marketplace-blue.svg?style=flat-square)](https://my.home-assistant.io/redirect/marketplace_repository/?repository=FaserF/ha-sentinel&category=integration)
[![Add to Home Assistant](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=ha_sentinel)
[![Documentation](https://img.shields.io/badge/docs-Astro_Starlight-blue.svg?style=flat-square)](https://faserf.github.io/ha-sentinel/)
<!-- ha-marketplace:exclude-end -->

HA Sentinel: Home Assistant guardian for automated deduplicated issue & diagnostic reporting, privacy-first redaction, opt-in GitHub analytics, and dynamic custom integration security analysis.

## 🧭 Quick Links

| | | | |
| :--- | :--- | :--- | :--- |
| [📖 Docs](https://faserf.github.io/ha-sentinel/) | [✨ Features](#-features) | [📦 Installation](#-installation) | [🐛 Issues](https://github.com/FaserF/ha-sentinel/issues) |
| [🏠 All HA Projects](https://fabiseitz.de/ha) | [🤝 Contributing](#-contributing) | [❤️ Support](#-support-this-project) | [📄 License](#-license) |
<!-- readme:header-end -->

<!-- readme:docs-start -->
## 📖 Website, Live Demo & Documentation

> Explore the website & interactive documentation at **[https://faserf.github.io/ha-sentinel/](https://faserf.github.io/ha-sentinel/)** — featuring full-text search, dark/light mode, configuration guides, and FAQ.

[🛡️ Security](https://faserf.github.io/ha-sentinel/security/) · [📄 Integration Discovery](https://faserf.github.io/ha-sentinel/integration_discovery/) · [📄 Privacy And Redaction](https://faserf.github.io/ha-sentinel/privacy_and_redaction/)
<!-- readme:docs-end -->

<!-- readme:auto-start -->

## 🏗️ Architecture Overview

HA Sentinel: Home Assistant guardian for automated deduplicated issue & diagnostic reporting, privacy-first redaction, opt-in GitHub analytics, and dynamic custom integration security analysis. (`v1.0.0`)

- **Type:** `ha-integration`
- **Repository:** `https://github.com/FaserF/ha-sentinel`
- **HA Domain:** `ha_sentinel` (`cloud_polling`)

## 📋 Prerequisites

- Home Assistant `2025.1.0+`
- HACS / Home Assistant Marketplace (recommended) or manual copy

## 🚀 Quickstart

1. Install via **Home Assistant Marketplace (fka HACS)** or copy `custom_components/ha_sentinel` into your HA `/config/custom_components/`.
2. Restart Home Assistant.
3. Go to **Settings → Devices & Services → Add Integration** and select **HA Sentinel**.

## ⚙️ Configuration

| Key | Scope | Type | Description |
| :--- | :--- | :--- | :--- |
| `auth_method` | `config:user` | `string/auto` | Primary Authentication Method |
| `auto_reporting` | `config:discovery_opt_in` | `string/auto` | Enable automated error & warning reporting to GitHub |
| `diagnostic_reporting` | `config:discovery_opt_in, config:bulk_opt_in, options:general, options:edit_target` | `string/auto` | Include redacted diagnostic metadata |
| `analytics_enabled` | `config:discovery_opt_in, config:bulk_opt_in, options:edit_target` | `string/auto` | Enable anonymous opt-in analytics reporting |
| `untested_repo_confirmed` | `config:discovery_opt_in, options:edit_target` | `string/auto` | I understand HA Sentinel has NOT been tested with this repository, uncontrolled edge cases may cause issue spamming, and integration-specific structures may prevent reliable masking/redaction. |
| `github_token` | `config:auth_pat, config:reauth_confirm, options:accounts, options:auth` | `string/auto` | GitHub Token |
| `app_id` | `config:auth_github_app` | `string/auto` | GitHub App ID |
| `installation_id` | `config:auth_github_app` | `string/auto` | Installation ID (Optional) |
| `private_key` | `config:auth_github_app, config:reauth_confirm` | `string/auto` | Private Key (PEM) |
| `oauth_client_id` | `config:auth_device_flow` | `string/auto` | GitHub OAuth Client ID |
| `fallback_auth_method` | `config:fallback_auth` | `string/auto` | Fallback Authentication |
| `fallback_token` | `config:fallback_auth, options:auth` | `string/auto` | Fallback PAT (if PAT selected) |
| `profiles` | `config:scope, options:profiles` | `string/auto` | Active Operational Profiles |
| `owner_filter_mode` | `config:scope, options:general` | `string/auto` | Repository Owner Filter |
| `owner_allowlist` | `config:scope, options:general` | `string/auto` | Custom Allowed Owners (comma-separated, e.g. FaserF) |
| `min_severity` | `config:scope, options:general, options:edit_target` | `string/auto` | Default Minimum Log Severity |
| `dry_run` | `config:scope, options:general` | `string/auto` | Enable Global Dry-Run Mode (preview drafts without posting) |
| `require_approval` | `config:scope, options:general` | `string/auto` | Require Manual Approval Before Creating Issues |
| `draft_notification_mode` | `config:scope, options:general` | `string/auto` | Pending Draft Approval Alert Type |
| `draft_notify_service` | `config:scope, options:general` | `string/auto` | Optional Push Notify Service (e.g. notify.mobile_app_phone) |
| `custom_redactions` | `config:scope, options:redaction` | `string/auto` | Extra Private Domains / Words to Redact (comma-separated) |
| `privacy_accepted` | `config:privacy` | `string/auto` | I understand and accept this data processing |
| `sentinel_issues_opt_in` | `config:privacy` | `string/auto` | Optional: Share redacted error & diagnostic reports via HA Sentinel |
| `sentinel_analytics_opt_in` | `config:privacy` | `string/auto` | Optional: Share anonymous usage counters via HA Sentinel |
| `enabled_targets` | `config:bulk_opt_in` | `string/auto` | Monitored Integrations |
| `backup_repo` | `options:config_backup` | `option` | Target GitHub Repository (owner/repo) |
| `backup_branch` | `options:config_backup` | `option` | Target Branch |
| `backup_auth_source` | `options:config_backup` | `option` | Backup Authentication Source |
| `backup_private_repo` | `options:config_backup` | `option` | Repository is private (requires repo scope) |
| `backup_use_gitignore` | `options:config_backup` | `option` | Respect /config/.gitignore allowlist/denylist |
| `backup_secret_action` | `options:config_backup` | `option` | Action when secret is detected |
| `backup_pull_mode` | `options:config_backup` | `option` | Remote config pull mode |
| `backup_auto_push` | `options:config_backup` | `option` | Auto-push local UI edits to GitHub (bidirectional; remote wins on conflict) |
| `backup_auto_reload` | `options:config_backup` | `option` | Auto-reload safe YAML domains after pull |
| `backup_include_patterns` | `options:config_backup` | `option` | Extra include patterns (one per line) |
| `backup_exclude_patterns` | `options:config_backup` | `option` | Extra exclude patterns (one per line) |
| `backup_pull_exclude_patterns` | `options:config_backup` | `option` | Extra pull exclude patterns (one per line) |
| `analytics_cooldown_days` | `options:analytics_security` | `option` | Anonymous GitHub analytics reporting cooldown |
| `security_scan_enabled` | `options:analytics_security` | `option` | Enable dynamic custom integration security analysis (OSV.dev & GHSA) |
| `security_scan_interval_hours` | `options:analytics_security` | `option` | Security scan interval (hours) |

## 🔌 Services & Endpoints

**Home Assistant Services:** `ha_sentinel.approve_draft`, `ha_sentinel.backup_config`, `ha_sentinel.clear_cooldowns`, `ha_sentinel.dismiss_draft`, `ha_sentinel.preview_draft`, `ha_sentinel.pull_config`, `ha_sentinel.report_analytics`, `ha_sentinel.run_security_scan`, `ha_sentinel.scan_now`, `ha_sentinel.test_redaction`

## 🔗 Automatic FaserF Ecosystem Connectors

| Connector | Protocol | Integration |
| :--- | :--- | :--- |
| **HA Sentinel** | `auto-discovery` | Automated issue diagnostics & redaction |

## 🛠️ Troubleshooting

- `cannot_connect`: Failed to connect. Please check host, network, or service availability.
- `device_flow_error`: Could not initiate or complete GitHub OAuth Device Flow.
- `invalid_app_auth`: GitHub App ID, Installation ID, or PEM private key could not be verified.
- `invalid_auth`: GitHub rejected the provided token.
- `invalid_url`: Invalid URL format.
- `no_results`: No matching results found. Please adjust your search.
- `privacy_required`: Please confirm the data processing notice to continue.
- `timeout`: Connection timed out. Please try again.
- `unknown`: Unexpected error occurred.
- `untested_repo_confirmation_required`: You must explicitly confirm the untested-repository risk warning before enabling automated reporting for an unlisted repository.

<!-- readme:auto-end -->

## 🛡️ Security Filtering & Interactive Repairs

- **Version-Aware Security Analysis:** Checks installed integration versions against GHSA `vulnerable_version_range` / `patched_versions` and resolves unpinned PyPI dependencies via `importlib.metadata` before querying OSV.dev. Maintenance items (`outdated` / `stale`) are excluded by default to avoid duplicating HACS/update entities (opt-in via `security_include_maintenance_findings`).
- **Consolidated Interactive Repairs:**
  - `security_advisory_summary`: Displays installed vs. patched versions, clickable advisory links, remediation hints, **Re-scan**, and persistent **Snooze**.
  - `opt_in_summary`: Multi-select per-integration opt-in with diagnostic and anonymous analytics toggles.
  - `pending_draft_approval`: Approve, dismiss once, or **Dismiss & learn ignore rule** (`dismiss_and_learn`).
  - `config_backup_leak_blocked`, `leak_guard_blocked`, and `config_pull_available`: Actionable flows with redacted rule/source labels, backup retry, or validated pull.
- **Smart Root-Cause Classification:** Prioritizes auth errors over network errors, classifies DB connection-pool exhaustion, local `pip` failures, and transient upstream feed glitches as local hints with tailored remediation tips.

<!-- readme:install-start -->
<!-- ha-marketplace:exclude-start -->
## 📦 Installation

### Home Assistant Marketplace (fka HACS) (Recommended)

1. Open **Home Assistant Marketplace** (or **HACS**) in Home Assistant.
2. Search for **ha-sentinel** (or add `https://github.com/FaserF/ha-sentinel` as a custom repository).
3. Download the integration and restart Home Assistant.
4. Add the integration via **Settings → Devices & Services → Add Integration** (`ha_sentinel`).

> 💡 **Browse all FaserF Home Assistant integrations & add-ons:** [https://fabiseitz.de/ha](https://fabiseitz.de/ha)

<!-- ha-marketplace:exclude-end -->
<!-- readme:install-end -->

<!-- readme:support-start -->
## ❤️ Support This Project

> I maintain this project in my **free time** — bug hunting, new features, and testing on real hardware. Every donation helps keep open-source projects independent and 100% free.

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor%20on-GitHub-%23EA4AAA?style=for-the-badge&logo=github-sponsors&logoColor=white)](https://github.com/sponsors/FaserF)&nbsp;&nbsp;
[![PayPal](https://img.shields.io/badge/Donate%20via-PayPal-%2300457C?style=for-the-badge&logo=paypal&logoColor=white)](https://paypal.me/FaserF)

</div>

More sponsorship options: [https://github.com/sponsors/FaserF](https://github.com/sponsors/FaserF)
<!-- readme:support-end -->

<!-- readme:footer-start -->
## 🤖 Autonomous Agent Commands

Interact with `faserf-hermes-agent[bot]` in issues and pull requests:

- `@faserf-hermes-agent review` — Request an on-demand automated code review.
- `@faserf-hermes-agent resolve` — Request autonomous investigation and bugfix PR generation.
- `@faserf-hermes-agent help` — Display supported commands and capabilities.

## 🤝 Contributing

Contributions, issues, and feature requests are welcome via the [issues page](https://github.com/FaserF/ha-sentinel/issues).

## 📄 License

Distributed under the [MIT License](LICENSE).
<!-- readme:footer-end -->
