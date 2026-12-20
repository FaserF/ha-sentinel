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
## 📖 Documentation & Guides

> Browse the interactive documentation UI at **[https://faserf.github.io/ha-sentinel/](https://faserf.github.io/ha-sentinel/)** — featuring full-text search, dark/light mode, configuration guides, and FAQ.

[🛡️ Security](https://faserf.github.io/ha-sentinel/security/) · [📄 Integration Discovery](https://faserf.github.io/ha-sentinel/integration_discovery/) · [📄 Privacy And Redaction](https://faserf.github.io/ha-sentinel/privacy_and_redaction/)
<!-- readme:docs-end -->

<!-- readme:custom-start -->
**HA Sentinel** is a Home Assistant 2026.12+ guardian integration providing **automated deduplicated issue & diagnostic reporting**, **4-layer fail-closed privacy redaction**, **anonymous opt-in GitHub Discussions analytics**, and **100% dynamic custom integration security & compatibility analysis** (OSV.dev + GitHub Advisory Database + release freshness + HA hygiene).

---

## Key Capabilities

- **Modular Operational Profiles** (`profiles/`)
  - **Automated Error & Diagnostic Reporting** (`automated_error_reporting`): Opt-in automated crash/error & redacted diagnostic reporting for supported integrations.
  - **Automated Anonymous Data Analytics** (`automated_data_analytics`): Periodic anonymous usage counters reported strictly via GitHub Discussions on a configurable cooldown (default: `14` days).
  - **Developer Mode** (`developer`): Integration & HA App developer mode supporting own repositories, `-dev`/`#edge` builds, and private repositories.
- **Persistent, Privacy-Safe Instance ID**
  - Deterministically derived (`ha-xxxx-xxxx`, e.g. `ha-4f9a-c21e`) via SHA-256 from Home Assistant's core instance UUID. Remains identical across HA Sentinel reinstalls without ever exposing your raw HA UUID.
- **GitHub OAuth Device Flow Default (Zero Relay, Zero Repo Secrets)**
  - Works out of the box for any public GitHub repository with native HA 2026.12 progress UX (`verification_uri` + `user_code`).
  - Supports **PAT** and **GitHub App (PEM)** as secondary auth methods for private repositories and developer setups, plus **multi-account routing** (mapping UI stays hidden when only 1 account is configured).
- **HACS-Style Remote Catalog, 100% Automatic `FaserF/*` Support & Opt-In Repairs**
  - Loads official catalogs (`catalog/integrations.json`, `catalog/addons.json`, `catalog/analytics.json`) via ETag caching with bundled fallback.
  - Any installed integration pointing to `github.com/FaserF/*` is automatically treated as officially supported—even brand-new repos before catalog inclusion.
  - Supports universal `SOURCE_INTEGRATION_DISCOVERY` ([docs/INTEGRATION_DISCOVERY.md](docs/INTEGRATION_DISCOVERY.md)) and automatic HA Repairs opt-in prompts with a mandatory 3-point **Untested-Repo Warning Gate** for unlisted 3rd-party repositories.
- **Smart Deduplication & Lifecycle Notifications**
  - **Exact match:** Never duplicates; posts `Encountered same issue on instance <instance_id>`.
  - **Similar match:** Never duplicates; posts a concise redacted comment with `<instance_id>`.
  - **Issue-Created Notification (opt-out):** HA notification with issue title and direct link whenever an issue is autonomously opened.
  - **Issue-Resolved Notification (per-repo opt-in):** Notifies you in HA once a tracked reported issue closes.
  - **Dual Options Architecture:** Global Options Flow + native HA 2026.12 per-repository `ConfigSubentryFlow`.
- **4-Layer Fail-Closed Privacy & Redaction Pipeline**
  - Dynamic secret harvester + built-in regex scrubbers + custom user rules + Layer 4 fail-closed Pre-Flight Leak Guard. Full details in [docs/PRIVACY_AND_REDACTION.md](docs/PRIVACY_AND_REDACTION.md).
- **100% Dynamic Custom Integration Security Analyzer (Zero Hardcoded CVEs)**
  - Queries **OSV.dev** (`querybatch`) for `manifest.json` Python dependencies, **GitHub Advisory Database (GHSA)** + Releases/Tags (outdated, archived, unmaintained repos), and **HA 2026.12** manifest hygiene checks on a configurable interval (default: 24h), exposed via sensors, `binary_sensor`, HA Repairs, and the embedded HA Sentinel sidebar panel.

---

## GitHub Authentication Setup

### 1. GitHub OAuth Device Flow (Default — Public Repositories)

HA Sentinel ships with a pre-configured public GitHub OAuth App Client ID (`Ov23liE95Rkax0xQLKIe`) using RFC 8628 Device Flow (no client secret, no central relay server).

- Select **GitHub OAuth Device Flow** during setup, open the displayed GitHub URL, and enter the one-time user code.
- **Want to use your own OAuth App?**
  1. Go to **GitHub -> Settings -> Developer settings -> OAuth Apps -> New OAuth App**.
  2. Set Homepage & Callback URL to your repository URL and check **Enable Device Flow**.
  3. Copy the public **Client ID** (do not generate a client secret) and enter it in HA Sentinel's Device Flow step.

### 2. Personal Access Token (PAT) & GitHub App (Private Repositories & Developers)

Private repositories are supported **only for repositories you own**:

- **Fine-grained PAT:** Grant `Issues: Read and write` and `Metadata: Read-only` on the repositories you own.
- **Classic PAT:** Grant `repo` scope (or `public_repo` for public repositories only).
- **GitHub App (PEM):** Configure App ID, Installation ID (auto-detected if omitted), and private key PEM for bot-attributed reporting.

---

## Supported Functions & Services

| Service | Description |
|---|---|
| `ha_sentinel.scan_now` | Refresh remote catalog, discovery, secrets, and poll Supervisor add-on logs. |
| `ha_sentinel.test_redaction` | Test the 4-layer redaction pipeline and Leak Guard on sample text (returns response). |
| `ha_sentinel.preview_draft` | Render a sanitized issue preview and duplicate check without posting (returns response). |
| `ha_sentinel.approve_draft` | Approve and publish a queued draft. |
| `ha_sentinel.dismiss_draft` | Dismiss a queued draft permanently. |
| `ha_sentinel.clear_cooldowns` | Clear local deduplication cooldowns. |
| `ha_sentinel.run_security_scan` | Run live OSV.dev, GHSA, release freshness, and HA 2026.12 hygiene analysis now. |
| `ha_sentinel.report_analytics` | Trigger anonymous GitHub Discussions analytics check-ins for opted-in integrations. |

---

## Onboarding Your Integration or Add-on

- See [SUPPORTED_INTEGRATIONS.md](SUPPORTED_INTEGRATIONS.md) for all officially validated repositories.
- Open a **Support Add** or **Analytics Add** issue using this repository's GitHub Issue Templates (must be opened by the repository owner).
- Read [docs/INTEGRATION_DISCOVERY.md](docs/INTEGRATION_DISCOVERY.md) for the zero-dependency `SOURCE_INTEGRATION_DISCOVERY` helper.

---

<!-- ha-marketplace:exclude-start -->
## Removal

1. Go to **Settings -> Devices & services -> HA Sentinel** -> 3-dot menu -> **Delete**.
2. Uninstall via Home Assistant Marketplace (fka HACS) or remove `<config>/custom_components/ha_sentinel/` and restart Home Assistant.

## Known Limitations & Data Updates

- Custom integration logs are captured live in memory after startup (with one-time recent core log backfill on HAOS).
- Add-on monitoring requires Home Assistant Supervisor.
- Remote catalogs, repository metadata, issue templates, and security scans use ETag/TTL caching to protect GitHub API quotas.

## Troubleshooting

- **Pending Drafts not posting:** Check if **Global Dry-Run** or `approval` mode is active (see **Settings -> System -> Repairs** or the **HA Sentinel** sidebar panel).
- **Leak Guard blocked a report:** Run `ha_sentinel.test_redaction` to inspect unmasked tokens and add custom redaction rules in Options if needed.
- **Untested 3rd-party repo will not enable:** Confirm the untested-repository warning checkbox inside the repository's Config Subentry or target options.
<!-- readme:custom-end -->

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
