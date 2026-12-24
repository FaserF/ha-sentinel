# Privacy, Data Collection & 4-Layer Redaction

HA Sentinel is built privacy-first. No error report, diagnostic snippet, or analytics counter ever leaves your Home Assistant instance unless you explicitly opt in.

## 1. What Data Is Collected

### Automated Error & Diagnostic Reporting (Opt-In)

- **Log excerpt & sanitized traceback** for the opted-in integration or Supervisor add-on.
- **Environment versions:** Home Assistant Core version, installation type (OS / Container / Supervised / Core), Python version, and the integration/add-on version.
- **Optional Diagnostic Context (configurable per repo):** Non-secret device model, firmware/software version, or setup mode (e.g. `ubus`, `SSH`, `Home Assistant Add-on`) when diagnostic reporting is enabled.
- **Persistent Sentinel Instance ID:** A short, deterministic, hashed identifier (e.g. `ha-4f9a-c21e`) derived via SHA-256 from Home Assistant's core instance UUID. Your raw Home Assistant UUID is never transmitted.

### Automated Anonymous Data Analytics (Separate Opt-In)

- **Main entities count:** Number of active primary entities configured for the opted-in integration.
- **Analytics opt-in flag:** `true`.
- **Auto-issue opt-in flag:** `true` or `false`.
- **Optional integration-specific counters:** Safe primitive numeric/boolean counters contributed via the integration's analytics hook (keys containing `token`, `secret`, `pass`, `key`, `email`, `host`, `ip`, or `url` are dropped automatically).
- **Reporting transport & cooldown:** Posted strictly to a dedicated GitHub Discussion in `FaserF/ha-sentinel` (one in-place updated comment per `<instance_id>`) once on opt-in and then at most once every `14` days (configurable: `7`, `14`, or `30` days).

## 2. How the 4-Layer Redaction Pipeline Works

Before any GitHub issue or comment is submitted, every character passes through four sequential layers:

1. **Layer 1 — Dynamic Secret Harvester:** Automatically harvests literal secrets (tokens, passwords, API keys, webhooks, coordinates, emails, private hostnames) from Home Assistant Config Entries, `secrets.yaml`, and Supervisor add-on options and masks every occurrence (including URL-encoded and Base64 variants). Loopback hosts (`127.0.0.1`, `localhost`, `0.0.0.0`, `::1`), non-sensitive schema/metadata keys (`user_id`, `server_type`, `*_type`, `*_mode`, `*_format`), and low-entropy slug `key` identifiers are skipped to prevent false positives. Short harvested literals also avoid matching inside Home Assistant entity IDs (e.g. `person.<name>`) or YAML mapping keys.
2. **Layer 2 — Built-In Regex Scrubbers:** Masks Bearer/JWT/GitHub/AWS/Telegram tokens, PEM private keys, key-value secret assignments, URL credentials, IPv4/IPv6 addresses, MAC addresses, `.local` / `.lan` / Tailnet hostnames, emails, phone numbers, IBANs, UUIDs, GPS coordinates, and OS user paths.
3. **Layer 3 — Custom User Rules:** Applies any extra literal words/domains or regular expressions configured in HA Sentinel Options.
4. **Layer 4 — Fail-Closed Pre-Flight Leak Guard:** Re-scans the final rendered title and Markdown body immediately before GitHub submission (and sanitized config backups before pushing). If any secret, private IP, personal domain, or suspicious high-entropy token survives, submission is **aborted immediately** and an interactive Home Assistant Repair alert is created showing only the redacted rule/source label (e.g. `harvested_secret_survived:secrets.yaml:<key>`) — never the secret value. For the placeholder file `secrets.fake.yaml`, harvested placeholder collisions are ignored while real token/pattern/custom checks remain strictly enforced.

## 3. Important Disclaimer & Supported Integrations

> [!WARNING]
> **Residual Risk Notice:** Despite 4-layer redaction and a fail-closed Leak Guard, automated redaction errors can still occur and isolated sensitive data might remain unmasked (for example, unusual custom integration log formats or short free-text strings).

- **Officially Supported Integrations** (listed in [SUPPORTED_INTEGRATIONS.md](../SUPPORTED_INTEGRATIONS.md) and all `FaserF/*` integrations) are automatically tested against HA Sentinel's redaction and template validation suite.
- **Untested Third-Party Repositories** require an explicit confirmation checkbox acknowledging that HA Sentinel has not been tested against their error formats or naming conventions.
