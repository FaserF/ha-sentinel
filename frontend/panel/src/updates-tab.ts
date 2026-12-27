import { LitElement, css, html, nothing } from "lit";
import { customElement, property, state } from "lit/decorators.js";
import {
  haControlStyles,
  haUiPrimitiveStyles,
  haUiTokens,
  renderEmptyState,
  renderStatusPill,
} from "@faserf/ha-ui";
import type { HassLike } from "../../types";
import "./dependency-prs-section";

interface UpdateCandidateItem {
  entity_id: string;
  name: string;
  category: string;
  risk_tier: string;
  installed_version: string;
  latest_version: string;
  severity: string;
  is_security: boolean;
  supports_backup: boolean;
  supports_install: boolean;
  decision?: {
    action: string;
    window: string;
    window_open: boolean;
    soak_remaining_seconds: number;
    eligible_now: boolean;
    blocked_reason: string | null;
    quarantined: boolean;
  } | null;
}

interface UpdatesSnapshot {
  enabled: boolean;
  paused: boolean;
  dry_run: boolean;
  preset: string;
  presets: Record<string, { label: string; description: string }>;
  categories: Record<string, { label: string; risk_tier: string }>;
  nightly_active: boolean;
  weekend_active: boolean;
  next_window: string;
  presence_guard_active: boolean;
  presence_guard_entity: string | null;
  candidates: UpdateCandidateItem[];
  quarantined: Record<string, { version: string; reason: string; attempts: number }>;
  pending_restart_domains: string[];
  history: Array<{ entity_id: string; target_version: string; status: string; message: string; backup_used: string; finished_at: string }>;
  rclone: { available: boolean; enabled: boolean; mode: string; remote_subpath: string; stats: { total_uploaded?: number; last_sync_at?: string; last_error?: string | null } };
}

@customElement("ha-sentinel-updates-tab")
export class HaSentinelUpdatesTab extends LitElement {
  static styles = [
    haUiTokens,
    haUiPrimitiveStyles,
    haControlStyles,
    css`
      .upd-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 12px; }
      .upd-actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
      .upd-card { margin-bottom: 10px; }
      .upd-meta { font-size: 0.78rem; color: var(--muted); margin: 4px 0 8px; font-variant-numeric: tabular-nums; }
      .upd-row { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; flex-wrap: wrap; }
      select.upd-sel { background: var(--surface-2); color: inherit; border: 1px solid var(--ha-ui-glass-border); border-radius: 8px; padding: 4px 8px; font-size: 0.8rem; }
      .policy-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; margin-top: 8px; }
      .hist-line { display: flex; justify-content: space-between; font-size: 0.78rem; padding: 5px 0; border-bottom: 1px solid var(--ha-ui-glass-border); gap: 8px; }
      .hist-line:last-child { border-bottom: none; }
    `,
  ];

  @property({ attribute: false }) public hass?: HassLike;
  @state() private _snap?: UpdatesSnapshot;
  @state() private _busy = false;
  @state() private _error = "";
  @state() private _policyCat = "faserf_integration";
  @state() private _policySev = "minor";
  @state() private _policyAct = "auto_install";
  @state() private _policyWin = "nightly";

  connectedCallback(): void {
    super.connectedCallback();
    void this._load();
  }

  private async _load(): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      this._snap = await this.hass.callWS<UpdatesSnapshot>({ type: "ha_sentinel/updates_snapshot" });
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._busy = false;
    }
  }

  private async _call(msg: Record<string, unknown>, hasWrappedSnapshot = false): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      const res = await this.hass.callWS<any>(msg);
      this._snap = hasWrappedSnapshot ? res.snapshot : res;
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._busy = false;
    }
  }

  private _fmtSoak(sec: number): string {
    if (sec <= 0) return "ready";
    const h = Math.ceil(sec / 3600);
    return `${h}h soak`;
  }

  protected render() {
    if (!this._snap) {
      return html`<div class="ha-glass-card">${this._error ? this._error : "Loading update policies..."}</div>`;
    }
    const s = this._snap;
    const qEntries = Object.entries(s.quarantined || {});
    const presets = s.presets || {};
    const categories = s.categories || {};
    const candidates = s.candidates || [];
    const pendingRestarts = s.pending_restart_domains || [];
    const history = s.history || [];
    const rclone = s.rclone || { available: false, enabled: false, mode: "smart_offload", remote_subpath: "/backups/integrations", stats: {} };
    return html`
      <div class="ha-glass-card upd-card">
        <div class="upd-bar">
          <div>
            <strong>Autonomous Update Manager</strong>
            <div class="upd-meta">${s.next_window} · Guard: ${s.presence_guard_active ? `ACTIVE (${s.presence_guard_entity})` : "clear"}</div>
          </div>
          <div class="upd-actions">
            ${renderStatusPill(s.enabled ? (s.paused ? "Paused" : s.dry_run ? "Dry Run" : "Active") : "Disabled", s.enabled && !s.paused ? (s.dry_run ? "warn" : "pos") : "neutral")}
            <select class="upd-sel" .value=${s.preset} ?disabled=${this._busy} @change=${(e: Event) => this._call({ type: "ha_sentinel/updates_set_config", preset: (e.target as HTMLSelectElement).value })}>
              ${Object.entries(presets).map(([id, p]) => html`<option value=${id} ?selected=${s.preset === id}>${p.label}</option>`)}
            </select>
            <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_set_config", enabled: !s.enabled })}>${s.enabled ? "Disable" : "Enable"}</button>
            <button class="ha-btn" ?disabled=${this._busy || !s.enabled} @click=${() => this._call({ type: "ha_sentinel/updates_set_config", paused: !s.paused })}>${s.paused ? "Resume" : "Pause"}</button>
            <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_evaluate", execute: true }, true)}>Evaluate Now</button>
          </div>
        </div>
        <div class="upd-row">
          <span class="upd-meta">Rclone Backup Offload: ${rclone.available ? (rclone.enabled ? `${rclone.mode} → ${rclone.remote_subpath} (${rclone.stats?.total_uploaded ?? 0} uploaded)` : "available (off)") : "ha-rclone-backup not installed"}</span>
          ${rclone.available ? html`<button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_offload_backups" }, true)}>Sync Backups</button>` : nothing}
        </div>
      </div>

      ${pendingRestarts.length ? html`<div class="ha-glass-card upd-card"><strong>Pending batched restart:</strong> ${pendingRestarts.join(", ")}</div>` : nothing}

      ${candidates.length
        ? candidates.map(
            (c) => html`
              <div class="ha-glass-card upd-card">
                <div class="upd-row">
                  <div>
                    <strong>${c.name}</strong>
                    <div class="upd-meta">${c.entity_id} · ${c.installed_version || "?"} → ${c.latest_version || "?"} · ${c.category} · ${c.supports_backup ? "backup-capable" : "no-entity-backup"}</div>
                  </div>
                  <div class="upd-actions">
                    ${renderStatusPill(c.is_security ? "SECURITY" : c.severity.toUpperCase(), c.is_security ? "neg" : c.severity === "major" ? "warn" : "accent")}
                    ${c.decision ? renderStatusPill(c.decision.blocked_reason || c.decision.action, c.decision.eligible_now ? "pos" : "neutral") : nothing}
                  </div>
                </div>
                <div class="upd-actions">
                  <span class="upd-meta">${c.decision ? `${c.decision.window} · ${this._fmtSoak(c.decision.soak_remaining_seconds)}` : ""}</span>
                  ${c.supports_install ? html`<button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_approve", entity_id: c.entity_id }, true)}>Approve / Install</button>` : nothing}
                  <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_defer", entity_id: c.entity_id, hours: 24 })}>Defer 24h</button>
                  <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_skip", entity_id: c.entity_id, version: c.latest_version })}>Skip</button>
                </div>
              </div>
            `,
          )
        : renderEmptyState({ title: "Everything Up To Date", subtitle: "No pending update.* entities detected." })}

      <div class="ha-glass-card upd-card">
        <strong>Override Category Policy</strong>
        <div class="policy-grid">
          <select class="upd-sel" .value=${this._policyCat} @change=${(e: Event) => (this._policyCat = (e.target as HTMLSelectElement).value)}>
            ${Object.entries(categories).map(([id, c]) => html`<option value=${id}>${c.label}</option>`)}
          </select>
          <select class="upd-sel" .value=${this._policySev} @change=${(e: Event) => (this._policySev = (e.target as HTMLSelectElement).value)}>
            ${["security", "patch", "minor", "major", "prerelease", "unknown"].map((v) => html`<option value=${v}>${v}</option>`)}
          </select>
          <select class="upd-sel" .value=${this._policyAct} @change=${(e: Event) => (this._policyAct = (e.target as HTMLSelectElement).value)}>
            ${["auto_install", "notify_approve", "notify_only", "skip"].map((v) => html`<option value=${v}>${v}</option>`)}
          </select>
          <select class="upd-sel" .value=${this._policyWin} @change=${(e: Event) => (this._policyWin = (e.target as HTMLSelectElement).value)}>
            ${["immediate", "nightly", "weekend"].map((v) => html`<option value=${v}>${v}</option>`)}
          </select>
          <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_set_category_policy", category: this._policyCat, severity: this._policySev, action: this._policyAct, window: this._policyWin })}>Save Rule</button>
        </div>
      </div>

      ${qEntries.length
        ? html`<div class="ha-glass-card upd-card"><strong>Quarantined Versions</strong>${qEntries.map(
            ([eid, info]) => html`<div class="hist-line"><span>${eid} (${info.version}) — ${info.reason}</span><button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/updates_unquarantine", entity_id: eid })}>Unquarantine</button></div>`,
          )}</div>`
        : nothing}

      ${history.length
        ? html`<div class="ha-glass-card upd-card"><strong>Recent History</strong>${history.slice(0, 12).map(
            (h) => html`<div class="hist-line"><span>${h.entity_id} → ${h.target_version} (${h.backup_used})</span><span>${h.status}</span></div>`,
          )}</div>`
        : nothing}

      <ha-sentinel-dependency-prs-section .hass=${this.hass}></ha-sentinel-dependency-prs-section>
    `;
  }
}
