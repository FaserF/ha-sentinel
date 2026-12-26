import { LitElement, css, html } from "lit";
import { customElement, property, state } from "lit/decorators.js";
import type { HassLike } from "../../types";

@customElement("ha-sentinel-summary-card")
export class HaSentinelSummaryCard extends LitElement {
  @property({ attribute: false }) public hass?: HassLike;
  @state() private _config: Record<string, unknown> = {};
  @state() private _scanning = false;
  @state() private _error = "";

  static styles = css`
    ha-card { padding: 16px; display: block; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .title { font-weight: 600; font-size: 1.05rem; }
    .metrics { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0; }
    .metric { background: var(--secondary-background-color); border-radius: 8px; padding: 8px; text-align: center; }
    .val { font-size: 1.15rem; font-weight: 700; color: var(--primary-color); font-variant-numeric: tabular-nums; }
    .lbl { font-size: 0.72rem; color: var(--secondary-text-color); }
    .err { font-size: 0.78rem; color: var(--error-color, #dc2626); margin: 0 0 8px; }
    .actions { display: flex; gap: 8px; justify-content: flex-end; }
    button { border: none; border-radius: 8px; padding: 6px 12px; cursor: pointer; font: inherit; background: var(--primary-color); color: var(--text-primary-color, var(--card-background-color)); transition: opacity 150ms ease; }
    button:hover:not(:disabled) { opacity: 0.9; }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    a { text-decoration: none; color: var(--primary-color); font-weight: 500; align-self: center; font-size: 0.85rem; border-radius: 4px; }
    button:focus-visible, a:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 2px; }
    @media (prefers-reduced-motion: reduce) { button { transition: none; } }
  `;

  public setConfig(config: Record<string, unknown>): void {
    this._config = config ?? {};
  }

  private _findEntity(...suffixes: string[]): number {
    const states = this.hass?.states ?? {};
    for (const suffix of suffixes) {
      const key = Object.keys(states).find(
        (id) => id.startsWith("sensor.") && id.includes("ha_sentinel") && id.endsWith(suffix)
      );
      if (key) {
        const val = Number(states[key]?.state);
        return Number.isFinite(val) ? val : 0;
      }
    }
    return 0;
  }

  private async _scan(): Promise<void> {
    if (!this.hass || this._scanning) return;
    this._scanning = true;
    this._error = "";
    try {
      await this.hass.callWS({ type: "ha_sentinel/scan_now" });
    } catch (err) {
      this._error = err instanceof Error ? err.message : "Scan failed.";
    } finally {
      this._scanning = false;
    }
  }

  protected render() {
    const monitored = this._findEntity("_monitored_targets");
    const pending = this._findEntity("_pending_issue_drafts", "_pending_drafts");
    const submitted = this._findEntity("_issues_created", "_issues_submitted");
    const suppressed = this._findEntity("_suppressed_events");
    const title = (this._config.title as string) || "HA Sentinel";
    return html`
      <ha-card>
        <div class="row">
          <span class="title">${title}</span>
          <a href="/ha-sentinel">Triage &amp; Issues</a>
        </div>
        <div class="metrics">
          <div class="metric"><div class="val">${monitored}</div><div class="lbl">Monitored</div></div>
          <div class="metric"><div class="val">${pending}</div><div class="lbl">Drafts</div></div>
          <div class="metric"><div class="val">${submitted}</div><div class="lbl">Issues</div></div>
          <div class="metric"><div class="val">${suppressed}</div><div class="lbl">Suppressed</div></div>
        </div>
        ${this._error ? html`<div class="err" role="alert">${this._error}</div>` : ""}
        <div class="actions">
          <button type="button" ?disabled=${this._scanning || !this.hass} @click=${() => void this._scan()}>
            ${this._scanning ? "Scanning..." : "Scan Now"}
          </button>
        </div>
      </ha-card>
    `;
  }
}

@customElement("ha-sentinel-badge")
export class HaSentinelBadge extends LitElement {
  @property({ attribute: false }) public hass?: HassLike;

  static styles = css`
    a { display: inline-flex; align-items: center; gap: 6px; padding: 4px 10px; border-radius: 999px; background: var(--warn, var(--warning-color, #d97706)); color: var(--ha-sentinel-badge-ink, #111827); font-size: 0.8rem; font-weight: 600; text-decoration: none; font-variant-numeric: tabular-nums; }
    a:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 2px; }
  `;

  protected render() {
    const states = this.hass?.states ?? {};
    const key = Object.keys(states).find(
      (id) =>
        id.startsWith("sensor.") &&
        id.includes("ha_sentinel") &&
        (id.endsWith("_pending_issue_drafts") || id.endsWith("_pending_drafts"))
    );
    const count = key ? Number(states[key]?.state) : 0;
    if (!Number.isFinite(count) || count <= 0) return html``;
    return html`<a href="/ha-sentinel">${count} Issue Draft${count === 1 ? "" : "s"}</a>`;
  }
}

if (typeof window !== "undefined") {
  (window as unknown as { customCards?: unknown[] }).customCards ??= [];
  (window as unknown as { customCards: unknown[] }).customCards.push({
  type: "ha-sentinel-summary-card",
  name: "HA Sentinel Summary",
    description: "Compact triage summary and one-click scan for HA Sentinel"
  });
}
