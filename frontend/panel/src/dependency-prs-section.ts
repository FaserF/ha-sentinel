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

interface DependencyPRItem {
  repo: string;
  number: number;
  title: string;
  url: string;
  author: string;
  head_ref: string;
  ci_status: string;
  mergeable: boolean | null;
  mergeable_state: string;
  draft: boolean;
  can_merge: boolean;
  installed_version: string;
  latest_version: string;
}

interface DependencyPRSnapshot {
  enabled: boolean;
  repos: string[];
  poll_hours: number;
  merge_method: string;
  last_checked_at: string | null;
  last_error: string | null;
  prs: DependencyPRItem[];
}

@customElement("ha-sentinel-dependency-prs-section")
export class HaSentinelDependencyPrsSection extends LitElement {
  static styles = [
    haUiTokens,
    haUiPrimitiveStyles,
    haControlStyles,
    css`
      .dep-card { margin-top: 12px; }
      .dep-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-bottom: 10px; }
      .dep-actions { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
      .dep-meta { font-size: 0.78rem; color: var(--muted); font-variant-numeric: tabular-nums; }
      .dep-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 8px; margin-bottom: 10px; }
      textarea.dep-repos { width: 100%; min-height: 76px; box-sizing: border-box; background: var(--surface-2); color: inherit; border: 1px solid var(--ha-ui-glass-border); border-radius: 8px; padding: 6px 8px; font-size: 0.8rem; font-family: monospace; margin-bottom: 8px; }
      select.dep-sel, input.dep-inp { background: var(--surface-2); color: inherit; border: 1px solid var(--ha-ui-glass-border); border-radius: 8px; padding: 4px 8px; font-size: 0.8rem; }
      .pr-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; padding: 7px 0; border-bottom: 1px solid var(--ha-ui-glass-border); }
      .pr-row:last-child { border-bottom: none; }
      .pr-link { color: var(--accent-color, inherit); text-decoration: none; font-weight: 600; }
      .pr-link:hover { text-decoration: underline; }
      .dep-err { font-size: 0.78rem; color: var(--error-color, #e57373); margin-bottom: 8px; }
    `,
  ];

  @property({ attribute: false }) public hass?: HassLike;
  @state() private _snap?: DependencyPRSnapshot;
  @state() private _reposText = "";
  @state() private _pollHours = 24;
  @state() private _mergeMethod = "squash";
  @state() private _busy = false;
  @state() private _error = "";

  connectedCallback(): void {
    super.connectedCallback();
    void this._load();
  }

  private _applySnap(snap: DependencyPRSnapshot): void {
    this._snap = snap;
    this._reposText = (snap.repos || []).join("\n");
    this._pollHours = snap.poll_hours || 24;
    this._mergeMethod = snap.merge_method || "squash";
  }

  private async _load(): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      const snap = await this.hass.callWS<DependencyPRSnapshot>({ type: "ha_sentinel/dependency_prs_snapshot" });
      this._applySnap(snap);
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._busy = false;
    }
  }

  private async _call(msg: Record<string, unknown>): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      const snap = await this.hass.callWS<DependencyPRSnapshot>(msg);
      this._applySnap(snap);
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._busy = false;
    }
  }

  private _parseRepos(): string[] {
    return this._reposText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  protected render() {
    if (!this._snap) {
      return html`<div class="ha-glass-card dep-card">${this._error || "Loading dependency PRs..."}</div>`;
    }
    const s = this._snap;
    const prs = s.prs || [];
    return html`
      <div class="ha-glass-card dep-card">
        <div class="dep-bar">
          <div>
            <strong>GitHub Dependency PRs (update.* entities)</strong>
            <div class="dep-meta">
              Poll: every ${s.poll_hours}h · Merge: ${s.merge_method}${s.last_checked_at ? ` · Checked: ${s.last_checked_at}` : ""}
            </div>
          </div>
          <div class="dep-actions">
            ${renderStatusPill(s.enabled ? "Enabled" : "Opt-in Off", s.enabled ? "pos" : "neutral")}
            <button class="ha-btn" ?disabled=${this._busy} @click=${() => this._call({ type: "ha_sentinel/dependency_prs_set_config", enabled: !s.enabled })}>
              ${s.enabled ? "Disable" : "Enable"}
            </button>
            <button class="ha-btn" ?disabled=${this._busy || !s.enabled} @click=${() => this._call({ type: "ha_sentinel/dependency_prs_refresh", force: true })}>
              Refresh Now
            </button>
          </div>
        </div>

        ${this._error || s.last_error ? html`<div class="dep-err">${this._error || s.last_error}</div>` : nothing}

        <textarea
          class="dep-repos"
          .value=${this._reposText}
          placeholder="owner/repo (one per line)"
          @input=${(e: Event) => (this._reposText = (e.target as HTMLTextAreaElement).value)}
        ></textarea>

        <div class="dep-grid">
          <label class="dep-meta">
            Poll interval (hours)
            <input
              class="dep-inp"
              type="number"
              min="1"
              max="168"
              .value=${String(this._pollHours)}
              @change=${(e: Event) => (this._pollHours = Math.max(1, Math.min(168, Number((e.target as HTMLInputElement).value) || 24)))}
            />
          </label>
          <label class="dep-meta">
            Merge method
            <select
              class="dep-sel"
              .value=${this._mergeMethod}
              @change=${(e: Event) => (this._mergeMethod = (e.target as HTMLSelectElement).value)}
            >
              <option value="squash">squash</option>
              <option value="merge">merge</option>
              <option value="rebase">rebase</option>
            </select>
          </label>
          <button
            class="ha-btn"
            ?disabled=${this._busy}
            @click=${() => this._call({
              type: "ha_sentinel/dependency_prs_set_config",
              repos: this._parseRepos(),
              poll_hours: this._pollHours,
              merge_method: this._mergeMethod,
            })}
          >
            Save Config
          </button>
        </div>

        ${prs.length
          ? prs.map(
              (pr) => html`
                <div class="pr-row">
                  <div>
                    <a class="pr-link" href=${pr.url} target="_blank" rel="noreferrer">${pr.repo} #${pr.number}</a>
                    <span class="dep-meta"> — ${pr.title}</span>
                    <div class="dep-meta">${pr.installed_version} → ${pr.latest_version} · ${pr.author} · ${pr.head_ref}</div>
                  </div>
                  <div class="dep-actions">
                    ${renderStatusPill(`CI: ${pr.ci_status}`, pr.ci_status === "success" ? "pos" : pr.ci_status === "failure" ? "neg" : "warn")}
                    ${renderStatusPill(pr.can_merge ? "Mergeable" : pr.draft ? "Draft" : pr.mergeable_state, pr.can_merge ? "accent" : "neutral")}
                  </div>
                </div>
              `,
            )
          : renderEmptyState({
              title: s.enabled ? "No Open Dependency PRs" : "Dependency PR Tracking Off",
              subtitle: s.enabled ? "All tracked repositories have no open Renovate/Dependabot PRs." : "Enable tracking and add owner/repo entries above.",
            })}
      </div>
    `;
  }
}
