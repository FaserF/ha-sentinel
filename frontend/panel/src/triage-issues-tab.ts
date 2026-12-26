import { LitElement, css, html, nothing } from "lit";
import { customElement, property, state } from "lit/decorators.js";
import type {
  HassLike,
  PendingDraft,
  ReactionCommentResult,
  RepoIssueDetail,
  RepoIssueSummary,
  TargetSummary,
  TrackedIssueSummary,
} from "../../types";

type SubView = "drafts" | "tracked" | "explorer";

@customElement("ha-sentinel-triage-issues-tab")
export class HaSentinelTriageIssuesTab extends LitElement {
  @property({ attribute: false }) public hass?: HassLike;
  @property({ attribute: false }) public drafts: PendingDraft[] = [];
  @property({ attribute: false }) public trackedIssues: TrackedIssueSummary[] = [];
  @property({ attribute: false }) public targets: TargetSummary[] = [];
  @property({ type: Boolean }) public dryRun = false;

  @state() private _view: SubView = "drafts";
  @state() private _targetKey = "";
  @state() private _stateFilter: "open" | "closed" | "all" = "open";
  @state() private _search = "";
  @state() private _issues: RepoIssueSummary[] = [];
  @state() private _loading = false;
  @state() private _error = "";
  @state() private _msg = "";
  @state() private _selectedIssue?: RepoIssueDetail;
  @state() private _loadingDetail = false;
  @state() private _note = "";
  @state() private _includeDiag = true;
  @state() private _commentPreview?: ReactionCommentResult;
  @state() private _posting = false;

  static styles = css`
    :host { display: block; }
    .subnav { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .pill-btn { border: 1px solid var(--ha-ui-glass-border, var(--border)); background: var(--surface-2); color: var(--primary-text-color); border-radius: 999px; padding: 6px 14px; font: inherit; font-size: 0.84rem; font-weight: 600; cursor: pointer; transition: opacity 150ms ease; }
    .pill-btn.active { background: var(--accent); color: var(--accent-ink, var(--bg)); border-color: transparent; }
    .card { background: var(--surface); border: 1px solid var(--ha-ui-glass-border, var(--border)); border-radius: 12px; padding: 14px; margin-bottom: 12px; }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .filters { display: grid; grid-template-columns: 1fr; gap: 8px; margin-bottom: 12px; }
    @media (min-width: 680px) { .filters { grid-template-columns: 2fr 1fr 1.5fr auto; } }
    input[type="text"], select, textarea { width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 8px; border: 1px solid var(--ha-ui-glass-border, var(--border)); background: var(--surface-2); color: var(--primary-text-color); font: inherit; }
    textarea { min-height: 70px; resize: vertical; margin-top: 6px; }
    button.btn { border: 1px solid var(--ha-ui-glass-border, var(--border)); background: var(--surface-2); color: var(--primary-text-color); border-radius: 8px; padding: 7px 12px; cursor: pointer; font: inherit; font-size: 0.82rem; font-weight: 600; transition: opacity 150ms ease; }
    button.btn.primary { background: var(--accent); color: var(--accent-ink, var(--bg)); border-color: transparent; }
    button.btn:hover:not(:disabled), .pill-btn:hover { opacity: 0.9; }
    button.btn:disabled { opacity: 0.55; cursor: not-allowed; }
    button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    @media (prefers-reduced-motion: reduce) { .pill-btn, button.btn { transition: none; } }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.72rem; font-weight: 700; background: var(--surface-2); }
    .badge.open { color: var(--ok); border: 1px solid var(--ok); }
    .badge.closed { color: var(--info, var(--accent)); border: 1px solid var(--info, var(--accent)); }
    .badge.mine { color: var(--accent); border: 1px solid var(--accent); }
    .meta { font-size: 0.78rem; color: var(--muted); margin: 4px 0 8px; }
    pre { white-space: pre-wrap; word-break: break-word; background: var(--surface-2); padding: 10px; border-radius: 8px; font-size: 0.78rem; max-height: 220px; overflow: auto; }
    .banner { padding: 8px 12px; border-radius: 8px; font-size: 0.82rem; margin-bottom: 10px; border: 1px solid var(--ha-ui-glass-border, var(--border)); background: var(--surface-2); }
    .banner.err { color: var(--neg); border-color: var(--neg); }
    .banner.ok { border-color: var(--ok); }
    .row-end { justify-content: flex-end; }
    .row-end-gap { justify-content: flex-end; margin-top: 8px; }
    .title-gap { margin-left: 6px; }
    .comments-head { font-weight: 700; margin-top: 10px; }
    .diag-box { margin-top: 12px; border-top: 1px solid var(--ha-ui-glass-border, var(--border)); padding-top: 10px; }
    .diag-check { display: flex; align-items: center; gap: 6px; margin-top: 6px; cursor: pointer; }
    .preview-box { margin-top: 8px; }
    .meta-center { align-self: center; margin: 0; }
    a { color: var(--accent); text-decoration: none; font-size: 0.82rem; font-weight: 600; }
    .comment { border-top: 1px solid var(--ha-ui-glass-border, var(--border)); padding-top: 8px; margin-top: 8px; font-size: 0.82rem; }
  `;

  private _emitAction(msg: Record<string, unknown>, okText: string): void {
    this.dispatchEvent(new CustomEvent("sentinel-action", { detail: { msg, okText }, bubbles: true, composed: true }));
  }

  private async _switchView(view: SubView): Promise<void> {
    this._view = view;
    this._selectedIssue = undefined;
    this._commentPreview = undefined;
    this._error = "";
    this._msg = "";
    if (view === "tracked") {
      await this._loadIssues("__tracked__");
    } else if (view === "explorer") {
      if (!this._targetKey && this.targets.length) this._targetKey = this.targets[0].target_key;
      if (this._targetKey) await this._loadIssues(this._targetKey);
    }
  }

  public async openIssueForTarget(targetKey: string, query = ""): Promise<void> {
    this._view = "explorer";
    this._targetKey = targetKey;
    this._search = query;
    this._selectedIssue = undefined;
    this._commentPreview = undefined;
    await this._loadIssues(targetKey);
  }

  private async _loadIssues(targetKey?: string): Promise<void> {
    if (!this.hass) return;
    const key = targetKey ?? (this._view === "tracked" ? "__tracked__" : this._targetKey);
    if (!key) return;
    this._loading = true;
    this._error = "";
    try {
      const resp = await this.hass.callWS<{ issues: RepoIssueSummary[] }>({
        type: "ha_sentinel/list_repo_issues",
        target_key: key,
        state: this._stateFilter,
        search: this._search,
        limit: 30,
      });
      this._issues = resp.issues ?? [];
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._loading = false;
    }
  }

  private async _openDetail(item: RepoIssueSummary): Promise<void> {
    if (!this.hass) return;
    this._loadingDetail = true;
    this._commentPreview = undefined;
    this._note = "";
    this._error = "";
    try {
      this._selectedIssue = await this.hass.callWS<RepoIssueDetail>({
        type: "ha_sentinel/get_issue_detail",
        target_key: item.target_key,
        issue_number: item.number,
      });
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._loadingDetail = false;
    }
  }

  private async _sendReaction(previewOnly: boolean): Promise<void> {
    if (!this.hass || !this._selectedIssue) return;
    this._posting = true;
    this._error = "";
    this._msg = "";
    try {
      const res = await this.hass.callWS<ReactionCommentResult>({
        type: "ha_sentinel/attach_issue_reaction_comment",
        target_key: this._selectedIssue.target_key,
        issue_number: this._selectedIssue.number,
        note: this._note,
        include_diagnostics: this._includeDiag,
        preview_only: previewOnly,
      });
      if (previewOnly) {
        this._commentPreview = res;
      } else {
        this._commentPreview = undefined;
        this._note = "";
        this._msg = res.dry_run
          ? "Dry-run active: redacted +1 comment verified but not posted."
          : `Posted +1 diagnostic comment to #${this._selectedIssue.number}.`;
        this.dispatchEvent(new CustomEvent("sentinel-refresh", { bubbles: true, composed: true }));
        await this._openDetail(this._selectedIssue);
      }
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._posting = false;
    }
  }

  private async _copyMarkdown(text: string): Promise<void> {
    if (!navigator.clipboard?.writeText) {
      this._error = "Clipboard API unavailable in this browser context.";
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      this._error = "";
      this._msg = "Markdown copied.";
    } catch (err) {
      this._error = err instanceof Error ? err.message : "Could not copy Markdown.";
    }
  }

  private _renderDrafts() {
    const q = this._search.trim().toLowerCase();
    const list = this.drafts.filter((d) => !q || `${d.title} ${d.repo}`.toLowerCase().includes(q));
    if (!list.length) {
      return html`<div class="card"><div class="meta">No pending issue drafts. Everything looks clean.</div></div>`;
    }
    return list.map(
      (d) => html`
        <div class="card">
          <div class="row">
            <strong>${d.title}</strong>
            <span class="badge">${d.severity}</span>
          </div>
          <div class="meta">${d.repo} · ${d.occurrences}x · ${d.last_seen}</div>
          <pre>${d.body_preview}</pre>
          <div class="row row-end">
            <button type="button" class="btn" @click=${() => void this._copyMarkdown(d.body_preview)}>Copy Markdown</button>
            <button type="button" class="btn" @click=${() => this._emitAction({ type: "ha_sentinel/dismiss_draft", draft_id: d.draft_id }, "Draft dismissed (+ learned).")}>Dismiss</button>
            <button type="button" class="btn primary" @click=${() => this._emitAction({ type: "ha_sentinel/approve_draft", draft_id: d.draft_id }, "Submitted to GitHub.")}>Submit to GitHub</button>
          </div>
        </div>
      `
    );
  }

  private _renderDetail() {
    const d = this._selectedIssue;
    if (!d) return nothing;
    return html`
      <div class="card">
        <div class="row">
          <div>
            <span class="badge ${d.state}">${d.state.toUpperCase()}</span>
            ${d.is_tracked_by_instance ? html`<span class="badge mine">Tracked by HA</span>` : nothing}
            <strong class="title-gap">#${d.number}: ${d.title}</strong>
          </div>
          <button class="btn" @click=${() => { this._selectedIssue = undefined; this._commentPreview = undefined; }}>Close</button>
        </div>
        <div class="meta">${d.repo} · by ${d.author || "unknown"} · ${d.comments_count} comments · <a href=${d.html_url} target="_blank" rel="noopener noreferrer">Open on GitHub ↗</a></div>
        <pre>${d.body || "(No description provided)"}</pre>
        ${d.comments.length
          ? html`<div class="meta comments-head">Recent Comments (${d.comments.length})</div>
              ${d.comments.map((c) => html`<div class="comment"><strong>${c.author || "user"}</strong> <span class="meta">${c.created_at}</span><div>${c.body}</div></div>`)}`
          : nothing}
        <div class="diag-box">
          <strong>+1 / Attach Redacted Diagnostics</strong>
          <textarea placeholder="Optional note (e.g. happens after every restart)..." .value=${this._note} @input=${(e: Event) => (this._note = (e.target as HTMLTextAreaElement).value)}></textarea>
          <label class="meta diag-check">
            <input type="checkbox" .checked=${this._includeDiag} @change=${(e: Event) => (this._includeDiag = (e.target as HTMLInputElement).checked)} />
            Include redacted recent target & companion add-on logs
          </label>
          <div class="row row-end-gap">
            <button class="btn" ?disabled=${this._posting} @click=${() => void this._sendReaction(true)}>Preview Redacted +1</button>
            <button class="btn primary" ?disabled=${this._posting || (this._commentPreview ? !this._commentPreview.leak_guard_passed : false)} @click=${() => void this._sendReaction(false)}>
              ${this._posting ? "Posting..." : "Post +1 Comment"}
            </button>
          </div>
          ${this._commentPreview
            ? html`<div class="preview-box">
                <div class="meta">${this._commentPreview.leak_guard_passed ? "Leak Guard: PASS" : `Leak Guard: BLOCKED (${this._commentPreview.leak_guard_reasons.join(", ")})`} · ${this._commentPreview.replacements_count ?? 0} redacted</div>
                <pre>${this._commentPreview.body}</pre>
              </div>`
            : nothing}
        </div>
      </div>
    `;
  }

  protected render() {
    return html`
      <div class="subnav">
        <button class="pill-btn ${this._view === "drafts" ? "active" : ""}" @click=${() => void this._switchView("drafts")}>Drafts (${this.drafts.length})</button>
        <button class="pill-btn ${this._view === "tracked" ? "active" : ""}" @click=${() => void this._switchView("tracked")}>My Tracked Issues (${this.trackedIssues.length})</button>
        <button class="pill-btn ${this._view === "explorer" ? "active" : ""}" @click=${() => void this._switchView("explorer")}>Repo Issue Explorer</button>
      </div>
      ${this._error ? html`<div class="banner err" role="alert">${this._error}</div>` : nothing}
      ${this._msg ? html`<div class="banner ok" role="status">${this._msg}</div>` : nothing}
      ${this._view === "drafts"
        ? html`
            <div class="card"><input type="text" aria-label="Filter drafts by repository or title" placeholder="Filter drafts by repo or title..." .value=${this._search} @input=${(e: Event) => (this._search = (e.target as HTMLInputElement).value)} /></div>
            ${this._renderDrafts()}
          `
        : html`
            <div class="card">
              <div class="filters">
                ${this._view === "explorer"
                  ? html`<select aria-label="Select repository" .value=${this._targetKey} @change=${(e: Event) => { this._targetKey = (e.target as HTMLSelectElement).value; void this._loadIssues(this._targetKey); }}>
                      ${this.targets.map((t) => html`<option value=${t.target_key} ?selected=${t.target_key === this._targetKey}>${t.name} (${t.repo})</option>`)}
                    </select>`
                  : html`<div class="meta meta-center">Issues created or commented on by this Home Assistant instance.</div>`}
                <select aria-label="Filter by issue state" .value=${this._stateFilter} @change=${(e: Event) => { this._stateFilter = (e.target as HTMLSelectElement).value as "open" | "closed" | "all"; void this._loadIssues(); }}>
                  <option value="open">Open</option>
                  <option value="closed">Closed</option>
                  <option value="all">All</option>
                </select>
                <input type="text" aria-label="Search issues by title or number" placeholder="Search title or #number..." .value=${this._search} @input=${(e: Event) => (this._search = (e.target as HTMLInputElement).value)} />
                <button type="button" class="btn primary" ?disabled=${this._loading} @click=${() => void this._loadIssues()}>Refresh</button>
              </div>
            </div>
            ${this._loadingDetail ? html`<div class="card"><div class="meta">Loading issue details...</div></div>` : this._renderDetail()}
            ${this._loading
              ? html`<div class="card"><div class="meta">Loading GitHub issues (ETag-cached)...</div></div>`
              : this._issues.length
                ? this._issues.map(
                    (it) => html`
                      <div class="card">
                        <div class="row">
                          <div>
                            <span class="badge ${it.state}">${it.state.toUpperCase()}</span>
                            ${it.is_tracked_by_instance ? html`<span class="badge mine">Tracked</span>` : nothing}
                            <strong class="title-gap">#${it.number}: ${it.title}</strong>
                          </div>
                          <button class="btn" @click=${() => void this._openDetail(it)}>Inspect / +1</button>
                        </div>
                        <div class="meta">${it.repo} · ${it.comments_count} comments · updated ${it.updated_at.slice(0, 10)} · ${it.labels.map((l) => l.name).join(", ")}</div>
                      </div>
                    `
                  )
                : html`<div class="card"><div class="meta">No matching issues found.</div></div>`}
          `}
    `;
  }
}
