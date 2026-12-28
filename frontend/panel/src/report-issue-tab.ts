import { LitElement, css, html } from "lit";
import { customElement, property, state } from "lit/decorators.js";
import type {
  HassLike,
  IssueFormCheckboxOption,
  IssueFormField,
  IssueFormsResponse,
  IssueFormTemplate,
  ManualIssuePreview,
  ManualIssueSubmitResult,
  TargetSummary,
} from "../../types";

@customElement("ha-sentinel-report-tab")
export class HaSentinelReportTab extends LitElement {
  @property({ attribute: false }) public hass?: HassLike;
  @property({ attribute: false }) public targets: TargetSummary[] = [];
  @property({ type: Boolean }) public dryRun = false;

  @state() private _filter = "";
  @state() private _selectedKey = "";
  @state() private _formsResp?: IssueFormsResponse;
  @state() private _selectedFormIdx = 0;
  @state() private _title = "";
  @state() private _values: Record<string, string | boolean[]> = {};
  @state() private _includeDiagnostics = true;
  @state() private _includeEnvironment = true;
  @state() private _loadingForms = false;
  @state() private _submitting = false;
  @state() private _error = "";
  @state() private _msg = "";
  @state() private _preview?: ManualIssuePreview;
  @state() private _submitted?: ManualIssueSubmitResult;
  @state() private _target: "github" | "scrum" | "both" = "github";
  @state() private _liveMatches: Array<{ number: number; title: string; html_url: string; state: string }> = [];
  private _searchTimer?: number;

  static styles = css`
    :host { display: block; }
    .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius, 12px); padding: 16px; margin-bottom: 14px; }
    h3 { margin: 0 0 8px; font-size: 1rem; }
    .meta { font-size: 0.82rem; color: var(--muted); margin-bottom: 10px; }
    .field { margin-bottom: 14px; }
    .field label { display: block; font-weight: 600; font-size: 0.88rem; margin-bottom: 4px; }
    .req { color: var(--neg); margin-left: 3px; }
    .desc { font-size: 0.78rem; color: var(--muted); margin-bottom: 6px; }
    input[type="text"], select, textarea {
      width: 100%; box-sizing: border-box; padding: 8px 10px; border-radius: 8px;
      border: 1px solid var(--border); background: var(--surface-2); color: var(--primary-text-color);
      font: inherit;
    }
    textarea { min-height: 96px; resize: vertical; }
    textarea.mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.82rem; }
    .cb-item { display: flex; align-items: flex-start; gap: 8px; margin: 6px 0; font-size: 0.86rem; }
    .toggle { display: flex; align-items: center; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid var(--border); gap: 12px; }
    .toggle:last-of-type { border-bottom: none; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end; margin-top: 12px; }
    button, .btn-link { border: 1px solid var(--border); border-radius: 8px; padding: 8px 14px; cursor: pointer; font: inherit; background: var(--surface); color: var(--primary-text-color); text-decoration: none; display: inline-flex; align-items: center; justify-content: center; transition: opacity 150ms ease; }
    button.primary { background: var(--accent); color: var(--accent-ink, var(--bg)); border-color: transparent; }
    button:hover:not(:disabled), .btn-link:hover { opacity: 0.9; }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible, textarea:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
    @media (prefers-reduced-motion: reduce) { button, .btn-link { transition: none; } }
    .banner { padding: 10px 12px; border-radius: 8px; font-size: 0.84rem; margin-bottom: 12px; border: 1px solid var(--border); background: var(--surface-2); }
    .banner.warn { border-color: var(--warn); }
    .banner.err { border-color: var(--neg); color: var(--neg); }
    .banner.ok { border-color: var(--accent); }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; background: var(--surface-2); margin-right: 6px; }
    pre { white-space: pre-wrap; background: var(--surface-2); padding: 12px; border-radius: 8px; font-size: 0.8rem; max-height: 360px; overflow: auto; }
    a { color: var(--accent); }
    .search-row { display: grid; grid-template-columns: 1fr; gap: 8px; margin-bottom: 12px; }
    .live-matches { margin-top: 8px; }
    .live-matches-btn { margin-top: 6px; }
    @media (min-width: 640px) { .search-row { grid-template-columns: 220px 1fr; } }
  `;

  disconnectedCallback(): void {
    super.disconnectedCallback();
    if (this._searchTimer) {
      window.clearTimeout(this._searchTimer);
      this._searchTimer = undefined;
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
      this._msg = "Markdown copied to clipboard.";
    } catch (err) {
      this._error = err instanceof Error ? err.message : "Could not copy Markdown.";
    }
  }

  private get _filteredTargets(): TargetSummary[] {
    const q = this._filter.trim().toLowerCase();
    if (!q) return this.targets;
    return this.targets.filter(
      (t) =>
        t.name.toLowerCase().includes(q) ||
        t.repo.toLowerCase().includes(q) ||
        t.domain.toLowerCase().includes(q)
    );
  }

  private get _activeForm(): IssueFormTemplate | undefined {
    return this._formsResp?.forms[this._selectedFormIdx];
  }

  private async _selectTarget(targetKey: string): Promise<void> {
    this._selectedKey = targetKey;
    this._formsResp = undefined;
    this._preview = undefined;
    this._submitted = undefined;
    this._error = "";
    if (!targetKey || !this.hass) return;

    this._loadingForms = true;
    try {
      const resp = await this.hass.callWS<IssueFormsResponse>({
        type: "ha_sentinel/get_issue_forms",
        target_key: targetKey,
      });
      this._formsResp = resp;
      this._applyFormTemplate(0);
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._loadingForms = false;
    }
  }

  private _applyFormTemplate(idx: number): void {
    this._selectedFormIdx = idx;
    this._preview = undefined;
    this._error = "";
    const form = this._formsResp?.forms[idx];
    if (form) {
      this._title = form.title || "";
      const nextValues: Record<string, string | boolean[]> = {};
      for (const f of form.fields) {
        if (f.type !== "markdown") {
          nextValues[f.id] = Array.isArray(f.value) ? [...f.value] : String(f.value ?? "");
        }
      }
      this._values = nextValues;
    } else {
      this._title = "";
      this._values = { description: "" };
    }
  }

  private _validateForm(): string | null {
    if (!this._title.trim()) return "Please enter an issue title.";
    const form = this._activeForm;
    if (!form) {
      if (!String(this._values.description ?? "").trim()) {
        return "Please enter an issue description.";
      }
      return null;
    }
    for (const f of form.fields) {
      if (f.type === "markdown") continue;
      if (f.type === "checkboxes") {
        const opts = (f.options ?? []) as IssueFormCheckboxOption[];
        const checked = (this._values[f.id] as boolean[]) ?? [];
        for (let i = 0; i < opts.length; i++) {
          if (opts[i]?.required && !checked[i]) {
            return `Please check required option "${opts[i].label}" under "${f.label}".`;
          }
        }
        continue;
      }
      if (f.required && !String(this._values[f.id] ?? "").trim()) {
        return `Please fill in required field "${f.label}".`;
      }
    }
    return null;
  }

  private _buildPayload(): Record<string, unknown> {
    const form = this._activeForm;
    return {
      type: "ha_sentinel/preview_manual_issue",
      target_key: this._selectedKey,
      title: this._title.trim(),
      labels: form?.labels ?? [],
      fields: form?.fields ?? [],
      values: this._values,
      include_diagnostics: this._includeDiagnostics,
      include_environment: this._includeEnvironment,
    };
  }

  private async _loadPreview(): Promise<void> {
    const validationErr = this._validateForm();
    if (validationErr) {
      this._error = validationErr;
      return;
    }
    if (!this.hass) return;
    this._submitting = true;
    this._error = "";
    try {
      this._preview = await this.hass.callWS<ManualIssuePreview>(this._buildPayload());
      if (this._preview.default_target) this._target = this._preview.default_target;
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._submitting = false;
    }
  }

  private async _submitIssue(): Promise<void> {
    if (!this.hass || !this._preview) return;
    this._submitting = true;
    this._error = "";
    try {
      const payload = { ...this._buildPayload(), type: "ha_sentinel/submit_manual_issue", target: this._target };
      this._submitted = await this.hass.callWS<ManualIssueSubmitResult>(payload);
      this.dispatchEvent(new CustomEvent("issue-submitted", { bubbles: true, composed: true }));
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._submitting = false;
    }
  }

  private _renderField(f: IssueFormField) {
    if (f.type === "markdown") {
      return html`<div class="banner">${String(f.value ?? "")}</div>`;
    }
    if (f.type === "dropdown") {
      const opts = (f.options ?? []) as string[];
      const val = String(this._values[f.id] ?? "");
      const fieldId = `hs-field-${f.id}`;
      return html`
        <div class="field">
          <label for=${fieldId}>${f.label}${f.required ? html`<span class="req">*</span>` : ""}</label>
          ${f.description ? html`<div class="desc">${f.description}</div>` : ""}
          <select id=${fieldId} .value=${val} @change=${(e: Event) => (this._values = { ...this._values, [f.id]: (e.target as HTMLSelectElement).value })}>
            ${opts.map((o) => html`<option value=${o} ?selected=${o === val}>${o}</option>`)}
          </select>
        </div>
      `;
    }
    if (f.type === "checkboxes") {
      const opts = (f.options ?? []) as IssueFormCheckboxOption[];
      const checked = Array.isArray(this._values[f.id]) ? (this._values[f.id] as boolean[]) : [];
      return html`
        <div class="field">
          <label>${f.label}${f.required ? html`<span class="req">*</span>` : ""}</label>
          ${f.description ? html`<div class="desc">${f.description}</div>` : ""}
          ${opts.map(
            (opt, i) => html`
              <label class="cb-item">
                <input type="checkbox" .checked=${Boolean(checked[i])} @change=${(e: Event) => {
                  const next = [...checked];
                  next[i] = (e.target as HTMLInputElement).checked;
                  this._values = { ...this._values, [f.id]: next };
                }} />
                <span>${opt.label}${opt.required ? html`<span class="req">*</span>` : ""}</span>
              </label>
            `
          )}
        </div>
      `;
    }
    if (f.type === "textarea") {
      const val = String(this._values[f.id] ?? "");
      const isMono = Boolean(f.render);
      const fieldId = `hs-field-${f.id}`;
      return html`
        <div class="field">
          <label for=${fieldId}>${f.label}${f.required ? html`<span class="req">*</span>` : ""}</label>
          ${f.description ? html`<div class="desc">${f.description}</div>` : ""}
          <textarea id=${fieldId} class=${isMono ? "mono" : ""} placeholder=${f.placeholder} .value=${val}
            @input=${(e: Event) => (this._values = { ...this._values, [f.id]: (e.target as HTMLTextAreaElement).value })}></textarea>
        </div>
      `;
    }
    const val = String(this._values[f.id] ?? "");
    const fieldId = `hs-field-${f.id}`;
    return html`
      <div class="field">
        <label for=${fieldId}>${f.label}${f.required ? html`<span class="req">*</span>` : ""}</label>
        ${f.description ? html`<div class="desc">${f.description}</div>` : ""}
        <input id=${fieldId} type="text" placeholder=${f.placeholder} .value=${val}
          @input=${(e: Event) => (this._values = { ...this._values, [f.id]: (e.target as HTMLInputElement).value })} />
      </div>
    `;
  }

  protected render() {
    const filtered = this._filteredTargets;
    return html`
      <div class="card">
        <h3>Report an Issue to a Monitored Repository</h3>
        <div class="meta">Select an integration or add-on to load its modern GitHub Issue Forms (.yml/.yaml) and prefill your environment details.</div>
        <div class="search-row">
          <input type="text" aria-label="Filter integrations or repositories" placeholder="Filter integrations or repos..." .value=${this._filter}
            @input=${(e: Event) => (this._filter = (e.target as HTMLInputElement).value)} />
          <select aria-label="Select a repository" .value=${this._selectedKey} @change=${(e: Event) => this._selectTarget((e.target as HTMLSelectElement).value)}>
            <option value="">-- Select a repository (${filtered.length}) --</option>
            ${filtered.map(
              (t) => html`<option value=${t.target_key}>${t.name} (${t.repo}) · v${t.version}</option>`
            )}
          </select>
        </div>
      </div>

      ${this._error ? html`<div class="banner err" role="alert">${this._error}</div>` : ""}
      ${this._msg ? html`<div class="banner ok" role="status">${this._msg}</div>` : ""}

      ${this._submitted
        ? html`
            <div class="card">
              <div class="banner ok">
                <strong>${this._submitted.internal_only && this._submitted.issue_key ? `Scrum ${this._submitted.issue_key}` : `Issue #${this._submitted.issue_number ?? ""}`} created!</strong>
                <a href=${this._submitted.issue_url} target="_blank" rel="noopener noreferrer">${this._submitted.issue_url}</a>
              </div>
              <div class="row">
                <button class="primary" @click=${() => this._selectTarget(this._selectedKey)}>Report Another Issue</button>
              </div>
            </div>
          `
        : ""}

      ${this._loadingForms ? html`<div class="card"><div class="meta">Loading modern GitHub Issue Forms...</div></div>` : ""}

      ${this._formsResp && !this._preview && !this._submitted
        ? html`
            <div class="card">
              ${this._formsResp.has_modern_forms
                ? html`
                    <div class="field">
                      <label>Issue Template</label>
                      <select .value=${String(this._selectedFormIdx)}
                        @change=${(e: Event) => this._applyFormTemplate(Number((e.target as HTMLSelectElement).value))}>
                        ${this._formsResp.forms.map(
                          (f, idx) => html`<option value=${String(idx)}>${f.name}${f.description ? ` — ${f.description}` : ""}</option>`
                        )}
                      </select>
                    </div>
                  `
                : html`
                    <div class="banner warn">
                      No modern YAML Issue Forms (<code>.yml</code>/<code>.yaml</code>) found in <code>${this._formsResp.target.repo}</code>. Using generic issue form.
                    </div>
                  `}

              <div class="field">
                <label for="hs-issue-title">Issue Title<span class="req">*</span></label>
                <input id="hs-issue-title" type="text" placeholder="Concise summary of the issue" .value=${this._title}
                  @input=${(e: Event) => {
                    const next = (e.target as HTMLInputElement).value;
                    this._title = next;
                    if (this._searchTimer) window.clearTimeout(this._searchTimer);
                    if (next.trim().length < 3 || !this._selectedKey || !this.hass) {
                      this._liveMatches = [];
                      return;
                    }
                    this._searchTimer = window.setTimeout(async () => {
                      try {
                        const res = await this.hass!.callWS<{ issues: Array<{ number: number; title: string; html_url: string; state: string }> }>({
                          type: "ha_sentinel/search_similar_issues",
                          target_key: this._selectedKey,
                          query: next.trim(),
                        });
                        this._liveMatches = res.issues ?? [];
                      } catch {
                        this._liveMatches = [];
                      }
                    }, 350);
                  }} />
                ${this._liveMatches.length
                  ? html`<div class="banner warn live-matches">
                      <strong>Similar open issues found:</strong>
                      ${this._liveMatches.map((m) => html`<div><a href=${m.html_url} target="_blank" rel="noopener">#${m.number}: ${m.title}</a></div>`)}
                      <button type="button" class="live-matches-btn" @click=${() => this.dispatchEvent(new CustomEvent("open-issue-tracker", { detail: { targetKey: this._selectedKey, query: this._title.trim() }, bubbles: true, composed: true }))}>
                        Open in Triage & Issues (+1)
                      </button>
                    </div>`
                  : ""}
              </div>

              ${this._activeForm
                ? this._activeForm.fields.map((f) => this._renderField(f))
                : html`
                    <div class="field">
                      <label>Description<span class="req">*</span></label>
                      <textarea placeholder="Describe what happened, expected behavior, and steps to reproduce..."
                        .value=${String(this._values.description ?? "")}
                        @input=${(e: Event) => (this._values = { ...this._values, description: (e.target as HTMLTextAreaElement).value })}></textarea>
                    </div>
                  `}

              <div class="toggle">
                <div>
                  <strong>Include Integration Diagnostics & Recent Logs</strong>
                  <div class="desc">Collects redacted HA diagnostics JSON and recent log lines for this target inside a collapsible block.</div>
                </div>
                <input type="checkbox" .checked=${this._includeDiagnostics}
                  @change=${(e: Event) => (this._includeDiagnostics = (e.target as HTMLInputElement).checked)} />
              </div>
              <div class="toggle">
                <div>
                  <strong>Append Non-Sensitive Environment Summary</strong>
                  <div class="desc">Appends HA Core version, installation type, Python version, OS/arch, and target version at the end.</div>
                </div>
                <input type="checkbox" .checked=${this._includeEnvironment}
                  @change=${(e: Event) => (this._includeEnvironment = (e.target as HTMLInputElement).checked)} />
              </div>

              <div class="row">
                <button class="primary" ?disabled=${this._submitting} @click=${() => this._loadPreview()}>
                  ${this._submitting ? "Generating Preview..." : "Preview Issue"}
                </button>
              </div>
            </div>
          `
        : ""}

      ${this._preview && !this._submitted
        ? html`
            <div class="card">
              <h3>Preview: ${this._preview.title}</h3>
              <div class="meta">
                <span class="badge">${this._preview.repo}</span>
                <span class="badge">${this._preview.replacements_count} redacted</span>
                <span class="badge">${this._preview.leak_guard_passed ? "Leak Guard: PASS" : "Leak Guard: BLOCKED"}</span>
              </div>
              ${this.dryRun
                ? html`<div class="banner warn">Dry-run mode is active. Disable dry-run in Rules & Learning to submit directly, or use Copy Markdown / Open on GitHub below.</div>`
                : ""}
              ${!this._preview.leak_guard_passed
                ? html`<div class="banner err">Leak Guard blocked submission: ${this._preview.leak_guard_reasons.join(", ")}</div>`
                : ""}
              ${this._preview.similar_issues.length
                ? html`
                    <div class="banner">
                      <strong>Similar existing issues in ${this._preview.repo}:</strong>
                      ${this._preview.similar_issues.map(
                        (it) => html`<div><a href=${it.url} target="_blank" rel="noopener">#${it.number} (${it.state}): ${it.title}</a></div>`
                      )}
                    </div>
                  `
                : ""}
              <pre>${this._preview.body}</pre>
              <div class="row">
                <select aria-label="Report target" style="width:auto" .value=${this._target} @change=${(e: Event) => (this._target = (e.target as HTMLSelectElement).value as "github" | "scrum" | "both")}>
                  <option value="github">GitHub Issues</option>
                  <option value="scrum">Internal Scrum Board (Cevlon)</option>
                  <option value="both">Both (GitHub + Scrum)</option>
                </select>
                ${this._preview.scrum_hub_url ? html`<a class="btn-link" href=${`${this._preview.scrum_hub_url.replace(/\/$/, "")}/#/scrum`} target="_blank" rel="noopener noreferrer">Cevlon Board</a>` : ""}
                ${this._preview.agy_panel_url ? html`<a class="btn-link" href=${this._preview.agy_panel_url}>AGY Headless</a>` : ""}
                <button type="button" @click=${() => (this._preview = undefined)}>Back to Edit</button>
                <button type="button" @click=${() => void this._copyMarkdown(this._preview?.body ?? "")}>Copy Markdown</button>
                <a class="btn-link" href=${`https://github.com/${this._preview.repo}/issues/new?title=${encodeURIComponent(this._preview.title)}&body=${encodeURIComponent(this._preview.body.slice(0, 6000))}`}
                  target="_blank" rel="noopener noreferrer">Open on GitHub</a>
                <button type="button" class="primary" ?disabled=${this._submitting || (this._target !== "scrum" && this.dryRun) || !this._preview.leak_guard_passed}
                  @click=${() => this._submitIssue()}>
                  ${this._submitting ? "Submitting..." : this._target === "scrum" ? "Submit to Scrum" : this._target === "both" ? "Submit to Both" : "Submit to GitHub"}
                </button>
              </div>
            </div>
          `
        : ""}
    `;
  }
}
