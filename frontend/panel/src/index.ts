import { LitElement, css, html, nothing, svg } from "lit";
import { customElement, property, state } from "lit/decorators.js";
import repoMeta from "virtual:ha-repo-meta";
import {
  resolveInitialPanelRoute,
  reloadIntegrationConfigEntry,
  extractFlowValues,
  type AboutViewState,
  type ConfigHassApi,
  type ConfigViewState,
  type HaNavItem,
  fetchOpenGitHubIssues,
  fmtNumber,
  haAboutStyles,
  haChartStyles,
  haConfigStyles,
  haControlStyles,
  haPanelShellStyles,
  haUiPrimitiveStyles,
  haUiTokens,
  loadIntegrationOptionsFlow,
  renderAboutView,
  renderAsyncView,
  renderBarComparison,
  renderConfigView,
  renderEmptyState,
  renderHaNav,
  renderHaTopBar,
  renderHeroCard,
  renderSearchFilterBar,
  renderSkeletonCards,
  renderStatusPill,
  renderToast,
  submitIntegrationOptionsFlow,
} from "@faserf/ha-ui";
import type { HassLike, LearnedRule, SecurityFinding, SentinelSnapshot } from "../../types";
import "./report-issue-tab";
import "./triage-issues-tab";
import "./updates-tab";

type TabId = "triage" | "updates" | "report" | "ecosystem" | "security" | "system";
type SecuritySubTab = "findings" | "rules";

const isFlowDirty = (a?: Record<string, unknown>, b?: Record<string, unknown>): boolean =>
  JSON.stringify(a ?? {}) !== JSON.stringify(b ?? {});

const navigateToHaPath = (path: string): void => {
  if (typeof window === "undefined") return;
  window.history.pushState(null, "", path);
  window.dispatchEvent(new CustomEvent("location-changed", { bubbles: true, composed: true }));
};

const syncPanelUrl = (params: Record<string, string | undefined>): void => {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href);
  for (const [k, v] of Object.entries(params)) {
    if (v) url.searchParams.set(k, v);
    else url.searchParams.delete(k);
  }
  window.history.replaceState(null, "", url.toString());
};

@customElement("ha-sentinel-panel")
export class HaSentinelPanel extends LitElement {
  static styles = [
    haUiTokens,
    haPanelShellStyles,
    haUiPrimitiveStyles,
    haControlStyles,
    haChartStyles,
    haAboutStyles,
    haConfigStyles,
    css`
      pre.draft-pre { white-space: pre-wrap; background: var(--surface-2); padding: 10px 12px; border-radius: 10px; font-size: 0.78rem; max-height: 180px; overflow: auto; border: 1px solid var(--ha-ui-glass-border); }
      .toggle-row { display: flex; align-items: center; justify-content: space-between; padding: 10px 0; border-bottom: 1px solid var(--ha-ui-glass-border); }
      .toggle-row:last-child { border-bottom: none; }
      .row-between { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
      .row-between-top { display: flex; justify-content: space-between; align-items: flex-start; gap: 8px; flex-wrap: wrap; }
      .row-actions-end { display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; margin-top: 8px; }
      .row-actions-start { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
      .meta-line { font-size: 0.8rem; color: var(--muted); margin: 4px 0 8px; font-variant-numeric: tabular-nums; }
      .meta-note { font-size: 0.76rem; color: var(--muted); margin-top: 3px; font-variant-numeric: tabular-nums; }
      .body-copy { font-size: 0.86rem; line-height: 1.45; }
      .item-line { font-size: 0.84rem; padding: 4px 0; }
      .muted-copy { font-size: 0.84rem; color: var(--muted); }
      .eyebrow-gap { margin-bottom: 8px; }
      .kpi-card { margin: 0; }
      .kpi-num { font-size: 1.35rem; font-weight: 800; color: var(--accent); font-variant-numeric: tabular-nums; }
      .kpi-lbl { font-size: 0.76rem; color: var(--muted); }
      .finding-link-wrap { margin-top: 8px; }
      .finding-link { padding: 5px 10px; font-size: 0.78rem; }
      .toggle-label { font-size: 0.88rem; }
      .rule-title { margin-left: 6px; }
      button:focus-visible, a:focus-visible, input:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
      @media (prefers-reduced-motion: reduce) { .ha-spin, .ha-tab-enter { animation: none; } }
    `,
  ];

  @property({ attribute: false }) public hass?: HassLike & Partial<ConfigHassApi>;
  @property({ type: Boolean }) public narrow = false;
  @state() private _tab: TabId = "triage";
  @state() private _securitySubTab: SecuritySubTab = "findings";
  @state() private _sysTab: "config" | "about" = "config";
  @state() private _snap?: SentinelSnapshot;
  @state() private _query = "";
  @state() private _busy = false;
  @state() private _msg = "";
  @state() private _error = "";
  @state() private _about: AboutViewState = { subTab: "overview", readmeSectionId: repoMeta.readmeSections[0]?.id ?? "overview" };
  @state() private _cfg: ConfigViewState = { values: {} };

  @state() private _preferredEntryId?: string;

  connectedCallback(): void {
    super.connectedCallback();
    const initial = resolveInitialPanelRoute(repoMeta.panelConfig);
    if (initial.tab === "system") {
      this._tab = "system";
      this._sysTab = initial.sysTab;
      this._preferredEntryId = initial.entryId;
    }
  }

  protected willUpdate(changed: Map<string, unknown>): void {
    if (changed.has("hass") && this.hass && this._tab === "system" && this._sysTab === "config" && !this._cfg.entries && !this._cfg.loading) {
      void this._loadConfig(this._preferredEntryId);
    }
    if (changed.has("hass") && this.hass && !this._snap && !this._busy) {
      queueMicrotask(() => {
        if (this.hass && !this._snap && !this._busy) void this._load();
      });
    }
  }

  private async _load(): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      this._snap = await this.hass.callWS<SentinelSnapshot>({ type: "ha_sentinel/snapshot" });
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
    } finally {
      this._busy = false;
    }
  }

  private async _action(msg: Record<string, unknown>, okText?: string): Promise<void> {
    if (!this.hass) return;
    this._busy = true;
    this._error = "";
    try {
      await this.hass.callWS(msg);
      if (okText) this._msg = okText;
      await this._load();
    } catch (err) {
      this._error = err instanceof Error ? err.message : String(err);
      this._busy = false;
    }
  }

  private _openSystem(sub: "config" | "about" = "config"): void {
    this._tab = "system";
    this._sysTab = sub;
    if (sub === "config" && this.hass && !this._cfg.entries && !this._cfg.loading) void this._loadConfig();
    if (sub === "about" && this._about.subTab === "issues" && !this._about.issues && !this._about.issuesLoading) void this._loadIssues();
  }

  private async _loadConfig(entryId?: string): Promise<void> {
    if (!this.hass?.callApi) return;
    this._cfg = { ...this._cfg, loading: true, error: "", savedMsg: "" };
    try {
      this._cfg = { ...this._cfg, ...(await loadIntegrationOptionsFlow(this.hass as ConfigHassApi, repoMeta.domain, entryId)) };
    } catch (err) {
      this._cfg = { ...this._cfg, loading: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private async _saveConfig(overrideValues?: Record<string, unknown>): Promise<void> {
    const flowId = this._cfg.flow?.flow_id;
    if (!this.hass || !flowId) return;
    this._cfg = { ...this._cfg, saving: true, error: "", savedMsg: "" };
    try {
      const next = await submitIntegrationOptionsFlow(
        this.hass as any,
        flowId,
        overrideValues ?? this._cfg.values,
      );
      if (next.type === "form" || next.type === "menu") {
        const hist = [...(this._cfg.stepHistory ?? []), next.step_id || next.type];
        this._cfg = {
          ...this._cfg,
          saving: false,
          flow: next,
          stepHistory: hist,
          values: next.type === "form" ? extractFlowValues(next) : this._cfg.values,
        };
      } else {
        this._cfg = { ...this._cfg, saving: false, flow: next, savedMsg: "Options saved." };
      }
    } catch (err) {
      this._cfg = { ...this._cfg, saving: false, error: err instanceof Error ? err.message : String(err) };
    }
  }

  private async _reloadEntry(entryId: string): Promise<void> {
    if (!this.hass) return;
    this._cfg = { ...this._cfg, reloadingEntry: true, error: "" };
    try {
      await reloadIntegrationConfigEntry(this.hass as any, entryId);
      await this._loadConfig(entryId);
    } catch (err) {
      this._cfg = { ...this._cfg, error: err instanceof Error ? err.message : String(err) };
    } finally {
      this._cfg = { ...this._cfg, reloadingEntry: false };
    }
  }

  private async _loadIssues(): Promise<void> {
    this._about = { ...this._about, issuesLoading: true, issuesError: "" };
    try {
      this._about = { ...this._about, issues: await fetchOpenGitHubIssues(repoMeta.githubRepo), issuesLoading: false };
    } catch (err) {
      this._about = { ...this._about, issuesLoading: false, issuesError: err instanceof Error ? err.message : String(err) };
    }
  }

  private _renderEcosystemTab() {
    const counts = Object.entries(this._snap?.classification_counts ?? {});
    const hints = this._snap?.local_hints ?? [];
    const pairs = this._snap?.ecosystem_pairs ?? [];
    return html`
      <div class="ha-tab-enter">
        <div class="ha-glass-card">
          <div class="ha-hero-eyebrow eyebrow-gap">Root-Cause Classification</div>
          ${renderAsyncView(
            { data: counts },
            {
              emptyHeading: "No classified events yet",
              emptyDescription: "Run a scan to classify integration issues by root cause.",
              renderData: (items) => html`
                ${renderBarComparison(
                  items.map(([k, v]) => ({
                    label: k,
                    value: Number(v) || 0,
                    displayValue: fmtNumber(Number(v) || 0),
                    color: "var(--accent)",
                  })),
                )}
              `,
            },
          )}
        </div>
        <div class="ha-glass-card">
          <div class="ha-hero-eyebrow eyebrow-gap">Ecosystem Pairs (${fmtNumber(pairs.length)})</div>
          ${pairs.length
            ? pairs.map((p) => html`<div class="item-line"><strong>${p.integration_name}</strong> (v${p.integration_version}) ↔ ${p.companions.map((c) => `${c.name} (v${c.version})`).join(", ")}</div>`)
            : html`<div class="muted-copy">No paired Integration + Supervisor Add-on services detected.</div>`}
        </div>
        <div class="ha-glass-card">
          <div class="ha-hero-eyebrow eyebrow-gap">Local Instance Hints (${fmtNumber(hints.length)})</div>
          ${hints.length
            ? hints.map((h) => html`<div class="item-line">${renderStatusPill(h.category, "accent")} <strong>${h.target_key}</strong>: ${h.hint}</div>`)
            : html`<div class="muted-copy">No local instance issues detected.</div>`}
        </div>
      </div>
    `;
  }

  private _renderFinding(f: SecurityFinding) {
    return html`
      <div class="ha-glass-card interactive">
        <div class="row-between">
          <strong>${f.title}</strong>
          ${renderStatusPill(f.severity, f.severity === "critical" || f.severity === "high" ? "neg" : f.severity === "medium" ? "warn" : "neutral")}
        </div>
        <div class="meta-line">${f.integration_name} (${f.domain}) · ${f.source}${f.repo ? ` · ${f.repo}` : ""}</div>
        <div class="body-copy">${f.summary}</div>
        ${f.advisory_url ? html`<div class="finding-link-wrap"><a class="ha-ui-btn finding-link" href=${f.advisory_url} target="_blank" rel="noopener noreferrer">View Advisory ↗</a></div>` : nothing}
      </div>
    `;
  }

  private _renderRulesTab() {
    const o = this._snap?.options;
    const rules: LearnedRule[] = this._snap?.learned_rules ?? [];
    const toggle = (key: string, label: string, checked: boolean) => html`
      <label class="toggle-row">
        <span class="toggle-label">${label}</span>
        <input type="checkbox" .checked=${checked} @change=${(e: Event) => this._action({ type: "ha_sentinel/update_options", options: { [key]: (e.target as HTMLInputElement).checked } }, "Setting updated.")} />
      </label>
    `;
    return html`
      <div class="ha-tab-enter">
        <div class="ha-glass-card">
          ${toggle("dry_run", "Dry-run mode (never submit to GitHub)", Boolean(o?.dry_run))}
          ${toggle("require_approval", "Require approval before submitting", Boolean(o?.require_approval))}
          ${toggle("strict_entropy_guard", "Strict secret entropy guard", Boolean(o?.strict_entropy_guard))}
          ${toggle("security_scan_enabled", "Enable dynamic security analysis (OSV / GHSA)", o?.security_scan_enabled !== false)}
          ${toggle("sidebar_panel", "Show panel in sidebar", o?.sidebar_panel !== false)}
          <div class="row-actions-start">
            <button class="ha-ui-btn" @click=${() => this._action({ type: "ha_sentinel/clear_cooldowns" }, "Cooldowns cleared.")}>Clear Cooldowns</button>
            <button class="ha-ui-btn" @click=${() => this._action({ type: "ha_sentinel/reset_learning" }, "Learned rules reset.")}>Reset Learned Rules</button>
          </div>
        </div>
        <div class="ha-glass-card">
          <div class="ha-hero-eyebrow eyebrow-gap">Adaptive Learned Rules (${fmtNumber(rules.length)})</div>
          ${rules.length
            ? rules.map((r) => html`
                <div class="toggle-row">
                  <div>
                    ${renderStatusPill(r.suppressed ? "Suppressed" : "Tracking", r.suppressed ? "warn" : "neutral")}
                    <strong class="rule-title">${r.target_key}</strong> · ${r.sample_message}
                    <div class="meta-note">dismissals: ${fmtNumber(r.dismissals)}, invalid_closes: ${fmtNumber(r.invalid_closes)}</div>
                  </div>
                  <button class="ha-ui-btn" @click=${() => this._action({ type: "ha_sentinel/delete_learned_rule", signature: r.signature }, "Rule deleted.")}>Delete</button>
                </div>
              `)
            : html`<div class="muted-copy">No adaptive rules learned yet.</div>`}
        </div>
      </div>
    `;
  }

  protected render() {
    const s = this._snap?.stats;
    const findings = this._snap?.security_findings ?? [];
    const drafts = this._snap?.drafts ?? [];
    const q = this._query.trim().toLowerCase();
    const filteredFindings = findings.filter((f) => !q || `${f.title} ${f.domain} ${f.integration_name}`.toLowerCase().includes(q));

    const navItems: HaNavItem<"triage" | "updates" | "report" | "ecosystem" | "security">[] = [
      { id: "triage", label: "Triage & Issues", badge: drafts.length || undefined, icon: svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M19 3H5a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V5a2 2 0 0 0-2-2zm0 16H5v-3h3.56c.69 1.19 1.97 2 3.45 2s2.75-.81 3.45-2H19v3z"/></svg>` },
      { id: "updates", label: "Updates", icon: svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M21 10.12h-6.78l2.74-2.82c-2.73-2.7-7.15-2.8-9.88-.1-2.73 2.71-2.73 7.08 0 9.79s7.15 2.71 9.88 0C18.32 15.65 19 14.08 19 12.1h2c0 1.98-.88 4.55-2.64 6.29-3.51 3.48-9.21 3.48-12.72 0-3.5-3.47-3.53-9.11-.02-12.58s9.14-3.47 12.65 0L21 3v7.12z"/></svg>` },
      { id: "report", label: "Report", icon: svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M14 2H6c-1.1 0-2 .9-2 2v16c0 1.1.9 2 2 2h12c1.1 0 2-.9 2-2V8l-6-6zm-1 14h-2v-2h2v2zm0-4h-2V7h2v5z"/></svg>` },
      { id: "ecosystem", label: "Ecosystem", icon: svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2z"/></svg>` },
      { id: "security", label: "Security", badge: findings.length || undefined, icon: svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4z"/></svg>` },
    ];
    const icon = svg`<svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm-1 14l-3.5-3.5 1.41-1.41L11 12.17l4.59-4.58L17 9l-6 6z"/></svg>`;
    return html`
      ${renderHaTopBar({
        host: this,
        title: "HA Sentinel",
        icon,
        actions: html`
          <button class="ha-icon-btn" title="Security Scan" aria-label="Security Scan" ?disabled=${this._busy} @click=${() => this._action({ type: "ha_sentinel/run_security_scan" }, "Security scan finished.")}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M12 2L4 5v6.09c0 5.05 3.41 9.76 8 10.91 4.59-1.15 8-5.86 8-10.91V5l-8-3zm0 11h-2V7h2v6zm0 4h-2v-2h2v2z"/></svg>
          </button>
          <button class="ha-icon-btn" title="Re-scan" aria-label="Re-scan" ?disabled=${this._busy} @click=${() => this._action({ type: "ha_sentinel/scan_now" }, "Scan finished.")}>
            <svg class=${this._busy ? "ha-spin" : ""} width="20" height="20" viewBox="0 0 24 24" fill="currentColor"><path d="M17.65 6.35A7.958 7.958 0 0 0 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0 1 12 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z"/></svg>
          </button>
        `,
      })}
      <div class="ha-content">
        ${!this._snap
          ? renderSkeletonCards(4, 90)
          : html`
              ${this._tab !== "system"
                ? html`
                    ${renderHeroCard({
                      eyebrow: `Instance ${this._snap.instance_id || "default"}`,
                      value: `${s?.pending_drafts ?? 0} Pending Drafts`,
                      subtitle: `Submitted: ${s?.submitted ?? 0} · Suppressed: ${s?.suppressed ?? 0} · Security: ${s?.security_findings ?? 0}`,
                      badge: renderStatusPill(this._snap.options?.dry_run ? "Dry Run" : "Live", this._snap.options?.dry_run ? "warn" : "pos"),
                    })}
                    <div class="ha-kpi-grid">
                      <div class="ha-glass-card stat"><div class="v kpi-num">${fmtNumber(s?.pending_drafts ?? 0)}</div><div class="k kpi-lbl">Pending Drafts</div></div>
                      <div class="ha-glass-card stat"><div class="v kpi-num">${fmtNumber(s?.submitted ?? 0)}</div><div class="k kpi-lbl">Submitted</div></div>
                      <div class="ha-glass-card stat"><div class="v kpi-num">${fmtNumber(s?.security_findings ?? 0)}</div><div class="k kpi-lbl">Security Findings</div></div>
                      <div class="ha-glass-card stat"><div class="v kpi-num">${fmtNumber(s?.analytics_reports ?? 0)}</div><div class="k kpi-lbl">Analytics Reports</div></div>
                    </div>
                  `
                : nothing}
              ${this._tab === "security" && this._securitySubTab === "findings"
                ? renderSearchFilterBar({ query: this._query, placeholder: "Filter by repo, domain, or title...", onQueryChange: (v) => (this._query = v) })
                : nothing}
              ${this._tab === "triage"
                ? html`<ha-sentinel-triage-issues-tab
                    .hass=${this.hass}
                    .drafts=${drafts}
                    .trackedIssues=${this._snap.tracked_issues ?? []}
                    .targets=${this._snap.targets ?? []}
                    .dryRun=${Boolean(this._snap.options?.dry_run)}
                    @sentinel-action=${(e: CustomEvent<{ msg: Record<string, unknown>; okText: string }>) => this._action(e.detail.msg, e.detail.okText)}
                    @sentinel-refresh=${() => this._load()}
                  ></ha-sentinel-triage-issues-tab>`
                : this._tab === "updates"
                  ? html`<ha-sentinel-updates-tab .hass=${this.hass}></ha-sentinel-updates-tab>`
                  : this._tab === "report"
                  ? html`<ha-sentinel-report-tab
                      .hass=${this.hass}
                      .targets=${this._snap.targets ?? []}
                      .dryRun=${Boolean(this._snap.options?.dry_run)}
                      @issue-submitted=${() => this._load()}
                      @open-issue-tracker=${(e: CustomEvent<{ targetKey: string; query: string }>) => {
                        this._tab = "triage";
                        queueMicrotask(() => {
                          const tab = this.shadowRoot?.querySelector("ha-sentinel-triage-issues-tab") as any;
                          tab?.openIssueForTarget?.(e.detail.targetKey, e.detail.query);
                        });
                      }}
                    ></ha-sentinel-report-tab>`
                  : this._tab === "ecosystem"
                    ? this._renderEcosystemTab()
                    : this._tab === "security"
                      ? html`
                          <div class="ha-subtabs">
                            <button class="ha-subtab ${this._securitySubTab === "findings" ? "active" : ""}" @click=${() => (this._securitySubTab = "findings")}>Security Findings</button>
                            <button class="ha-subtab ${this._securitySubTab === "rules" ? "active" : ""}" @click=${() => (this._securitySubTab = "rules")}>Rules</button>
                          </div>
                          ${this._securitySubTab === "findings"
                            ? filteredFindings.length
                              ? filteredFindings.map((f) => this._renderFinding(f))
                              : renderEmptyState({ title: "No Security Findings", subtitle: "No compatibility or security alerts detected." })
                            : this._renderRulesTab()}
                        `
                      : html`
                            <div class="ha-subtabs">
                              <button class="ha-subtab ${this._sysTab === "config" ? "active" : ""}" @click=${() => this._openSystem("config")}>Integration Config</button>
                              <button class="ha-subtab ${this._sysTab === "about" ? "active" : ""}" @click=${() => this._openSystem("about")}>About & README</button>
                            </div>
                            ${this._sysTab === "config"
                              ? renderConfigView(repoMeta.domain, this._cfg, (k, v) => {
                                  const nextValues = { ...this._cfg.values, [k]: v };
                                  this._cfg = { ...this._cfg, values: nextValues, dirty: isFlowDirty(this._cfg.initialValues, nextValues) };
                                }, () => void this._saveConfig(), (eid) => void this._loadConfig(eid), this, {
                        meta: repoMeta,
                        hass: this.hass as any,
                        locale: (this.hass as any)?.locale?.language?.toLowerCase().startsWith("de") || (this.hass as any)?.language?.toLowerCase().startsWith("de") ? "de" : "en",
                        onToggleInfo: (key) =>
                          (this._cfg = {
                            ...this._cfg,
                            openInfoKeys: { ...this._cfg.openInfoKeys, [key]: !this._cfg.openInfoKeys?.[key] },
                          }),
                        onToggleSecret: (key) =>
                          (this._cfg = {
                            ...this._cfg,
                            revealedSecrets: { ...this._cfg.revealedSecrets, [key]: !this._cfg.revealedSecrets?.[key] },
                          }),
                        onSelectMenu: (nextStepId) => void this._saveConfig({ next_step_id: nextStepId }),
                        onBackStep: () => void this._loadConfig(this._cfg.selectedEntryId),
                        onOpenReadme: (sectionId) => {
                          this._about = { ...this._about, subTab: "readme", readmeSectionId: sectionId };
                          this._openSystem("about");
                        },
                        onReloadEntry: (eid) => void this._reloadEntry(eid),
                        onNavigateHa: (path) => navigateToHaPath(path),
                        onCopyDeepLink: (url) => { void navigator.clipboard?.writeText(url); },
                      })
                              : renderAboutView(repoMeta, this._about, (patch) => {
                                  this._about = { ...this._about, ...patch };
                                  syncPanelUrl({ tab: "system", sysTab: "about", aboutSubTab: this._about.subTab, readmeSectionId: this._about.readmeSectionId });
                                  if (patch.subTab === "issues" && !this._about.issues && !this._about.issuesLoading) void this._loadIssues();
                                }, () => void this._loadIssues(), {
                                  locale: (this.hass as any)?.locale?.language?.toLowerCase().startsWith("de") || (this.hass as any)?.language?.toLowerCase().startsWith("de") ? "de" : "en",
                                  onNavigateHa: (path) => navigateToHaPath(path),
                                  onCopyText: (text) => { void navigator.clipboard?.writeText(text); },
                                  onOpenSettings: () => this._openSystem("config"),
                                })}
                          `}
            `}
      </div>
      ${renderHaNav(navItems, this._tab === "system" ? "triage" : this._tab, (id) => (this._tab = id), "HA Sentinel sections", {
        active: this._tab === "system",
        label: "Config & About",
        onClick: () => this._openSystem(this._sysTab),
      })}
      ${renderToast(this._error || this._msg, this._error ? "err" : "ok", undefined, undefined, () => { this._error = ""; this._msg = ""; })}
    `;
  }
}
