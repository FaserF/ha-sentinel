export interface HassLike {
  callWS<T = unknown>(msg: Record<string, unknown>): Promise<T>;
  callService?(domain: string, service: string, data?: Record<string, unknown>): Promise<unknown>;
  states?: Record<string, { state: string; attributes: Record<string, unknown> }>;
  user?: { is_admin?: boolean };
}

export interface PendingDraft {
  draft_id: string;
  target_key: string;
  repo: string;
  title: string;
  severity: string;
  occurrences: number;
  first_seen: string;
  last_seen: string;
  body_preview: string;
}

export interface SecurityFinding {
  finding_id: string;
  domain: string;
  integration_name: string;
  repo: string | null;
  source: string;
  severity: string;
  title: string;
  summary: string;
  advisory_url: string;
  package: string;
  installed_version: string;
  fixed_version: string;
}

export interface LocalHint {
  category: string;
  target_key: string;
  hint: string;
  sample: string;
  at: string;
}

export interface EcosystemPair {
  integration: string;
  integration_name: string;
  integration_version: string;
  companions: Array<{
    target_key: string;
    name: string;
    version: string;
    channel: string;
  }>;
}

export interface LearnedRule {
  signature: string;
  target_key: string;
  sample_message: string;
  dismissals: number;
  invalid_closes: number;
  suppressed: boolean;
  updated_at: string;
}

export interface TargetSummary {
  target_key: string;
  name: string;
  short_name: string;
  domain: string;
  kind: string;
  repo: string;
  version: string;
  channel: string;
  enabled: boolean;
}

export interface IssueFormCheckboxOption {
  label: string;
  required: boolean;
}

export interface IssueFormField {
  id: string;
  type: "markdown" | "input" | "textarea" | "dropdown" | "checkboxes";
  label: string;
  description: string;
  placeholder: string;
  required: boolean;
  render: string;
  value: string | boolean[];
  options?: string[] | IssueFormCheckboxOption[];
}

export interface IssueFormTemplate {
  path: string;
  name: string;
  description: string;
  title: string;
  labels: string[];
  fields: IssueFormField[];
}

export interface IssueFormsResponse {
  target: TargetSummary;
  has_modern_forms: boolean;
  forms: IssueFormTemplate[];
}

export interface SimilarIssueHint {
  number: number;
  title: string;
  url: string;
  state: string;
}

export interface ManualIssuePreview {
  repo: string;
  title: string;
  body: string;
  labels: string[];
  replacements_count: number;
  leak_guard_passed: boolean;
  leak_guard_reasons: string[];
  similar_issues: SimilarIssueHint[];
  scrum_hub_url?: string;
  agy_panel_url?: string;
  default_target?: "github" | "scrum" | "both";
}

export interface ManualIssueSubmitResult {
  ok: boolean;
  target?: string;
  internal_only?: boolean;
  issue_key?: string;
  issue_number: number | null;
  issue_url: string;
  title: string;
}

export interface TrackedIssueSummary {
  repo: string;
  issue_number: number;
  issue_url: string;
  title: string;
  target_key: string;
  instance_id: string;
  created_at: string;
  resolved_notified: boolean;
}

export interface RepoIssueSummary {
  target_key: string;
  repo: string;
  number: number;
  title: string;
  state: string;
  html_url: string;
  author: string;
  created_at: string;
  updated_at: string;
  comments_count: number;
  labels: Array<{ name: string; color: string }>;
  is_tracked_by_instance: boolean;
  tracked_at: string | null;
  body_preview: string;
}

export interface RepoIssueDetail extends RepoIssueSummary {
  body: string;
  comments: Array<{
    id: number;
    author: string;
    created_at: string;
    body: string;
    html_url: string;
  }>;
}

export interface ReactionCommentResult {
  ok: boolean;
  preview_only: boolean;
  dry_run: boolean;
  body: string;
  comment_url?: string;
  replacements_count?: number;
  leak_guard_passed: boolean;
  leak_guard_reasons: string[];
}

export interface SentinelSnapshot {
  instance_id: string;
  profiles: string[];
  stats: {
    scanned: number;
    submitted: number;
    suppressed: number;
    pending_drafts: number;
    security_findings: number;
    analytics_reports: number;
    last_scan: string | null;
    last_security_scan: string | null;
  };
  drafts: PendingDraft[];
  security_findings: SecurityFinding[];
  classification_counts?: Record<string, number>;
  local_hints?: LocalHint[];
  ecosystem_pairs?: EcosystemPair[];
  targets?: TargetSummary[];
  learned_rules?: LearnedRule[];
  tracked_issues?: TrackedIssueSummary[];
  options: {
    dry_run: boolean;
    require_approval: boolean;
    strict_entropy_guard: boolean;
    security_scan_enabled: boolean;
    min_severity: string;
    sidebar_panel: boolean;
  };
}
