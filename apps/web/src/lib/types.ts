export type RoleName = "owner" | "admin" | "developer";
export type SeverityLevel = "critical" | "high" | "medium" | "low";
export type FindingStatus = "open" | "in_review" | "resolved" | "accepted_risk" | "false_positive";
export type FindingType = "vulnerability" | "secret";
export type ScanStatus = "queued" | "running" | "completed" | "failed";
export type RemediationStatus =
  | "queued"
  | "validating"
  | "ready_for_review"
  | "needs_review"
  | "approved"
  | "rejected"
  | "pull_request_opened"
  | "failed";

export interface ApiEnvelope<T> {
  data: T;
  meta?: {
    total: number;
    limit: number;
    offset: number;
  };
}

export interface ApiErrorBody {
  error: {
    code: string;
    message: string;
    details?: Array<{ field: string; message: string; code: string }> | unknown;
  };
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  role?: RoleName;
  member_count?: number;
  created_at: string;
  updated_at: string;
}

export interface AuthPayload {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  user: User;
  organizations: Organization[];
}

export interface SessionInfo {
  id: string;
  created_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
  last_used_at: string | null;
}

export interface OrgMember {
  id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: RoleName;
  is_active: boolean;
  last_login_at: string | null;
  joined_at: string;
  is_self: boolean;
}

export interface Invitation {
  id: string;
  organization_id: string;
  email: string;
  role: "admin" | "developer";
  expires_at: string;
  accepted_at: string | null;
  created_at: string;
  token?: string;
  delivery?: string;
}

export interface AuditLog {
  id: string;
  organization_id: string | null;
  actor_user_id: string | null;
  actor_email: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface ProjectCounts {
  repositories: number;
  open_findings: number;
  critical_findings: number;
  high_findings: number;
}

export interface Project {
  id: string;
  organization_id: string;
  name: string;
  description: string;
  counts?: ProjectCounts;
  created_at: string;
  updated_at: string;
}

export interface ScanSummary {
  id: string;
  organization_id: string;
  project_id: string;
  repository_id: string;
  repository_name?: string;
  project_name?: string;
  status: ScanStatus;
  trigger: string;
  error_code: string | null;
  error_message: string | null;
  package_count: number;
  finding_count: number;
  severity_counts: Record<string, number>;
  duration_ms: number | null;
  queued_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
}

export interface ScanDetail extends ScanSummary {
  stats: Record<string, unknown>;
  scanner_versions: Record<string, Record<string, unknown>>;
  warnings: string[];
  manifest_summary: Record<string, unknown>;
  license_summary: Record<string, unknown>;
  requested_by_user_id: string | null;
}

export interface ScanLog {
  id: string;
  scan_id: string;
  level: string;
  message: string;
  created_at: string;
}

export interface Repository {
  id: string;
  organization_id: string;
  project_id: string;
  name: string;
  source_type: string;
  source_url: string | null;
  default_branch: string | null;
  provider_full_name: string | null;
  archive_sha256: string | null;
  archive_size_bytes: number | null;
  has_archive: boolean;
  last_scan_at: string | null;
  created_at: string;
  updated_at: string;
  latest_scan: ScanSummary | null;
}

export interface PackageRecord {
  id: string;
  scan_id: string;
  ecosystem: string;
  name: string;
  raw_name: string | null;
  version: string | null;
  version_spec: string | null;
  purl: string | null;
  locations: string[];
  licenses: string[];
  license_category: string;
  license_review_required: boolean;
  direct: boolean | null;
  scope: string | null;
}

export interface SbomRecord {
  id: string;
  scan_id: string;
  project_id?: string;
  format: string;
  spec_version: string;
  sha256: string;
  package_count: number;
  generator: Record<string, unknown>;
  document?: Record<string, unknown>;
  created_at: string;
}

export interface SecretInfo {
  rule_id?: string;
  description?: string;
  file_path?: string;
  file?: string;
  line?: number;
  end_line?: number;
  match?: string;
  entropy?: number | null;
  fingerprint?: string;
  [key: string]: unknown;
}

export interface FindingSummary {
  id: string;
  organization_id: string;
  project_id: string;
  repository_id: string;
  scan_id: string;
  finding_type: FindingType;
  finding_key: string;
  title: string;
  package_ecosystem: string | null;
  package_name: string | null;
  package_version: string | null;
  purl: string | null;
  advisory_id: string | null;
  severity_label: string | null;
  cvss_score: number | null;
  cvss_vector: string | null;
  risk_score: number | null;
  risk_severity: SeverityLevel;
  fixed_versions: string[];
  locations: Array<string | Record<string, unknown>>;
  status: FindingStatus;
  is_current: boolean;
  first_seen_at: string | null;
  last_seen_at: string | null;
  resolved_at: string | null;
  created_at: string;
  secret?: SecretInfo | null;
  repository_name?: string;
  project_name?: string;
}

export interface RiskFactorDetail {
  value?: number;
  score?: number;
  weight?: number;
  contribution?: number;
  source?: string;
  unknown?: boolean;
  detail?: string;
  [key: string]: unknown;
}

export interface RiskFactors {
  model_version?: string;
  formula?: string;
  flags?: string[];
  factors?: Record<string, RiskFactorDetail>;
  severity?: RiskFactorDetail;
  exploitability?: RiskFactorDetail;
  exposure?: RiskFactorDetail;
  criticality?: RiskFactorDetail;
  [key: string]: unknown;
}

export interface AiCitation {
  evidence_id?: string;
  kind?: string;
  title?: string;
  source?: string;
  url?: string | null;
}

export interface AiAnalysis {
  id: string;
  finding_id: string | null;
  scope: string;
  question: string | null;
  provider: string;
  model: string | null;
  mode: string;
  status: string;
  analysis: {
    summary?: string;
    impact?: string;
    why_prioritized?: string;
    recommendations?: string[];
    remediation_options?: string[];
    unknowns?: string[];
    confidence?: string;
    human_review_required?: boolean;
    notice?: string;
    [key: string]: unknown;
  };
  citations: AiCitation[];
  error_code: string | null;
  error_message: string | null;
  latency_ms: number | null;
  prompt_tokens: number | null;
  completion_tokens: number | null;
  created_at: string;
  evidence_map?: Record<
    string,
    {
      finding_id?: string;
      title?: string;
      advisory_id?: string | null;
      package_name?: string | null;
      risk_score?: number | null;
      risk_severity?: string;
      [key: string]: unknown;
    }
  >;
}

export interface Remediation {
  id: string;
  organization_id: string;
  finding_id: string;
  requested_by_user_id: string | null;
  status: RemediationStatus;
  strategy: string;
  ecosystem: string | null;
  package_name: string | null;
  current_version: string | null;
  target_version: string | null;
  manifest_path: string | null;
  fixed_versions: string[];
  candidate_selection: Record<string, unknown>;
  patch: {
    unified_diff?: string;
    files?: string[];
    [key: string]: unknown;
  } | null;
  compatibility: Record<string, unknown>;
  security_rescan: Record<string, unknown>;
  validation_error: string | null;
  approved_by_user_id: string | null;
  approved_at: string | null;
  rejected_by_user_id: string | null;
  rejected_at: string | null;
  decision_note: string | null;
  pull_request: {
    number?: number;
    url?: string;
    repository?: string;
    head?: string;
    base?: string;
    [key: string]: unknown;
  } | null;
  created_at: string;
  updated_at: string;
}

export interface FindingDetail extends FindingSummary {
  description: string | null;
  aliases: string[];
  advisory: Record<string, unknown> | null;
  risk_factors: RiskFactors;
  risk_explanation: string | null;
  status_changed_by_user_id: string | null;
  updated_at: string;
  latest_analysis: AiAnalysis | null;
  latest_remediation: Remediation | null;
  scan?: {
    id: string;
    status: string;
    scanner_versions: Record<string, Record<string, unknown>>;
    warnings: string[];
    completed_at: string | null;
  };
}

export interface SecurityReport {
  id: string;
  organization_id: string;
  project_id: string | null;
  scan_id: string | null;
  finding_id: string | null;
  type: "scan_summary" | "project_report" | "finding_report";
  format: "json" | "pdf";
  status: string;
  filename: string;
  sha256: string;
  size_bytes: number;
  summary: Record<string, unknown>;
  generated_by_user_id: string | null;
  created_at: string;
  download_url: string;
}

export interface DashboardSummary {
  organization: Organization;
  projects: { total: number };
  repositories: { total: number };
  scans: {
    total: number;
    by_status: Record<string, number>;
    completed: number;
    running: number;
    queued: number;
    failed: number;
  };
  findings: {
    current_total: number;
    open: number;
    by_severity: Record<SeverityLevel, number>;
    by_type: Record<string, number>;
    top: Array<{
      id: string;
      title: string;
      finding_type: FindingType;
      risk_score: number;
      risk_severity: SeverityLevel;
      package_name: string | null;
      package_version: string | null;
      advisory_id: string | null;
      status: FindingStatus;
      repository_name: string;
    }>;
  };
  packages: {
    total: number;
    license_categories: Record<string, number>;
    license_review_required: number;
  };
  remediations: {
    by_status: Record<string, number>;
    pending_review: number;
  };
  recent_scans: ScanSummary[];
  generated_at: string;
  has_any_data: boolean;
}

export interface AnalystStatus {
  llm_configured: boolean;
  provider: string;
  configured_provider: string;
  model: string | null;
  mode: "llm" | "deterministic";
  notice: string;
}

export interface GitHubInstallation {
  id: string;
  provider: string;
  installation_id: string;
  account_login: string;
  status: string;
  has_token: boolean;
  token_expires_at: string | null;
  details: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface IntegrationsStatus {
  github: {
    app_configured: boolean;
    missing_configuration: string[];
    api_base_url: string;
    installations: GitHubInstallation[];
    capabilities: {
      import_private_repository: boolean;
      open_pull_request: boolean;
      webhook_events: boolean;
    };
    notice: string;
  };
  llm: {
    configured: boolean;
    provider: string;
    model: string | null;
    mode: "llm" | "deterministic";
    base_url_configured: boolean;
    notice: string;
  };
  scanners: {
    checked: boolean;
    binaries: Record<string, Record<string, unknown>>;
    native_fallback_allowed: boolean;
    note: string;
  };
  email: {
    smtp_configured: boolean;
    notice: string;
    password_reset_token_exposed: boolean;
  };
  checked_at: string;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  version: string;
  environment: string;
  time: string;
  checks: {
    database: { ok: boolean; error?: string };
    redis: { ok: boolean; error?: string };
  };
  llm_mode: "llm" | "deterministic";
  github_configured: boolean;
}
