// Shapes of the Vel API v1 responses used by the dashboard. They mirror the Go structs (see docs/*-api.md).

export type Role = "owner" | "admin" | "member" | "viewer";
export type Severity = "minor" | "major" | "critical";
export type IncidentState = "open" | "acknowledged" | "mitigated" | "resolved";

export interface Membership {
  tenant_id: string;
  name: string;
  role: Role;
}

export interface Profile {
  email: string;
  memberships: Membership[];
  totp_enabled: boolean;
  passkeys: number;
}

export interface Me {
  kind: "session";
  user_id: string;
  profile: Profile;
  tenant_id: string | null;
  role: Role;
  csrf_token: string;
  fresh: boolean;
}

export interface MonitorState {
  status: string;
  since: string;
}

export interface Monitor {
  id: string;
  name: string;
  type: "http" | "keyword" | "ssl" | "tcp" | "heartbeat";
  target: string;
  interval_s: number;
  timeout_s: number;
  config: Record<string, unknown>;
  regions: string[];
  paused: boolean;
  created_at: string;
  updated_at: string;
  state?: MonitorState;
  last_ping_at?: string;
  ping_token?: string;
}

export interface CheckResult {
  checked_at: string;
  region: string;
  ok: boolean;
  status_code: number | null;
  latency_ms: number | null;
  ttfb_ms: number | null;
  error_class: string | null;
  cert_not_after: string | null;
}

export interface RegionUptime {
  region: string;
  checks: number;
  ok: number;
}

export interface Uptime {
  hours: number;
  checks: number;
  ok: number;
  uptime_pct: number | null;
  avg_latency_ms: number | null;
  p95_latency_ms: number | null;
  by_region: RegionUptime[];
}

export interface Incident {
  id: string;
  monitor_id: string | null;
  title: string;
  severity: Severity;
  state: IncidentState;
  source: "monitor" | "manual";
  owner_user_id: string | null;
  opened_at: string;
  acknowledged_at: string | null;
  mitigated_at: string | null;
  resolved_at: string | null;
}

export interface IncidentEvent {
  id: string;
  at: string;
  actor_kind: "user" | "api" | "link" | "system";
  actor_id: string | null;
  kind: string;
  body: string;
}

export interface IncidentDetail extends Incident {
  events: IncidentEvent[];
}

export interface Postmortem {
  incident_id: string;
  draft: string;
  root_cause: string;
  impact: string;
  action_items: { title: string; owner_user_id?: string; due_date?: string; done: boolean }[];
  published: boolean;
  updated_at: string;
}

export interface Member {
  user_id: string;
  email: string;
  role: Role;
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  role: Role;
  scopes: string[];
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
}

export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface Channel {
  id: string;
  name: string;
  kind: "email" | "telegram" | "slack" | "webhook";
  summary: string;
  verified: boolean;
  verified_at: string | null;
  created_at: string;
  signing_secret?: string;
}

export interface AlertRoute {
  id: string;
  monitor_id: string | null;
  channel_id: string | null;
  policy_id: string | null;
  min_severity: Severity;
}

export interface Delivery {
  id: string;
  incident_id: string | null;
  channel_id: string;
  kind: string;
  status: "pending" | "sent" | "failed" | "suppressed";
  attempts: number;
  last_error: string | null;
  created_at: string;
  sent_at: string | null;
}

export interface MaintenanceWindow {
  id: string;
  name: string;
  starts_at: string;
  ends_at: string;
  recurrence: "none" | "weekly";
  suppress_alerts: boolean;
  monitor_ids: string[];
  active: boolean;
  created_at: string;
}

export interface Person {
  user_id: string;
  email: string;
}

export interface Schedule {
  id: string;
  name: string;
  time_zone: string;
  rotation: { start_at: string; shift_hours: number; handoff_time: string; members: Person[] } | null;
  overrides: { id: string; user_id: string; starts_at: string; ends_at: string }[];
  on_call: { user_id: string | null; source?: "rotation" | "override"; until?: string };
}

export interface Shift {
  user_id: string;
  start: string;
  end: string;
}

export interface EscalationStep {
  target_kind: "schedule" | "user" | "channel";
  target_id: string;
  wait_minutes: number;
}

export interface EscalationPolicy {
  id: string;
  name: string;
  steps: EscalationStep[];
}

export interface StatusComponent {
  id: string;
  monitor_id: string;
  display_name: string;
  position: number;
}

export interface StatusDomain {
  id: string;
  hostname: string;
  verified: boolean;
  verified_at: string | null;
  last_checked_at: string | null;
  verification?: { record_type: string; name: string; value: string };
}

export interface StatusPage {
  id: string;
  slug: string;
  title: string;
  is_public: boolean;
  created_at: string;
  components: StatusComponent[];
  domains: StatusDomain[];
}

export interface PublicUpdate {
  id: string;
  incident_id: string;
  status: "investigating" | "identified" | "monitoring" | "resolved";
  headline: string;
  body: string;
  published_at: string;
}

export interface AuditEntry {
  tenant_id: string;
  seq: number;
  at: string;
  actor_kind: string;
  actor_id: string;
  action: string;
  resource: string;
  entry_hash: string;
}

export interface AuditReport {
  ok: boolean;
  entries: number;
  head: { seq: number; hash: string };
  problem?: { seq: number; reason: string };
  anchors: { hours_checked: number; hours_anchored_in_bitcoin: number; issues: { hour: string; kind: string; detail: string }[] };
}

export interface SecurityVerification {
  method: "dns_txt" | "http_file";
  record_type?: string;
  name?: string;
  value: string;
  path?: string;
}

export interface SecurityDomain {
  id: string;
  hostname: string;
  method: "dns_txt" | "http_file";
  verified: boolean;
  verified_at: string | null;
  last_checked_at: string | null;
  created_at: string;
  dns_record_types: string[];
  port_check_enabled: boolean;
  open_findings: number;
  header_score: number | null;
  tls_grade: string | null;
  domain_expires_at: string | null;
  verification?: SecurityVerification;
}

export interface SecurityRule {
  id: string;
  severity: string;
  title: string;
  detail?: string;
  points?: number;
}

export interface SecurityDetail {
  domain: SecurityDomain;
  dns: { taken_at: string; records: Record<string, string[]> } | null;
  tls: { taken_at: string; grade: string; details: { score: number; rules: SecurityRule[] } } | null;
  headers: { taken_at: string; score: number; details: { rules: SecurityRule[] } } | null;
  expiry: { registrable: string; expires_at: string; registrar: string | null; checked_at: string } | null;
  certificates: { serial: string; issuer: string; not_before: string | null; names: string[]; baseline: boolean }[];
  ports: { taken_at: string; open: number[] } | null;
  urls: { id: string; path: string; mode: "static" | "dynamic"; status: number | null; seen_at: string | null }[];
  schedule: { check: string; last_run_at: string | null; last_ok: boolean | null; last_error: string | null; next_run_at: string }[];
}

export type FindingStatus = "open" | "acknowledged" | "resolved" | "false_positive";

export interface SecurityFinding {
  id: string;
  domain_id: string;
  hostname: string;
  source: string;
  rule: string;
  severity: "low" | "medium" | "high";
  title: string;
  evidence: { detail?: string } & Record<string, unknown>;
  auto_resolve: boolean;
  status: FindingStatus;
  first_seen_at: string;
  last_seen_at: string;
  status_note: string | null;
}

export interface SecuritySettings {
  min_severity: "low" | "medium" | "high";
  digest_enabled: boolean;
  channel_ids: string[];
}

export interface SecurityDigest {
  id: string;
  period_start: string;
  body: { summary: string };
}

export interface BrowserVariable {
  name: string;
  is_secret: boolean;
}

export interface BrowserCheck {
  id: string;
  name: string;
  domain_id: string;
  hostname: string;
  definition: { steps: BrowserStep[] };
  interval_s: number;
  timeout_s: number;
  regions: string[];
  paused: boolean;
  next_run_at: string;
  last_run_at: string | null;
  last_ok: boolean | null;
  variables: BrowserVariable[];
  created_at: string;
}

export interface BrowserStep {
  action: string;
  path?: string;
  selector?: string;
  value?: string;
  key?: string;
  text?: string;
  contains?: string;
  ms?: number;
}

export interface BrowserRun {
  id: string;
  region: string;
  started_at: string;
  ok: boolean;
  duration_ms: number | null;
  ttfb_ms: number | null;
  lcp_ms: number | null;
  cls: number | null;
  failed_step: number | null;
  error: string | null;
  steps: { index: number; action: string; ok: boolean; ms: number; error?: string }[];
  has_screenshot: boolean;
}

export interface BillingLimits {
  monitors: number;
  min_interval_s: number;
  status_pages: number;
  members: number;
  synthetic_checks: number;
  security_domains: number;
}

export interface BillingSummary {
  plan: string;
  plan_name: string;
  limits: BillingLimits;
  usage: Omit<BillingLimits, "min_interval_s">;
  over_limit: string[];
  status: "none" | "incomplete" | "trialing" | "active" | "past_due" | "unpaid" | "canceled";
  current_period_end: string | null;
  cancel_at_period_end: boolean;
  past_due_since: string | null;
  grace_ends_at: string | null;
  plans: { id: string; name: string; limits: BillingLimits; available: boolean; current: boolean }[];
  billing_configured: boolean;
  has_customer: boolean;
}

export interface InsightFinding {
  id: string;
  severity: "info" | "low" | "medium" | "high";
  monitor_id?: string;
  monitor?: string;
  title: string;
  detail: string;
  inputs: Record<string, unknown>;
}

export interface InsightMonitor {
  id: string;
  name: string;
  type: string;
  paused: boolean;
  checks: number;
  success_rate: number | null;
  uptime: number | null;
  downtime_minutes: number;
  incidents: number;
  mttr_minutes: number | null;
  p50_typical_ms: number | null;
  p95_typical_ms: number | null;
  p95_worst_ms: number | null;
  last_incident_at: string | null;
}

export interface InsightReport {
  period: { from: string; to: string; days: number };
  slo: number;
  totals: { monitors: number; incidents: number; downtime_minutes: number; mttr_minutes: number | null; uptime: number | null; findings: number };
  monitors: InsightMonitor[];
  insights: InsightFinding[];
  clusters: { start: string; end: string | null; monitors: string[]; shared_host?: string; detail: string }[];
  expiries: { kind: "certificate" | "domain"; subject: string; expires_at: string; days_left: number; severity: string }[];
  synthetic: { id: string; name: string; runs: number; failures: number; fail_rate: number }[];
  notes: string[];
}

export interface InsightDay {
  date: string;
  checks: number;
  success_rate: number | null;
  p95_ms: number | null;
  downtime_minutes: number;
}

export interface InsightAnnotation {
  kind: "incident" | "maintenance";
  title: string;
  start: string;
  end: string | null;
  note?: string;
}

export interface InsightTrend {
  period: { from: string; to: string; days: number };
  monitor: string;
  days: InsightDay[];
  annotations: InsightAnnotation[];
}

export interface TeamState {
  status: "active" | "deleting";
  deletion_requested_at: string | null;
  purge_after: string | null;
  slug: string;
  name: string;
}
