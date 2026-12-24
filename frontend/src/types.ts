export type Role = "viewer" | "analyst" | "admin";
export type Origin = "synthetic" | "lab";
export type VerdictName =
  | "PREVENTED" | "DETECTED" | "DETECTED_LATE" | "POSSIBLY_DETECTED"
  | "MISSED_NO_RULE" | "MISSED_RULE_FAILED" | "MISSED_ALERT_NOT_RAISED"
  | "TELEMETRY_PARTIAL" | "TELEMETRY_MISSING" | "INSUFFICIENT_EVIDENCE" | "EXECUTION_FAILED" | "NOT_EXECUTED";
export type Execution = "EXECUTED" | "EXECUTION_FAILED" | "PREVENTED" | "NOT_EXECUTED" | "UNKNOWN";
export type Conclusion =
  | "PREVENTED" | "DETECTED" | "POSSIBLY_DETECTED" | "NOT_DETECTED" | "INSUFFICIENT_EVIDENCE" | "EXECUTION_FAILED" | "NOT_EXECUTED";

export interface User { id: string; username: string; role: Role }
export interface Me { user: User; csrf_token: string }
export interface Page<T> { items: T[]; total: number }
export interface Meta { version: string; attack_version: string; runs: Record<Origin, number> }

export interface Metrics {
  expectations: number; executed: number; observed: number; judged: number; detected: number;
  possibly_detected: number; prevented: number;
  detection_rate: number | null; telemetry_rate: number | null;
  median_latency_seconds: number | null; mean_quality: number | null;
  verdicts: Record<VerdictName, number>;
}

export interface RunRow {
  id: string; campaign_id: string | null; simulation_id: string; simulation_name: string; mode: string;
  data_origin: Origin; status: string; status_reason: string; host: string; marker: string;
  options: Record<string, unknown>; started_at: string | null; ended_at: string | null;
  clock_skew_seconds: number | null; agent_pid: number | null; authorization_id: string | null;
  execution: Execution | null; verdict: VerdictName | null; evaluated_at: string | null; created_at: string; created_by: string;
}
/** Work the server does after it has answered: judging runs, fetching from Wazuh, running campaigns. */
export interface Job {
  id: string; kind: string; label: string; state: "queued" | "running" | "done" | "failed"; done: number; total: number;
  error: string; result: JobResult | null;
}
export interface JobResult {
  events?: number; alerts?: number;
  evaluated?: { run_id: string; before: VerdictName | null; after: VerdictName | null; error: string | null }[];
}

export interface ChainLink { link: string; state: "ok" | "broken" | "skipped" | "unknown" | "failed" | "prevented" }
export interface Failure {
  selection: string; item: string; field: string | null; reason: string; expected: string[];
  expected_total: number; actual: unknown; event_id?: string;
}
export interface TelemetryCheck {
  id: string; description: string; feed: string; status: "satisfied" | "too_few" | "absent" | "feed_silent";
  needed: number; found: number; required: boolean; event_ids: string[]; method: string | null;
  confidence: number | null; feed_events: number; last_seen: string | null; unrelated: number; closest: Failure[];
}
export interface Explanation {
  kind: string; label: string; matched: boolean; children?: Explanation[]; field?: string | null;
  expected?: string[]; expected_total?: number; actual?: unknown; source_field?: string | null; reason?: string;
}
export interface RuleFinding {
  rule_id: string; title: string; version: number; enabled: boolean; relation: string;
  outcome: "matched" | "failed" | "different_behaviour" | "logsource_absent";
  event_id: string | null; score: number; failures: Failure[]; explanation: Explanation | null;
}
export interface Quality { score: number; components: Record<string, { points: number; max: number }> }

export interface VerdictRow {
  id: string; run_id: string; simulation_id: string; technique: string; expectation_id: string; description: string;
  verdict: VerdictName; conclusion: Conclusion; reason: string; summary: string; latency_seconds: number | null; max_latency_seconds: number;
  quality_score: number | null; flags: string[]; created_at: string;
}
export interface VerdictListItem extends VerdictRow { host: string; started_at: string; simulation_name: string }
export interface VerdictDetail extends VerdictRow {
  chain: ChainLink[]; telemetry: TelemetryCheck[]; rules: RuleFinding[]; event_ids: string[]; alert_ids: string[];
  notes: string[]; quality: Quality | null;
}

export interface EventRow {
  id: string; data_origin: Origin; timestamp: string; ingested_at: string; host: string; source: string;
  service: string | null; categories: string[]; summary: string;
}
export interface RunEvent extends EventRow { method: string; confidence: number; outside_window: boolean }
export interface EventDetail extends EventRow {
  product: string | null; fields: Record<string, unknown>; ecs: Record<string, unknown>; raw: unknown;
  parser: string; parser_version: string;
}
export interface AlertRow {
  id: string; data_origin: Origin; timestamp: string; ingested_at: string; host: string; source: string;
  rule_ref: string; rule_name: string; sigma_id: string | null; severity: string; techniques: string[];
  event_ids: string[]; pid: number | null; image: string | null; user: string | null;
}
export interface RunAlert extends AlertRow { role: "evidence" | "duplicate" | "incorrect" | "related" }

export type SuggestionKind =
  | "enable_source" | "check_filter" | "enable_rule" | "revise_rule" | "new_rule" | "fix_alerting" | "reduce_latency";
export interface Suggestion {
  id: string; run_id: string; kind: SuggestionKind; expectation_id: string; technique: string; title: string;
  rationale: string; content: string; content_kind: string; event_ids: string[]; alert_ids: string[];
  rule_ids: string[];
  validation: {
    status: "validated_offline" | "needs_review" | "not_applicable"; run_hits: number; baseline_hits: number;
    baseline_events: number; baseline_examples: string[]; notes: string[];
  };
  status: "open" | "accepted" | "dismissed"; created_at: string; decided_at: string | null; decided_by: string | null;
  decision_note: string; rule_id: string | null; rule_version: number | null;
}
export interface SuggestionListItem extends Suggestion {
  simulation_name: string; data_origin: Origin; campaign_id: string | null;
}
export interface Accepted extends Suggestion {
  rule: { id: string; title: string; enabled: boolean; active_version: number; latest_version: number } | null;
}

export interface RunDetail extends RunRow {
  job: Job | null;
  campaign_name: string | null;
  simulation: { technique: string; technique_name: string; tactics: string[]; platform: string; description: string };
  findings: {
    duplicates?: { rule_name: string; entity: string | null; first_alert_id: string; duplicate_ids: string[] }[];
    blocks?: { event_id: string; control: string; detail: string; method: string; confidence: number; confirmed: boolean }[];
    incorrect?: { alert_id: string; rule_name: string; kind: string; detail: string }[];
  };
  steps: { at: string; name: string; status: string; detail: string }[];
  verdicts: VerdictDetail[]; events: RunEvent[]; events_total: number; alerts: RunAlert[]; suggestions: Suggestion[];
}

export interface Simulation {
  id: string; name: string; technique: string; technique_name: string; tactics: string[]; platform: string;
  origin: "builtin" | "custom"; current_version: number; archived: boolean; description: string; synthetic: boolean;
  lab_agent: { test_id: string; sha256: string } | null; expectations: number;
  latest?: { expectation_id: string; verdict: VerdictName; run_id: string }[];
}
export interface SimulationDetail extends Simulation {
  source: string; digest: string; references: string[]; related_techniques: string[];
  expected_telemetry: {
    id: string; description: string; category: string | null; service: string | null; min_count: number;
    required: boolean; match: Record<string, unknown>;
  }[];
  expected_detections: {
    id: string; description: string; rules: string[]; techniques: string[]; max_latency_seconds: number; severity: string;
  }[];
  versions: { number: number; digest: string; created_at: string; created_by: string }[];
}
export interface Atomic {
  guid: string; name: string; technique: string; source_technique: string; description: string; platforms: string[];
  executor: string; elevation_required: boolean; has_cleanup: boolean; arguments: string[]; command_sha256: string;
  source_url: string; commit: string;
}

export interface SyntheticOptions {
  drop_feeds: string[]; rename_binary: boolean; alert_delay_seconds: number; duplicate_alerts: number;
  suppress_alerts: boolean; stray_alert: boolean; noise: number; clock_skew_seconds: number; fail_execution: boolean;
  program_error: boolean; blocked: boolean; bare_alerts: boolean;
}
export interface Campaign {
  id: string; name: string; description: string; seed: number; data_origin: Origin; parent_id: string | null;
  created_at: string; created_by: string;
}
export interface CampaignListItem extends Campaign { runs: number; metrics: Metrics }
export interface CampaignDetail extends Campaign {
  job: Job | null;
  items: { simulation_id: string; host: string; options: SyntheticOptions }[]; metrics: Metrics;
  verdicts: (VerdictRow & { host: string; started_at: string; options: Record<string, unknown> })[];
  reruns: { id: string; name: string; created_at: string }[]; open_suggestions: number;
}
export type Change = "regressed" | "improved" | "changed" | "removed" | "added" | "unchanged";
export interface Side {
  run_id: string; verdict: VerdictName; summary: string; latency_seconds: number | null; quality_score: number | null;
}
export interface Comparison {
  before: Metrics & { id: string; name: string; created_at: string };
  after: Metrics & { id: string; name: string; created_at: string };
  same_setup: boolean; changes: Record<Change, number>;
  items: {
    simulation_id: string; technique: string; expectation_id: string; description: string; change: Change;
    before: Side | null; after: Side | null;
  }[];
}

export interface Rule {
  id: string; title: string; level: string; origin: "sigmahq" | "import" | "suggestion"; logsource: string;
  techniques: string[]; enabled: boolean; active_version: number; latest_version: number; created_at: string;
  updated_at: string;
}
export interface RuleVersion {
  number: number; source: string; digest: string; note: string; created_at: string; created_by: string;
  suggestion_id: string | null;
}
export interface RuleDetail extends Rule {
  description: string; author: string; status: string; field_names: string[]; falsepositives: string[];
  references: string[]; license: string; warnings: string[]; versions: RuleVersion[];
}
export interface RuleCheck {
  id: string; title: string; level: string; status: string; field_names: string[]; techniques: string[];
  warnings: string[]; condition_texts: string[]; logsource: string;
}
export interface BenchResult {
  events: number; applicable: number; matched: number;
  results: { event_id: string; timestamp: string; host: string; matched: boolean; summary: string; explanation: Explanation }[];
}

export type CoverageState =
  | "no_rule" | "rule_only" | "telemetry_gap" | "validated_failing" | "possibly_detected" | "validated_prevented" | "validated_detected";
export interface Coverage {
  technique: string; state: CoverageState; rules_enabled: number; rules_total: number;
  verdicts: Record<string, number>; run_ids: string[];
}
export interface Cell { id: string; name: string; coverage: Coverage | null }
export interface MatrixData {
  version: string; states: Record<CoverageState, { label: string; description: string }>;
  summary: Record<CoverageState, number>;
  tactics: { id: string; name: string; techniques: (Cell & { children: Cell[] })[] }[];
}
export interface Snapshot {
  id: string; name: string; created_at: string; created_by: string; attack_version: string; origin: Origin;
  summary: Record<CoverageState, number>;
}
export interface SnapshotDiff {
  before: { id: string; name: string }; after: { id: string; name: string };
  changes: { technique: string; name: string; before: CoverageState; after: CoverageState }[];
}

export interface Overview {
  metrics: Metrics; coverage: Record<CoverageState, number>; rules: { enabled: number; total: number };
  events: number; alerts: number; suggestions: Partial<Record<SuggestionKind, number>>; recent_runs: RunRow[];
  gaps: {
    run_id: string; simulation_id: string; technique: string; technique_name: string; verdict: VerdictName;
    summary: string;
  }[];
  gaps_total: number; trend: { id: string; name: string; created_at: string; metrics: Metrics }[];
}

export interface Batch {
  id: string; at: string; channel: string; label: string; parser: string; records: number; events: number;
  alerts: number; duplicates: number; error_count: number; errors: { record: number; message: string }[];
  created_by: string;
}
export interface Ingested extends Batch { job: Job | null }
export interface SourceRow {
  data_origin: Origin; host: string; source: string; service: string | null; events: number;
  first_event_at: string; last_event_at: string; last_ingest_at: string;
}

export interface Target {
  id: string; hostname: string; platform: string; description: string; lab_confirmed: boolean; active: boolean;
  created_at: string; created_by: string;
}
export interface Authorization {
  id: string; statement: string; issued_by: string; targets: string[]; techniques: string[]; not_before: string;
  expires_at: string; created_at: string; revoked_at: string | null; revoked_by: string | null;
}
export interface Agent {
  id: string; name: string; created_at: string; created_by: string; revoked_at: string | null;
  last_seen_at: string | null; version: string; reported_hostname: string; execute_enabled: boolean;
  clock_skew_seconds: number | null; target: { id: string; hostname: string; platform: string; active: boolean };
}
export interface Token {
  id: string; name: string; created_at: string; created_by: string; last_used_at: string | null;
  revoked_at: string | null;
}
export interface Account {
  id: string; username: string; role: Role; active: boolean; created_at: string; last_login_at: string | null;
}
export interface AuditEntry {
  id: number; at: string; actor: string; action: string; object_type: string; object_id: string; outcome: string;
  details: Record<string, unknown>; ip: string; request_id: string;
}
