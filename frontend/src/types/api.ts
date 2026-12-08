export type CachePolicy = "lru" | "lfu" | "ttl" | "tlru";
export type StatusLabel = "PASSED" | "FAILED" | "BLOCKED" | "VULNERABLE";

export interface MetaResponse {
  service: string;
  version: string;
  upstream: {
    repo: string;
    commit: string;
    license: string;
    owner_type: string;
    file_count: number;
    total_bytes: number;
    meta_sha256: string;
    verified: boolean;
    source_mode: string;
  };
  pi4b_limits: {
    ram_cap_mb: number;
    thermal_warn_c: number;
    thermal_crit_c: number;
    thermal_hysteresis_c: number;
    wal_journal_mode: string;
    wal_synchronous: string;
    wal_batch_size: number;
    redaction_classes: number;
  };
  sealed_dataset_count: number;
  routes_count: number;
}

export interface PresetSummary {
  id: string;
  title: string;
  category: string;
  description: string;
  policy: CachePolicy;
  expected_outcome: string;
}

export interface PresetListResponse {
  presets: PresetSummary[];
}

export interface SideComparison {
  supported: boolean;
  admitted: boolean;
  hit: boolean;
  byte_footprint: number;
  ram_budget_respected: boolean;
  thermal_state: string;
  crash_recovery_pct: number;
  redacted_count: number;
  redacted_classes: string[];
  latency_ms: number;
  status_label: StatusLabel;
  detail: string;
}

export interface PipelineStage {
  stage: string;
  status: "PASS" | "WARN" | "BLOCK" | "SKIP";
  detail: string;
}

export interface InspectResponse {
  preset_id: string | null;
  policy: CachePolicy;
  canonical_key_sha256: string | null;
  canonical_key_json: string | null;
  sanitized_value_preview: string;
  upstream_baseline: SideComparison;
  hardened_guard: SideComparison;
  pipeline: PipelineStage[];
}

export interface CustomInspectRequest {
  policy: CachePolicy;
  key_payload: unknown;
  variant_key_payload?: unknown;
  value_payload: unknown;
  max_bytes: number;
  ram_used_mb: number;
  soc_temp_c: number;
  ttl_seconds: number;
  simulate_power_loss: boolean;
}

export interface LabSimulateRequest {
  policy: CachePolicy;
  max_bytes: number;
  ram_budget_mb: number;
  initial_temp_c: number;
  peak_temp_c: number;
  workload_size: number;
  batch_size: number;
  inject_power_loss: boolean;
  seed: number;
}

export interface LabStepOut {
  step: number;
  ram_used_mb: number;
  soc_temp_c: number;
  thermal_state: string;
  cache_bytes: number;
  entries_count: number;
  upstream_entries_count: number;
  upstream_bytes: number;
  hit_rate_pct: number;
  evictions_total: number;
  event: string;
}

export interface LabSimulateResponse {
  policy: CachePolicy;
  workload_size: number;
  ram_budget_mb: number;
  max_bytes: number;
  peak_temp_c: float;
  upstream_hit_rate_pct: number;
  guard_hit_rate_pct: number;
  upstream_oom_breaches: number;
  guard_oom_breaches: number;
  upstream_recovery_pct: number;
  guard_recovery_pct: number;
  wal_commits_naive: number;
  wal_commits_batched: number;
  wal_commit_reduction_pct: number;
  wal_parity_sha256: string;
  steps: LabStepOut[];
}

type float = number;

export interface SecurityAuditResponse {
  admitted: boolean;
  rejection_reasons: string[];
  injection_rules: string[];
  deserialization_flags: string[];
  redacted_text: string;
  redaction_hits: Array<{ cls: string; start: number; end: number; preview: string }>;
  classes_triggered: string[];
  ood_suite: {
    secret_classes_total: number;
    secret_classes_redacted: number;
    redaction_recall_pct: number;
    benign_decoys_total: number;
    benign_false_positives: number;
    redaction_benign_fpr_pct: number;
  } | null;
}

export interface BenchmarksResponse {
  verification_status: "evaluated" | "stale" | "tampered" | "unavailable";
  overall_pass: boolean;
  ci_gates: Record<string, boolean>;
  drifted_files: string[];
  provenance: Record<string, unknown>;
  tier1_workload_and_memory: Record<string, unknown>;
  tier2_adversarial_and_faults: Record<string, unknown>;
  tier3_wal_and_redaction: Record<string, unknown>;
}
