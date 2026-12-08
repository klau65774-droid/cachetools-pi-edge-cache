"""Strict Pydantic request and response models for the locked 8-route FastAPI contract."""

from __future__ import annotations

from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class ErrorDetail(_StrictModel):
    code: str
    message: str
    request_id: str = Field(pattern=r"^[a-f0-9]{16}$")


class ErrorResponse(_StrictModel):
    error: ErrorDetail


class HealthResponse(_StrictModel):
    status: Literal["ok"]


class UpstreamMetaSummary(_StrictModel):
    repo: str
    commit: str
    license: str
    owner_type: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    verified: bool
    source_mode: str


class Pi4BLimits(_StrictModel):
    ram_cap_mb: int
    thermal_warn_c: float
    thermal_crit_c: float
    thermal_hysteresis_c: float
    wal_journal_mode: str
    wal_synchronous: str
    wal_batch_size: int
    redaction_classes: int


class MetaResponse(_StrictModel):
    service: str
    version: str
    upstream: UpstreamMetaSummary
    pi4b_limits: Pi4BLimits
    sealed_dataset_count: int
    routes_count: int


class PresetSummary(_StrictModel):
    id: str
    title: str
    category: str
    description: str
    policy: Literal["lru", "lfu", "ttl", "tlru"]
    expected_outcome: str


class PresetListResponse(_StrictModel):
    presets: list[PresetSummary]


class PresetInspectRequest(_StrictModel):
    preset_id: str = Field(min_length=1, max_length=128)


class CustomInspectRequest(_StrictModel):
    policy: Literal["lru", "lfu", "ttl", "tlru"] = "lru"
    key_payload: Any
    variant_key_payload: Any | None = None
    value_payload: Any
    max_bytes: int = Field(default=65_536, ge=256, le=16_777_216)
    ram_used_mb: int = Field(default=2048, ge=128, le=8192)
    soc_temp_c: float = Field(default=55.0, ge=15.0, le=105.0)
    ttl_seconds: float = Field(default=300.0, ge=0.1, le=86_400.0)
    simulate_power_loss: bool = False


class SideComparison(_StrictModel):
    supported: bool
    admitted: bool
    hit: bool
    byte_footprint: int
    ram_budget_respected: bool
    thermal_state: str
    crash_recovery_pct: float
    redacted_count: int
    redacted_classes: list[str]
    latency_ms: float
    status_label: Literal["PASSED", "FAILED", "BLOCKED", "VULNERABLE"]
    detail: str


class PipelineStage(_StrictModel):
    stage: str
    status: Literal["PASS", "WARN", "BLOCK", "SKIP"]
    detail: str


class InspectResponse(_StrictModel):
    preset_id: str | None
    policy: Literal["lru", "lfu", "ttl", "tlru"]
    canonical_key_sha256: str | None
    canonical_key_json: str | None
    sanitized_value_preview: str
    upstream_baseline: SideComparison
    hardened_guard: SideComparison
    pipeline: list[PipelineStage]


class LabSimulateRequest(_StrictModel):
    policy: Literal["lru", "lfu", "ttl", "tlru"] = "lru"
    max_bytes: int = Field(default=16_384, ge=1024, le=1_048_576)
    ram_budget_mb: int = Field(default=4096, ge=512, le=4096)
    initial_temp_c: float = Field(default=54.0, ge=20.0, le=85.0)
    peak_temp_c: float = Field(default=82.0, ge=40.0, le=95.0)
    workload_size: int = Field(default=48, ge=10, le=120)
    batch_size: int = Field(default=8, ge=1, le=32)
    inject_power_loss: bool = True
    seed: int = Field(default=42, ge=0, le=99_999)

    @model_validator(mode="after")
    def validate_temperature_ramp(self) -> Self:
        if self.initial_temp_c > self.peak_temp_c:
            raise ValueError("Initial temperature must be at or below the peak")
        return self


class LabStepOut(_StrictModel):
    step: int
    ram_used_mb: int
    soc_temp_c: float
    thermal_state: str
    cache_bytes: int
    entries_count: int
    upstream_entries_count: int
    upstream_bytes: int
    hit_rate_pct: float
    evictions_total: int
    event: str


class LabSimulateResponse(_StrictModel):
    policy: Literal["lru", "lfu", "ttl", "tlru"]
    workload_size: int
    ram_budget_mb: int
    max_bytes: int
    peak_temp_c: float
    upstream_hit_rate_pct: float
    guard_hit_rate_pct: float
    upstream_oom_breaches: int
    guard_oom_breaches: int
    upstream_recovery_pct: float
    guard_recovery_pct: float
    wal_commits_naive: int
    wal_commits_batched: int
    wal_commit_reduction_pct: float
    wal_parity_sha256: str
    steps: list[LabStepOut]


class SecurityAuditRequest(_StrictModel):
    payload: str = Field(min_length=1, max_length=65_536)
    enforce_json: bool = False
    include_ood_suite: bool = True


class RedactionHitOut(_StrictModel):
    cls: str
    start: int
    end: int
    preview: str


class OodSuiteSummary(_StrictModel):
    secret_classes_total: int
    secret_classes_redacted: int
    redaction_recall_pct: float
    benign_decoys_total: int
    benign_false_positives: int
    redaction_benign_fpr_pct: float


class SecurityAuditResponse(_StrictModel):
    admitted: bool
    rejection_reasons: list[str]
    injection_rules: list[str]
    deserialization_flags: list[str]
    redacted_text: str
    redaction_hits: list[RedactionHitOut]
    classes_triggered: list[str]
    ood_suite: OodSuiteSummary | None


class BenchmarksResponse(_StrictModel):
    verification_status: Literal["evaluated", "stale", "tampered", "unavailable"]
    overall_pass: bool
    ci_gates: dict[str, bool]
    drifted_files: list[str]
    provenance: dict[str, Any]
    tier1_workload_and_memory: dict[str, Any]
    tier2_adversarial_and_faults: dict[str, Any]
    tier3_wal_and_redaction: dict[str, Any]
