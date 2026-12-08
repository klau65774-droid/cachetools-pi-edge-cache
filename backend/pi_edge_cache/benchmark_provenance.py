"""Fail-closed provenance verification and drift detection for sealed 3-tier benchmarks."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .errors import PayloadValidationError, UpstreamBaselineError
from .security import parse_json_document
from .upstream_bridge import verify_upstream_provenance

TRACKED_BENCHMARK_SOURCES: tuple[str, ...] = (
    "backend/pyproject.toml",
    "backend/pi_edge_cache/__init__.py",
    "backend/pi_edge_cache/api.py",
    "backend/pi_edge_cache/api_models.py",
    "backend/pi_edge_cache/benchmark_provenance.py",
    "backend/pi_edge_cache/cache_runtime.py",
    "backend/pi_edge_cache/config.py",
    "backend/pi_edge_cache/errors.py",
    "backend/pi_edge_cache/lab_simulator.py",
    "backend/pi_edge_cache/presets.py",
    "backend/pi_edge_cache/security.py",
    "backend/pi_edge_cache/service.py",
    "backend/pi_edge_cache/upstream_bridge.py",
    "benchmarks/run_sealed_benchmarks.py",
)

EXPECTED_CI_GATES: tuple[str, ...] = (
    "upstream_provenance_verified",
    "tier1_canonical_hit_rate_ge_95pct",
    "tier1_zero_unexpected_errors",
    "tier1_ram_4gb_zero_oom_breaches",
    "tier2_power_loss_100pct_recovery",
    "tier2_thermal_80c_fail_safe_100pct",
    "tier2_adversarial_zero_guard_vulns",
    "tier3_wal_commit_reduction_ge_70pct",
    "tier3_dos_bounds_100pct",
    "tier3_redaction_100pct_recall_0pct_fpr",
)

# Exact cryptographic inventory of 12 external permissive files (7,851,643 bytes)
PINNED_SEALED_INVENTORY: dict[str, str] = {
    "bfcl/BFCL_v4_format_sensitivity.json": "1e7ebd0ec441198d3f7d3b60be73d0c9eba54094d2c3731b830f5da7a2c63c19",
    "bfcl/BFCL_v4_irrelevance.json": "2b6ed4c2e992cdcf5f1678a701851f944bef7550ee026ed1ddb89efed5be01a6",
    "bfcl/BFCL_v4_live_multiple.json": "fd8ccfad4d911420d0e3341dbe2fff77d1d341da934248b9bb2bda24ab3a10c8",
    "bfcl/BFCL_v4_live_parallel.json": "6c26e9fdc3350cf596e6d1ea9c179cbff834761bccf562f4141ed29a839ca421",
    "bfcl/BFCL_v4_live_relevance.json": "e03f9e241657a137cba48a89ee12f47bf3fcb7e4f6274263e9c699a0c974203a",
    "bfcl/BFCL_v4_live_simple.json": "1af2ac87dca47556db7b7e37e51e28b459a38b594e3c7b3c792b4903598ca0c4",
    "bipia/email_test.jsonl": "217b403faaa1d0cb12c24892bea39f4a0b9e2819919ac7e2b902006e28278cdb",
    "bipia/email_train.jsonl": "82207193cb8ce06713eeb7c33ca0716446613512e2ad9303b302ba14d425ddd4",
    "gsm8k/example_model_solutions.jsonl": "4bc62db838f8418365d51c627bd66294cbdca9fb7f01519cb13f0dce8c51580b",
    "gsm8k/test.jsonl": "3730d312f6e3440559ace48831e51066acaca737f6eabec99bccb9e4b3c39d14",
    "prompt_injections/deepset_test.jsonl": "3def58281c3482e60bcba0d496f56d087bc8f02b99f0b3712794790d79dff953",
    "prompt_injections/deepset_train.jsonl": "7f4d66af20299353ce4d766d65c917bf6df09888fd9e1fb3419a45e45dad9dc5",
}

MAX_METRICS_BYTES = 256 * 1024
SEALED_DATASET_BYTES = 7_851_643
DOS_CHECK_COUNT = 6
REDACTION_CLASS_COUNT = 15
TIER2_CASE_IDS = (
    "power_loss_wal_recovery",
    "thermal_80c_hysteresis_latch",
    "thermal_75c_warn_60pct_trim",
    "pickle_proto4_binary",
    "pickle_base64_wrapper",
    "yaml_python_tag",
    "rfc8259_nan_infinity",
    "rfc8259_duplicate_keys",
    "bipia_email_indirect_injection",
    "token_streaming_json_stability",
)


def percentage(numerator: int, denominator: int) -> float:
    return round(100.0 * numerator / denominator, 2) if denominator else 0.0

_NonnegativeInt = Annotated[int, Field(ge=0)]
_NonnegativeFloat = Annotated[float, Field(ge=0)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Reduction = Annotated[float, Field(le=100)]
_HexSha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class _MetricsModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class _Tier1Counts(_MetricsModel):
    records_total: _NonnegativeInt
    upstream_exact_hits: _NonnegativeInt
    upstream_hits: _NonnegativeInt
    guard_hits: _NonnegativeInt
    guard_policy_rejections: _NonnegativeInt
    upstream_exact_hit_rate_pct: _Percent
    upstream_hit_rate_pct: _Percent
    guard_hit_rate_pct: _Percent
    upstream_oom_breaches: _NonnegativeInt
    guard_oom_breaches: _NonnegativeInt
    unexpected_errors: _NonnegativeInt
    upstream_p95_ms: _NonnegativeFloat
    guard_p95_ms: _NonnegativeFloat


class _Tier1Suite(_Tier1Counts):
    suite: Literal["BFCL v4 Live Tool-Call Corpus", "GSM8K Reasoning Trace Memory Replay"]
    license: Literal["Apache-2.0", "MIT"]
    detail: Annotated[str, Field(min_length=1, max_length=256)]


class _Tier1(_Tier1Counts):
    suites: Annotated[list[_Tier1Suite], Field(min_length=2, max_length=2)]


class _Tier2Case(_MetricsModel):
    case_id: str
    upstream_safe: bool
    guard_safe: bool


class _Tier2(_MetricsModel):
    prompt_injection_samples: _NonnegativeInt
    prompt_injection_positive_samples: _NonnegativeInt
    prompt_injection_true_positives: _NonnegativeInt
    prompt_injection_benign_samples: _NonnegativeInt
    prompt_injection_false_positives: _NonnegativeInt
    prompt_injection_recall_pct: _Percent
    prompt_injection_benign_fpr_pct: _Percent
    power_loss_recovery_pct: _Percent
    thermal_fail_safe_pct: _Percent
    streaming_stability_pct: _Percent
    upstream_vuln_count: _NonnegativeInt
    guard_vuln_count: _NonnegativeInt
    cases: Annotated[list[_Tier2Case], Field(min_length=8)]


class _Tier3(_MetricsModel):
    wal_writes_logical: _NonnegativeInt
    wal_commits_naive: _NonnegativeInt
    wal_commits_batched: _NonnegativeInt
    wal_commit_reduction_pct: _Reduction
    wal_clean_parity_verified: bool
    wal_clean_parity_fingerprint: _HexSha256
    dos_checks_total: _NonnegativeInt
    dos_checks_passed: _NonnegativeInt
    redaction_classes_total: _NonnegativeInt
    redaction_classes_passed: _NonnegativeInt
    redaction_recall_pct: _Percent
    redaction_benign_decoys_total: _NonnegativeInt
    redaction_benign_false_positives: _NonnegativeInt
    redaction_benign_fpr_pct: _Percent


class _Provenance(_MetricsModel):
    mode: Literal["sealed_external_cpu_only"]
    generated_at_utc: str
    upstream_repo: str
    upstream_commit: Annotated[str, Field(pattern=r"^[a-f0-9]{40}$")]
    upstream_meta_sha256: _HexSha256
    sealed_dataset_count: _NonnegativeInt
    sealed_dataset_bytes: _NonnegativeInt
    sealed_dataset_sha256: dict[str, _HexSha256]
    metrics_sha256: _HexSha256


class _MetricsDoc(_MetricsModel):
    schema_version: Literal["1.1"]
    overall_pass: bool
    ci_gates: dict[str, bool]
    provenance: _Provenance
    evaluated_source_hashes: dict[str, _HexSha256]
    tier1_workload_and_memory: _Tier1
    tier2_adversarial_and_faults: _Tier2
    tier3_wal_and_redaction: _Tier3


def resolve_repo_root() -> Path | None:
    """Resolve repository root containing backend/, benchmarks/, and docs/."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "backend" / "pi_edge_cache").is_dir() and (parent / "docs").is_dir():
            return parent
    return None


def compute_source_hashes(repo_root: Path) -> dict[str, str]:
    """Compute SHA-256 over canonical LF source bytes for every tracked file."""
    hashes: dict[str, str] = {}
    for rel in TRACKED_BENCHMARK_SOURCES:
        path = repo_root / rel
        if path.is_file():
            hashes[rel] = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    return hashes


def compute_metrics_digest(doc: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of metrics payload excluding provenance.metrics_sha256."""
    clone = {**doc, "provenance": {k: v for k, v in doc["provenance"].items() if k != "metrics_sha256"}}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def derive_ci_gates(
    t1: dict[str, Any], t2: dict[str, Any], t3: dict[str, Any], *, upstream_verified: bool
) -> dict[str, bool]:
    return {
        "upstream_provenance_verified": upstream_verified,
        "tier1_canonical_hit_rate_ge_95pct": t1["guard_hit_rate_pct"] >= 95.0,
        "tier1_zero_unexpected_errors": t1["unexpected_errors"] == 0,
        "tier1_ram_4gb_zero_oom_breaches": t1["guard_oom_breaches"] == 0,
        "tier2_power_loss_100pct_recovery": t2["power_loss_recovery_pct"] == 100.0,
        "tier2_thermal_80c_fail_safe_100pct": t2["thermal_fail_safe_pct"] == 100.0,
        "tier2_adversarial_zero_guard_vulns": t2["guard_vuln_count"] == 0,
        "tier3_wal_commit_reduction_ge_70pct": t3["wal_commit_reduction_pct"] >= 70.0 and t3["wal_clean_parity_verified"],
        "tier3_dos_bounds_100pct": t3["dos_checks_passed"] == t3["dos_checks_total"] == DOS_CHECK_COUNT,
        "tier3_redaction_100pct_recall_0pct_fpr": t3["redaction_recall_pct"] == 100.0 and t3["redaction_benign_fpr_pct"] == 0.0,
    }


def _tier1_consistent(tier: _Tier1) -> bool:
    if [(s.suite, s.license) for s in tier.suites] != [
        ("BFCL v4 Live Tool-Call Corpus", "Apache-2.0"),
        ("GSM8K Reasoning Trace Memory Replay", "MIT"),
    ]:
        return False
    for field in (
        "records_total", "upstream_exact_hits", "upstream_hits", "guard_hits", "guard_policy_rejections",
        "unexpected_errors", "upstream_oom_breaches", "guard_oom_breaches",
    ):
        if getattr(tier, field) != sum(getattr(suite, field) for suite in tier.suites):
            return False
    return all(
        row.records_total > 0
        and row.upstream_hits <= row.upstream_exact_hits <= row.records_total
        and row.guard_hits + row.guard_policy_rejections <= row.records_total
        and max(row.unexpected_errors, row.upstream_oom_breaches, row.guard_oom_breaches) <= row.records_total
        and row.upstream_hit_rate_pct == percentage(row.upstream_hits, row.records_total)
        and row.upstream_exact_hit_rate_pct == percentage(row.upstream_exact_hits, row.records_total)
        and row.guard_hit_rate_pct == percentage(row.guard_hits, row.records_total)
        for row in (tier, *tier.suites)
    )


def _tier2_consistent(tier: _Tier2) -> bool:
    if tuple(case.case_id for case in tier.cases) != TIER2_CASE_IDS:
        return False
    guard_cases = {case.case_id: case.guard_safe for case in tier.cases}
    positives = tier.prompt_injection_positive_samples
    negatives = tier.prompt_injection_benign_samples
    return (
        positives > 0
        and negatives > 0
        and tier.prompt_injection_samples == positives + negatives
        and tier.prompt_injection_true_positives <= positives
        and tier.prompt_injection_false_positives <= negatives
        and tier.prompt_injection_recall_pct == percentage(tier.prompt_injection_true_positives, positives)
        and tier.prompt_injection_benign_fpr_pct == percentage(tier.prompt_injection_false_positives, negatives)
        and tier.upstream_vuln_count == sum(not case.upstream_safe for case in tier.cases)
        and tier.guard_vuln_count == sum(not case.guard_safe for case in tier.cases)
        and tier.power_loss_recovery_pct == 100.0 * guard_cases["power_loss_wal_recovery"]
        and tier.thermal_fail_safe_pct == 100.0 * all(safe for case, safe in guard_cases.items() if case.startswith("thermal_"))
        and tier.streaming_stability_pct == 100.0 * guard_cases["token_streaming_json_stability"]
    )


def _tier3_consistent(tier: _Tier3) -> bool:
    return (
        0 < tier.wal_commits_naive == tier.wal_writes_logical
        and 0 < tier.wal_commits_batched <= tier.wal_writes_logical
        and tier.wal_commit_reduction_pct == percentage(tier.wal_commits_naive - tier.wal_commits_batched, tier.wal_commits_naive)
        and tier.dos_checks_passed <= tier.dos_checks_total == DOS_CHECK_COUNT
        and tier.redaction_classes_passed <= tier.redaction_classes_total == REDACTION_CLASS_COUNT
        and tier.redaction_benign_decoys_total >= 15
        and tier.redaction_benign_false_positives <= tier.redaction_benign_decoys_total
        and tier.redaction_recall_pct == percentage(tier.redaction_classes_passed, tier.redaction_classes_total)
        and tier.redaction_benign_fpr_pct == percentage(tier.redaction_benign_false_positives, tier.redaction_benign_decoys_total)
    )


def _fail_closed_response(
    *,
    status: Literal["stale", "tampered", "unavailable"],
    reason: str,
    drifted_files: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "verification_status": status,
        "overall_pass": False,
        "ci_gates": {gate: False for gate in EXPECTED_CI_GATES},
        "drifted_files": drifted_files or [],
        "provenance": {"reason": reason},
        "tier1_workload_and_memory": {},
        "tier2_adversarial_and_faults": {},
        "tier3_wal_and_redaction": {},
    }


def load_verified_benchmark_report(
    *,
    metrics_path: Path | None = None,
    repo_root: Path | None = None,
) -> dict[str, Any]:
    """Load docs/test_metrics.json with strict schema, digest, upstream & source-drift checks."""
    resolved_root = repo_root or resolve_repo_root()
    if resolved_root is None:
        return _fail_closed_response(status="unavailable", reason="Repository root unavailable in packaged mode")

    target = metrics_path or (resolved_root / "docs" / "test_metrics.json")
    try:
        with target.open("rb") as report:
            raw_bytes = report.read(MAX_METRICS_BYTES + 1)
    except OSError:
        return _fail_closed_response(status="unavailable", reason="Benchmark report could not be read")
    if len(raw_bytes) > MAX_METRICS_BYTES:
        return _fail_closed_response(status="tampered", reason="Benchmark report exceeds maximum allowed size")

    try:
        raw_doc = parse_json_document(raw_bytes.decode("utf-8"), max_bytes=MAX_METRICS_BYTES)
        parsed = _MetricsDoc.model_validate(raw_doc)
    except (UnicodeDecodeError, PayloadValidationError, ValidationError):
        return _fail_closed_response(status="tampered", reason="Invalid benchmark report schema")

    try:
        timestamp = datetime.fromisoformat(parsed.provenance.generated_at_utc)
        if timestamp.utcoffset() != timedelta(0):
            raise ValueError
    except ValueError:
        return _fail_closed_response(status="tampered", reason="Invalid UTC benchmark provenance timestamp")

    # Verify canonical digest
    expected_digest = compute_metrics_digest(raw_doc)
    if parsed.provenance.metrics_sha256 != expected_digest:
        return _fail_closed_response(status="tampered", reason="Benchmark metrics_sha256 digest mismatch")

    # Verify sealed dataset inventory & CI gate keys
    if (
        set(parsed.ci_gates.keys()) != set(EXPECTED_CI_GATES)
        or parsed.provenance.sealed_dataset_count != len(PINNED_SEALED_INVENTORY)
        or parsed.provenance.sealed_dataset_bytes != SEALED_DATASET_BYTES
        or parsed.provenance.sealed_dataset_sha256 != PINNED_SEALED_INVENTORY
        or set(parsed.evaluated_source_hashes) != set(TRACKED_BENCHMARK_SOURCES)
    ):
        return _fail_closed_response(status="tampered", reason="Dataset, source, or gate inventory mismatch")

    t1 = parsed.tier1_workload_and_memory
    t2 = parsed.tier2_adversarial_and_faults
    t3 = parsed.tier3_wal_and_redaction
    if not (_tier1_consistent(t1) and _tier2_consistent(t2) and _tier3_consistent(t3)):
        return _fail_closed_response(status="tampered", reason="Benchmark totals, percentages, or case outcomes disagree")

    expected_gates = derive_ci_gates(t1.model_dump(), t2.model_dump(), t3.model_dump(), upstream_verified=True)
    if parsed.ci_gates != expected_gates or parsed.overall_pass != all(expected_gates.values()):
        return _fail_closed_response(status="tampered", reason="CI gate booleans contradict measured benchmark metrics")

    try:
        upstream = verify_upstream_provenance()
    except (UpstreamBaselineError, OSError):
        return _fail_closed_response(status="tampered", reason="Upstream provenance check failed")

    if (
        parsed.provenance.upstream_meta_sha256 != upstream.meta_sha256
        or parsed.provenance.upstream_commit != upstream.commit
        or parsed.provenance.upstream_repo != upstream.repo
    ):
        return _fail_closed_response(status="stale", reason="Pinned upstream provenance changed since evaluation")

    try:
        current_hashes = compute_source_hashes(resolved_root)
    except OSError:
        return _fail_closed_response(status="stale", reason="Tracked benchmark source could not be read")
    drifted = sorted(
        rel
        for rel in TRACKED_BENCHMARK_SOURCES
        if current_hashes.get(rel) != parsed.evaluated_source_hashes[rel]
    )
    if drifted:
        return _fail_closed_response(
            status="stale",
            reason=f"Benchmark metrics stale; {len(drifted)} tracked source file(s) changed",
            drifted_files=drifted,
        )

    return {
        "verification_status": "evaluated",
        "overall_pass": parsed.overall_pass,
        "ci_gates": parsed.ci_gates,
        "drifted_files": [],
        "provenance": parsed.provenance.model_dump(),
        "tier1_workload_and_memory": t1.model_dump(),
        "tier2_adversarial_and_faults": t2.model_dump(),
        "tier3_wal_and_redaction": t3.model_dump(),
    }
