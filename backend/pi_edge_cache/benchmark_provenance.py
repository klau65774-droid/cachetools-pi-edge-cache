"""Fail-closed provenance verification and drift detection for sealed 3-tier benchmarks."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .upstream_bridge import verify_upstream_provenance

TRACKED_BENCHMARK_SOURCES: tuple[str, ...] = (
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
DOS_CHECK_COUNT = 6
REDACTION_CLASS_COUNT = 15

_NonnegativeInt = Annotated[int, Field(ge=0)]
_NonnegativeFloat = Annotated[float, Field(ge=0)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Reduction = Annotated[float, Field(le=100)]
_HexSha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class _MetricsModel(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class _Tier1Suite(_MetricsModel):
    suite: str
    license: str
    records_total: _NonnegativeInt
    upstream_hit_rate_pct: _Percent
    guard_hit_rate_pct: _Percent
    upstream_oom_breaches: _NonnegativeInt
    guard_oom_breaches: _NonnegativeInt
    unexpected_errors: _NonnegativeInt
    upstream_p95_ms: _NonnegativeFloat
    guard_p95_ms: _NonnegativeFloat
    detail: Annotated[str, Field(min_length=1, max_length=256)]


class _Tier1(_MetricsModel):
    records_total: _NonnegativeInt
    upstream_hit_rate_pct: _Percent
    guard_hit_rate_pct: _Percent
    unexpected_errors: _NonnegativeInt
    upstream_oom_breaches: _NonnegativeInt
    guard_oom_breaches: _NonnegativeInt
    upstream_p95_ms: _NonnegativeFloat
    guard_p95_ms: _NonnegativeFloat
    suites: Annotated[list[_Tier1Suite], Field(min_length=2, max_length=2)]


class _Tier2Case(_MetricsModel):
    case_id: str
    upstream_safe: bool
    guard_safe: bool


class _Tier2(_MetricsModel):
    prompt_injection_samples: _NonnegativeInt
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
    metrics_sha256: _HexSha256 | None = None


class _MetricsDoc(_MetricsModel):
    schema_version: Literal["1.0"]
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
    """Compute SHA-256 over all tracked benchmark source files."""
    hashes: dict[str, str] = {}
    for rel in TRACKED_BENCHMARK_SOURCES:
        path = repo_root / rel
        if path.is_file():
            hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def compute_metrics_digest(doc: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of metrics payload excluding provenance.metrics_sha256."""
    clone = json.loads(json.dumps(doc))
    prov = clone.get("provenance")
    if isinstance(prov, dict):
        prov.pop("metrics_sha256", None)
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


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
    if not target.is_file():
        return _fail_closed_response(status="unavailable", reason="docs/test_metrics.json has not been generated yet")

    raw_bytes = target.read_bytes()
    if len(raw_bytes) > MAX_METRICS_BYTES:
        return _fail_closed_response(status="tampered", reason="Benchmark report exceeds maximum allowed size")

    try:
        raw_doc = json.loads(raw_bytes.decode("utf-8"))
        parsed = _MetricsDoc.model_validate(raw_doc)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        return _fail_closed_response(status="tampered", reason=f"Invalid benchmark report schema: {exc}")

    # Verify timestamp parses cleanly
    try:
        datetime.fromisoformat(parsed.provenance.generated_at_utc.replace("Z", "+00:00"))
    except ValueError:
        return _fail_closed_response(status="tampered", reason="Invalid benchmark provenance timestamp")

    # Verify canonical digest
    expected_digest = compute_metrics_digest(raw_doc)
    if parsed.provenance.metrics_sha256 != expected_digest:
        return _fail_closed_response(status="tampered", reason="Benchmark metrics_sha256 digest mismatch")

    # Verify sealed dataset inventory & CI gate keys
    if (
        set(parsed.ci_gates.keys()) != set(EXPECTED_CI_GATES)
        or parsed.provenance.sealed_dataset_count != len(PINNED_SEALED_INVENTORY)
        or parsed.provenance.sealed_dataset_sha256 != PINNED_SEALED_INVENTORY
    ):
        return _fail_closed_response(status="tampered", reason="Sealed dataset inventory or CI gate keys mismatch")

    # Verify numeric invariants match CI gates (prevent forged gate booleans)
    t1 = parsed.tier1_workload_and_memory
    t2 = parsed.tier2_adversarial_and_faults
    t3 = parsed.tier3_wal_and_redaction
    if t3.dos_checks_total != DOS_CHECK_COUNT or t3.redaction_classes_total != REDACTION_CLASS_COUNT:
        return _fail_closed_response(status="tampered", reason="Tier 3 invariant counts tampered")

    gates = parsed.ci_gates
    expected_gates = {
        "upstream_provenance_verified": True,
        "tier1_canonical_hit_rate_ge_95pct": t1.guard_hit_rate_pct >= 95.0,
        "tier1_zero_unexpected_errors": t1.unexpected_errors == 0,
        "tier1_ram_4gb_zero_oom_breaches": t1.guard_oom_breaches == 0,
        "tier2_power_loss_100pct_recovery": t2.power_loss_recovery_pct == 100.0,
        "tier2_thermal_80c_fail_safe_100pct": t2.thermal_fail_safe_pct == 100.0,
        "tier2_adversarial_zero_guard_vulns": t2.guard_vuln_count == 0,
        "tier3_wal_commit_reduction_ge_70pct": t3.wal_commit_reduction_pct >= 70.0 and t3.wal_clean_parity_verified,
        "tier3_dos_bounds_100pct": t3.dos_checks_passed == DOS_CHECK_COUNT,
        "tier3_redaction_100pct_recall_0pct_fpr": t3.redaction_recall_pct == 100.0 and t3.redaction_benign_fpr_pct == 0.0,
    }
    if any(gates.get(k) is True and not expected_gates[k] for k in EXPECTED_CI_GATES) or (
        parsed.overall_pass and not all(gates.values())
    ):
        return _fail_closed_response(status="tampered", reason="CI gate booleans contradict measured benchmark metrics")

    # Verify upstream baseline integrity
    try:
        upstream = verify_upstream_provenance()
    except Exception as exc:
        return _fail_closed_response(status="tampered", reason=f"Upstream provenance check failed: {exc}")

    if parsed.provenance.upstream_meta_sha256 != upstream.meta_sha256:
        return _fail_closed_response(status="stale", reason="Upstream UPSTREAM_META.json hash changed since evaluation")

    # Verify tracked source hashes (drift -> stale)
    current_hashes = compute_source_hashes(resolved_root)
    drifted = sorted(
        rel
        for rel in set(current_hashes.keys()) | set(parsed.evaluated_source_hashes.keys())
        if current_hashes.get(rel) != parsed.evaluated_source_hashes.get(rel)
    )
    if drifted:
        return _fail_closed_response(
            status="stale",
            reason=f"Benchmark metrics stale; {len(drifted)} tracked source file(s) changed",
            drifted_files=drifted,
        )

    return {
        "verification_status": "evaluated",
        "overall_pass": parsed.overall_pass and all(parsed.ci_gates.values()),
        "ci_gates": parsed.ci_gates,
        "drifted_files": [],
        "provenance": parsed.provenance.model_dump(),
        "tier1_workload_and_memory": t1.model_dump(),
        "tier2_adversarial_and_faults": t2.model_dump(),
        "tier3_wal_and_redaction": t3.model_dump(),
    }
