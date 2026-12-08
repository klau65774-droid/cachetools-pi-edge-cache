"""Fail-closed provenance verification tests for docs/test_metrics.json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pi_edge_cache import benchmark_provenance
from pi_edge_cache.benchmark_provenance import (
    EXPECTED_CI_GATES,
    MAX_METRICS_BYTES,
    compute_metrics_digest,
    compute_source_hashes,
    load_verified_benchmark_report,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_doc() -> dict[str, Any]:
    metrics_file = REPO_ROOT / "docs" / "test_metrics.json"
    if not metrics_file.is_file():
        pytest.skip("docs/test_metrics.json not generated yet")
    doc: dict[str, Any] = json.loads(metrics_file.read_bytes())
    doc["evaluated_source_hashes"] = compute_source_hashes(REPO_ROOT)
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    return doc


def _write_fixture(path: Path, doc: dict[str, Any]) -> Path:
    doc["provenance"]["metrics_sha256"] = compute_metrics_digest(doc)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_valid_report_evaluates_cleanly(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    path = _write_fixture(tmp_path / "metrics.json", doc)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "evaluated"
    assert out["ci_gates"] == doc["ci_gates"]
    assert out["overall_pass"] is True
    assert out["drifted_files"] == []


def test_tampered_digest_fails_closed(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    path = tmp_path / "tampered.json"
    doc["overall_pass"] = False
    path.write_text(json.dumps(doc), encoding="utf-8")
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False


def test_contradictory_ci_gate_fails_closed_even_with_valid_digest(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    doc["tier3_wal_and_redaction"]["redaction_benign_fpr_pct"] = 6.25
    path = _write_fixture(tmp_path / "forged.json", doc)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False
    assert not any(out["ci_gates"].values())


def test_source_drift_degrades_to_stale(tmp_path: Path) -> None:
    doc = _make_valid_doc()
    source = "backend/pi_edge_cache/api.py"
    doc["evaluated_source_hashes"][source] = "0" * 64
    path = _write_fixture(tmp_path / "stale.json", doc)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "stale"
    assert out["overall_pass"] is False
    assert source in out["drifted_files"]


def test_missing_repo_root_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write_fixture(tmp_path / "metrics.json", _make_valid_doc())
    monkeypatch.setattr(benchmark_provenance, "resolve_repo_root", lambda: None)
    out = load_verified_benchmark_report(metrics_path=path)
    assert out["verification_status"] == "unavailable"
    assert out["overall_pass"] is False
    assert set(out["ci_gates"].keys()) == set(EXPECTED_CI_GATES)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        ("ci_gates", "tier1_zero_unexpected_errors", False),
        ("tier3_wal_and_redaction", "redaction_classes_passed", 14),
        ("tier3_wal_and_redaction", "wal_commits_batched", 32),
        ("tier2_adversarial_and_faults", "guard_vuln_count", 1),
        ("tier1_workload_and_memory", "records_total", 1),
        ("provenance", "sealed_dataset_bytes", 1),
        ("provenance", "generated_at_utc", "2026-01-01T00:00:00"),
    ],
)
def test_recomputed_digest_cannot_hide_internal_contradictions(
    tmp_path: Path, section: str, field: str, value: object,
) -> None:
    doc = _make_valid_doc()
    doc[section][field] = value
    path = _write_fixture(tmp_path / "metrics.json", doc)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "tampered"
    assert out["overall_pass"] is False


def test_duplicate_and_oversized_reports_fail_closed(tmp_path: Path) -> None:
    path = _write_fixture(tmp_path / "metrics.json", _make_valid_doc())
    report = path.read_text(encoding="utf-8")
    path.write_text('{"schema_version":"1.1",' + report[1:], encoding="utf-8")
    assert load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)["verification_status"] == "tampered"
    path.write_bytes(b" " * (MAX_METRICS_BYTES + 1))
    assert load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)["verification_status"] == "tampered"


def test_missing_current_source_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    doc = _make_valid_doc()
    path = _write_fixture(tmp_path / "metrics.json", doc)
    sources = compute_source_hashes(REPO_ROOT)
    missing = "backend/pyproject.toml"
    sources.pop(missing)
    monkeypatch.setattr(benchmark_provenance, "compute_source_hashes", lambda _: sources)
    out = load_verified_benchmark_report(metrics_path=path, repo_root=REPO_ROOT)
    assert out["verification_status"] == "stale"
    assert out["drifted_files"] == [missing]
