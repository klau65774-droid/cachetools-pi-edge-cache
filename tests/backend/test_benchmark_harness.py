"""Unit tests for sealed benchmark helper invariants and packaging parity."""

from __future__ import annotations

import json
from pathlib import Path

from pi_edge_cache.benchmark_provenance import EXPECTED_CI_GATES, PINNED_SEALED_INVENTORY


def test_pinned_sealed_inventory_has_12_unique_sha256s() -> None:
    assert len(PINNED_SEALED_INVENTORY) == 12
    assert len(set(PINNED_SEALED_INVENTORY.values())) == 12
    assert len(EXPECTED_CI_GATES) == 10


def test_metrics_file_matches_10_ci_gates_when_present() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    metrics_path = repo_root / "docs" / "test_metrics.json"
    if not metrics_path.is_file():
        return
    doc = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert set(doc["ci_gates"].keys()) == set(EXPECTED_CI_GATES)
    assert doc["overall_pass"] is True
    assert all(doc["ci_gates"].values())
