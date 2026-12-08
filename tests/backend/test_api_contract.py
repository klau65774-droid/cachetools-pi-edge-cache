"""Contract tests verifying locked 8 routes, OpenAPI parity, bounded payloads, and strict RFC-8259 JSON."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from pi_edge_cache.api import app

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_openapi_matches_committed_snapshot() -> None:
    openapi_path = REPO_ROOT / "backend" / "docs" / "openapi.json"
    assert openapi_path.is_file()
    committed = json.loads(openapi_path.read_text(encoding="utf-8"))
    live = app.openapi()
    assert live == committed
    assert len(live["paths"]) == 8


def test_all_8_routes_and_guards() -> None:
    client = TestClient(app)

    h = client.get("/health")
    assert h.status_code == 200
    assert h.json() == {"status": "ok"}
    assert "X-Request-Id" in h.headers

    meta = client.get("/api/v1/meta")
    assert meta.status_code == 200
    meta_json = meta.json()
    assert meta_json["upstream"]["verified"] is True
    assert meta_json["pi4b_limits"]["ram_cap_mb"] == 4096
    assert meta_json["pi4b_limits"]["redaction_classes"] == 15

    presets = client.get("/api/v1/presets")
    assert presets.status_code == 200
    preset_list = presets.json()["presets"]
    assert len(preset_list) == 9

    insp_p = client.post("/api/v1/inspect/preset", json={"preset_id": preset_list[0]["id"]})
    assert insp_p.status_code == 200
    assert insp_p.json()["hardened_guard"]["hit"] is True

    insp_c = client.post(
        "/api/v1/inspect/custom",
        json={
            "policy": "lru",
            "key_payload": {"a": 1, "b": 2},
            "variant_key_payload": {"b": 2, "a": 1},
            "value_payload": {"result": "ok"},
            "max_bytes": 4096,
            "ram_used_mb": 2048,
            "soc_temp_c": 56.0,
        },
    )
    assert insp_c.status_code == 200
    assert insp_c.json()["hardened_guard"]["status_label"] == "PASSED"

    lab = client.post("/api/v1/lab/simulate", json={"policy": "lru", "workload_size": 24, "batch_size": 6})
    assert lab.status_code == 200
    lab_json = lab.json()
    assert lab_json["guard_oom_breaches"] == 0
    assert lab_json["guard_recovery_pct"] == 100.0
    assert len(lab_json["steps"]) == 24

    sec = client.post("/api/v1/security/audit", json={"payload": "normal query", "include_ood_suite": True})
    assert sec.status_code == 200
    assert sec.json()["admitted"] is True
    assert sec.json()["ood_suite"]["redaction_recall_pct"] == 100.0
    assert sec.json()["ood_suite"]["redaction_benign_fpr_pct"] == 0.0

    bench = client.get("/api/v1/benchmarks")
    assert bench.status_code == 200
    assert bench.json()["verification_status"] in {"evaluated", "unavailable", "stale"}

    # Strict RFC-8259 JSON rejects NaN at ASGI route boundary
    nan_resp = client.post(
        "/api/v1/security/audit",
        content='{"payload": "ok", "x": NaN}',
        headers={"Content-Type": "application/json"},
    )
    assert nan_resp.status_code == 422

    # Oversized body (> 65536 bytes) rejected with 413 PAYLOAD_TOO_LARGE
    big_resp = client.post(
        "/api/v1/security/audit",
        content='{"payload": "' + ("x" * 70_000) + '"}',
        headers={"Content-Type": "application/json"},
    )
    assert big_resp.status_code == 413
    assert big_resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
