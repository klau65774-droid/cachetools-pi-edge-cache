"""Contract tests verifying locked 8 routes, OpenAPI parity, bounded payloads, and strict RFC-8259 JSON."""

from __future__ import annotations

import asyncio
import json
from collections import deque
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.types import Message, Scope

from pi_edge_cache.api import app, create_app
from pi_edge_cache.config import PiCacheSettings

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


def _asgi_response(
    headers: list[tuple[bytes, bytes]], chunks: list[bytes], *, http_version: str = "1.1",
) -> tuple[int, dict[bytes, bytes], str]:
    pending = deque(chunks)
    messages: list[Message] = []
    cfg_app = create_app(PiCacheSettings(max_request_bytes=1024))
    scope: Scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/security/audit",
        "scheme": "http",
        "http_version": http_version,
        "headers": [(b"content-type", b"application/json"), *headers],
        "query_string": b"",
    }

    async def receive() -> Message:
        if not pending:
            return {"type": "http.disconnect"}
        return {"type": "http.request", "body": pending.popleft(), "more_body": bool(pending)}

    async def send(message: Message) -> None:
        messages.append(message)

    asyncio.run(cfg_app(scope, receive, send))
    return messages[0]["status"], dict(messages[0]["headers"]), messages[1]["body"].decode("utf-8")


def test_asgi_body_framing_and_request_id() -> None:
    body = b'{"payload":"fixture"}'
    for framing, version in (
        ([(b"Content-Length", b"21"), (b"content-length", b"21")], "1.1"),
        ([(b"content-length", b"20")], "1.1"),
        ([(b"content-length", b"22")], "1.1"),
        ([(b"content-length", b"21, 21")], "1.1"),
        ([(b"content-length", b"21"), (b"transfer-encoding", b"chunked")], "1.1"),
        ([(b"transfer-encoding", b"gzip")], "1.1"),
        ([(b"transfer-encoding", b"chunked")], "2"),
    ):
        status, headers, output = _asgi_response(framing, [body], http_version=version)
        error = json.loads(output)["error"]
        assert status == 422
        assert error["code"] == "INVALID_CONTENT_LENGTH"
        assert error["request_id"] == headers[b"x-request-id"].decode()
        assert len(error["request_id"]) == 16

    assert _asgi_response([(b"Transfer-Encoding", b"Chunked")], [body[:3], body[3:]])[0] == 200
    assert _asgi_response([(b"content-length", b"0" * 5500 + str(len(body)).encode())], [body])[0] == 200
    assert _asgi_response([(b"content-length", b"9" * 5500)], [body])[0] == 413
    assert _asgi_response([], [b" " * 600, b" " * 425])[0] == 413


def test_validation_errors_are_private_and_respect_cors(monkeypatch: pytest.MonkeyPatch) -> None:
    test_app = create_app()
    client = TestClient(test_app)
    allowed = {"Origin": "http://localhost:5173"}
    denied = {"Origin": "https://outside.invalid"}
    for origin in (allowed, denied):
        preflight = client.options(
            "/api/v1/security/audit",
            headers={**origin, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "Content-Type"},
        )
        if origin == allowed:
            assert preflight.status_code == 200
            assert preflight.headers["access-control-allow-origin"] == origin["Origin"]
            assert "access-control-allow-credentials" not in preflight.headers
        else:
            assert preflight.status_code == 400
            assert preflight.json()["error"]["code"] == "CORS_REJECTED"
            assert "access-control-allow-origin" not in preflight.headers

    marker = "private-" + "fixture"
    bad_field = client.post("/api/v1/security/audit", json={"payload": "text", marker: 1}, headers=allowed)
    assert bad_field.status_code == 422
    assert marker not in bad_field.text
    missing = client.post("/api/v1/inspect/preset", json={"preset_id": marker})
    assert missing.status_code == 404
    assert marker not in missing.text

    def fail() -> None:
        raise RuntimeError(marker)

    monkeypatch.setattr(test_app.state.service, "get_meta", fail)
    internal = client.get("/api/v1/meta", headers=allowed)
    assert internal.status_code == 500
    assert marker not in internal.text
    assert internal.headers["access-control-allow-origin"] == allowed["Origin"]
    assert internal.headers["x-request-id"] == internal.json()["error"]["request_id"]


def test_custom_inspection_hides_key_material_and_distinguishes_miss_from_block() -> None:
    client = TestClient(app)
    prefix = "s" + "k-proj-"
    first, second = prefix + "x" * 32, prefix + "y" * 32
    response = client.post(
        "/api/v1/inspect/custom",
        json={"key_payload": {"key": first}, "variant_key_payload": {"key": second}, "value_payload": "ok"},
    )
    assert response.status_code == 200
    inspection = response.json()
    assert first not in response.text and second not in response.text
    assert inspection["hardened_guard"]["status_label"] == "FAILED"
    assert inspection["hardened_guard"]["admitted"]
    assert inspection["hardened_guard"]["redacted_count"] == 1
    assert inspection["canonical_key_json"] == '{"key":"[REDACTED:OPENAI_API_KEY]"}'
    assert inspection["upstream_baseline"]["admitted"] is False

    response = client.post(
        "/api/v1/inspect/custom", json={"key_payload": '{"a":1,"a":2}', "value_payload": "ok"},
    )
    assert response.json()["pipeline"][1]["status"] == "BLOCK"
    assert response.json()["pipeline"][4]["status"] == "SKIP"


def test_lab_runs_small_ram_slice_and_rejects_invalid_limits() -> None:
    client = TestClient(app)
    result = client.post("/api/v1/lab/simulate", json={"policy": "tlru", "ram_budget_mb": 512, "peak_temp_c": 70})
    assert result.status_code == 200
    assert result.json()["guard_recovery_pct"] == 100
    assert max(step["soc_temp_c"] for step in result.json()["steps"]) == 70
    assert client.post("/api/v1/lab/simulate", json={"ram_budget_mb": 4097}).status_code == 422
