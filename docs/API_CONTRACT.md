# API Contract — cachetools-pi-edge-cache

## 1. Architecture & Ports

- Backend Base URL: `http://127.0.0.1:8000`
- Frontend Dev URL: `http://127.0.0.1:5173` (proxy `/api` -> `http://127.0.0.1:8000`)
- OpenAPI Schema Export: `backend/docs/openapi.json`
- Health Check: `GET /health` -> `200 OK` `{"status": "ok"}`
- `BoundedBodyAndRequestIdMiddleware` caps the complete ASGI request body at `65536` bytes by default. It validates length and framing before dispatch. Decoded HTTP/1.1 chunked bodies use the same byte limit.
- Request JSON uses UTF-8 with a maximum nesting depth of 16. Duplicate members, non-finite numbers, and invalid Unicode scalars fail validation.
- Every HTTP response handled by the application carries `X-Request-Id`, a lowercase 16-digit hexadecimal value. Error responses repeat that value in `{"error": {"code": "<STRING>", "message": "<STRING>", "request_id": "<HEX16>"}}`.

| Status | Error codes and conditions |
| --- | --- |
| 400 | `INVALID_REQUEST` for a body that cannot be decoded as UTF-8 or `CORS_REJECTED` for a denied preflight |
| 404 | `NOT_FOUND` for an unknown preset or route |
| 405 | `METHOD_NOT_ALLOWED` for an unsupported method on an existing route |
| 413 | `PAYLOAD_TOO_LARGE` for a declared or streamed body above the configured maximum |
| 422 | `INVALID_CONTENT_LENGTH` for ambiguous or mismatched body framing or `VALIDATION_ERROR` for malformed JSON or request fields |
| 500 | `INTERNAL_ERROR` or `UPSTREAM_BASELINE_ERROR` with a generic message |

The eight operations document their success and error response models in the exported schema. Application routing and preflight handle `405` and CORS outside the eight operations.

## 2. Locked 8 Endpoints

1. `GET /health` -> `HealthResponse` (`status: "ok"`)
2. `GET /api/v1/meta` -> `MetaResponse`
   - `service`, `version`, `upstream`, `pi4b_limits`, `sealed_dataset_count: 12`, and `routes_count: 8`.
   - `upstream` includes `repo`, `commit`, `license`, `owner_type`, `file_count`, `total_bytes`, `meta_sha256`, `verified`, and `source_mode`.
   - `pi4b_limits` includes `ram_cap_mb`, `thermal_warn_c`, `thermal_crit_c`, `thermal_hysteresis_c`, `wal_journal_mode`, `wal_synchronous`, `wal_batch_size`, and `redaction_classes`.
3. `GET /api/v1/presets` -> `PresetListResponse`
   - Lists curated edge cache inspection presets (`id`, `title`, `category`, `description`, `policy`, `expected_outcome`).
4. `POST /api/v1/inspect/preset` -> `InspectResponse`
   - Body: `{"preset_id": "<str>"}`
   - Returns `preset_id`, `policy`, `canonical_key_sha256`, `canonical_key_json`, `sanitized_value_preview`, `upstream_baseline`, `hardened_guard`, and five `pipeline` stages. The returned SHA-256 describes the credential-redacted key view.
5. `POST /api/v1/inspect/custom` -> `InspectResponse`
   - `CustomInspectRequest` accepts `policy` (`lru|lfu|ttl|tlru`), `key_payload`, `variant_key_payload`, `value_payload`, `max_bytes`, `ram_used_mb`, `soc_temp_c`, `ttl_seconds`, and `simulate_power_loss`. The key and value are required. JSON object or array text supplied as a string is validated on the backend.
   - A scenario that fails admission, misses on a permitted lookup, or loses a committed entry returns the inspection payload with its measured status.
6. `POST /api/v1/lab/simulate` -> `LabSimulateResponse`
   - Body: `LabSimulateRequest` (`policy`, `max_bytes`, `ram_budget_mb`, `initial_temp_c`, `peak_temp_c`, `workload_size`, `batch_size`, `inject_power_loss`, `seed`)
   - `ram_budget_mb` ranges from 512 to 4096. `initial_temp_c` must be at or below `peak_temp_c`. The response includes workload and fault telemetry, SQLite WAL counters, and a fingerprint of committed cache data.
7. `POST /api/v1/security/audit` -> `SecurityAuditResponse`
   - Body: `SecurityAuditRequest` (`payload`, `enforce_json`, `include_ood_suite`). `payload` is required.
   - Returns `admitted`, `rejection_reasons`, `injection_rules`, `deserialization_flags`, `redacted_text`, `redaction_hits`, `classes_triggered`, and a nullable `ood_suite`. Spans are half-open Unicode code point offsets into the original payload. The OOD summary measures the built-in 15-class suite.
8. `GET /api/v1/benchmarks` -> `BenchmarksResponse`
   - Loads `docs/test_metrics.json` through fail-closed provenance verification (`evaluated`, `stale`, `tampered`, or `unavailable`). `evaluated` means the report passed integrity and consistency checks. `overall_pass` and `ci_gates` carry gate outcomes.

## 3. Environment Variables (`.env.example`)

- `PI_CACHE_MAX_REQUEST_BYTES=65536`
- `PI_CACHE_CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173`
- `PI_CACHE_RAM_CAP_MB=4096`
- `PI_CACHE_THERMAL_WARN_C=75.0`
- `PI_CACHE_THERMAL_CRIT_C=80.0`
- `PI_CACHE_THERMAL_HYSTERESIS_C=72.0`
- `PI_CACHE_DEFAULT_MAX_BYTES=67108864`
- `PI_CACHE_WAL_BATCH_SIZE=16`
- `PI_CACHE_LOG_LEVEL=INFO`
