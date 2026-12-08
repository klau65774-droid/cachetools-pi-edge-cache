# API Contract — cachetools-pi-edge-cache

## 1. Architecture & Ports

- Backend Base URL: `http://127.0.0.1:8000`
- Frontend Dev URL: `http://127.0.0.1:5173` (proxy `/api` -> `http://127.0.0.1:8000`)
- OpenAPI Schema Export: `backend/docs/openapi.json`
- Health Check: `GET /health` -> `200 OK` `{"status": "ok"}`
- Request Guard: `BoundedBodyAndRequestIdMiddleware` (default max body `65536` bytes -> `413 PAYLOAD_TOO_LARGE`, attaches `X-Request-Id`, strict RFC-8259 JSON parser rejecting `NaN`/`Infinity`/duplicate keys)
- Error Envelope: `{"error": {"code": "<STRING>", "message": "<STRING>", "request_id": "<HEX16>"}}`

## 2. Locked 8 Endpoints

1. `GET /health` -> `HealthResponse` (`status: "ok"`)
2. `GET /api/v1/meta` -> `MetaResponse`
   - Service name, version, upstream provenance (`repo`, `commit`, `license`, `owner_type`, `file_count`, `meta_sha256`, `verified`), Pi 4B limits (`ram_cap_mb: 4096`, `thermal_warn_c: 75.0`, `thermal_crit_c: 80.0`, `wal_synchronous: "FULL"`, `redaction_classes: 15`), and sealed dataset count (`12`).
3. `GET /api/v1/presets` -> `PresetListResponse`
   - Lists curated edge cache inspection presets (`id`, `title`, `category`, `description`, `policy`, `expected_outcome`).
4. `POST /api/v1/inspect/preset` -> `InspectResponse`
   - Body: `{"preset_id": "<str>"}`
   - Runs the preset side-by-side through unmodified `tkem/cachetools` (`upstream_baseline`) and `pi_edge_cache`, returning canonical key SHA-256, admission status, eviction/thermal action, WAL durability, redaction count, latency ms, and pipeline stages.
5. `POST /api/v1/inspect/custom` -> `InspectResponse`
   - Body: `CustomInspectRequest` (`policy`: `lru|lfu|ttl|tlru`, `key_payload`, `value_payload`, `max_bytes`, `ram_used_mb`, `soc_temp_c`, `ttl_seconds`, `simulate_power_loss`)
   - Evaluates live user JSON/text input against both upstream baseline and hardened edge cache.
6. `POST /api/v1/lab/simulate` -> `LabSimulateResponse`
   - Body: `LabSimulateRequest` (`policy`, `max_bytes`, `ram_budget_mb`, `initial_temp_c`, `peak_temp_c`, `workload_size`, `batch_size`, `inject_power_loss`, `seed`)
   - Simulates a multi-step Pi 4B 4 GB workload with thermal ramp, memory-pressure trimming, SQLite WAL micro-batched crash recovery, and upstream vs enhanced summary KPIs.
7. `POST /api/v1/security/audit` -> `SecurityAuditResponse`
   - Body: `SecurityAuditRequest` (`payload`, `include_ood_suite`)
   - Runs strict RFC-8259 admission, anti-pickle/YAML gadget detection, prompt-injection firewall, and 15-class OOD credential redaction, returning exact matched classes, spans, sanitized output, and OOD suite summary (`15/15` recall, `0%` benign FPR).
8. `GET /api/v1/benchmarks` -> `BenchmarksResponse`
   - Loads `docs/test_metrics.json` through fail-closed provenance verification (`evaluated`, `stale`, `tampered`, or `unavailable`), verifying tracked source SHA-256s, sealed inventory counts, and all 10 CI gates.

## 3. Environment Variables (`.env.example`)

- `PI_CACHE_MAX_REQUEST_BYTES=65536`
- `PI_CACHE_CORS_ORIGINS=http://127.0.0.1:5173,http://localhost:5173`
- `PI_CACHE_RAM_CAP_MB=4096`
- `PI_CACHE_THERMAL_WARN_C=75.0`
- `PI_CACHE_THERMAL_CRIT_C=80.0`
- `PI_CACHE_DEFAULT_MAX_BYTES=67108864`
- `PI_CACHE_WAL_BATCH_SIZE=16`
- `PI_CACHE_LOG_LEVEL=INFO`
