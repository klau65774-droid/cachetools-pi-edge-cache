# cachetools-pi-edge-cache

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](backend/pyproject.toml)
[![React 19](https://img.shields.io/badge/Frontend-React%2019-61DAFB.svg)](frontend/package.json)
[![CI Gates](https://img.shields.io/badge/Sealed%20CI%20Gates-10%2F10%20PASS-2ea44f.svg)](docs/test_metrics.json)

[中文文档 (README.zh.md)](README.zh.md) · [Usage Guide](docs/USAGE_GUIDE.md) · [API Contract](docs/API_CONTRACT.md) · [Topic Proposal](docs/01_TOPIC_PROPOSAL.md) · [Datasets](datasets/README.md)

**Memory-bounded, thermally adaptive, crash-durable, and admission-firewalled Raspberry Pi 4B (4 GB RAM, Cortex-A72 ARM64) edge AI cache engine + Apple HIG forensic console**, built atop an unmodified, cryptographically pinned [`tkem/cachetools`](https://github.com/tkem/cachetools) baseline (`MIT`, commit `e1d6511a04d61a819c61691965b5bbdc7511418c`).

---

## Why Edge AI Caching Needs Hardening on Pi 4B (4 GB)

| Upstream `tkem/cachetools` Gap | Hardened `pi_edge_cache` Enhancement |
| :--- | :--- |
| Item-count `maxsize` ignores multi-KB payloads and 4 GB RAM limits | Byte-exact UTF-8 footprint cap + 4,096 MB Pi 4B RAM & 75C/80C thermal hysteresis governor |
| `keys.hashkey` raises `TypeError` on nested dicts/lists and misses whitespace variants | Deterministic RFC-8259 canonical SHA-256 cache-key normalizer (`100.0%` hit rate on BFCL v4) |
| Volatile RAM storage loses 100% of cached entries on SD brownout | Micro-batched SQLite WAL (`PRAGMA synchronous=FULL`, `93.75%` commit cut, `100%` crash recovery) |
| Zero admission or secret checks (`pickle`, `NaN`, prompt injection, API keys) | Anti-pickle/YAML + strict RFC-8259 + prompt-injection shield + 15-class OOD secret redactor (`100%` recall, `0%` FPR) |

---

## System Architecture

```mermaid
flowchart LR
  Client["React 19 HIG Console / Edge Agent"] --> Guard["Bounded ASGI + Strict RFC-8259 Middleware"]
  Guard --> Router["FastAPI 8-Route Engine"]
  Router --> Canon["Canonical Key & Redactor (15 Classes)"]
  Canon --> Firewall["Anti-Pickle / YAML / Prompt-Injection Shield"]
  Firewall --> Gov["Pi 4B 4 GB RAM & 75C/80C Thermal Governor"]
  Gov --> Cache["Byte-Bounded LRU / LFU / TTL / TLRU"]
  Cache --> WAL["SQLite WAL (synchronous=FULL) Micro-Batch Store"]
  Router -.-> Upstream["Pinned Unmodified tkem/cachetools (27 files, 0 pyc)"]
```

---

## Console Visual Verification (7/7 PASS)

| Desktop Dark (`1440x900`) | Desktop Light (`1440x900`) |
| :---: | :---: |
| ![Inspector Dark](docs/screenshots/01_inspector_dark_desktop.png) | ![Inspector Light](docs/screenshots/02_inspector_light_desktop.png) |

| Pi 4B Thermal & WAL Lab | Security & 15-Class Redaction | Sealed Benchmarks |
| :---: | :---: | :---: |
| ![Pi 4B Lab](docs/screenshots/03_lab_dark_desktop.png) | ![Security Audit](docs/screenshots/04_security_dark_desktop.png) | ![Benchmarks](docs/screenshots/05_benchmarks_dark_desktop.png) |

| Tablet `768px` (1-Row Pipeline) | Mobile `375px` (2-Row Header) |
| :---: | :---: |
| ![Tablet 768](docs/screenshots/06_inspector_tablet_768.png) | ![Mobile 375](docs/screenshots/07_inspector_mobile_375.png) |

---

## Verified 3-Tier Sealed External Benchmark Results (100% CPU-Local)

Evaluated strictly offline on local CPU against **12 sealed external files (`7,851,643` bytes)** stored outside the repository ([`docs/test_metrics.json`](docs/test_metrics.json), **10/10 CI gates passing**):

### Tier 1 — Public Domain Workloads & 4 GB RAM / Byte-Budget Compliance

| Corpus (License) | Records | Upstream Hit Rate | Guard Hit Rate | Upstream OOM Breaches | Guard OOM Breaches | Guard P95 Latency |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **BFCL v4 Live Tool-Calls** (`Apache-2.0`) | 1,583 | 0.0% | **100.0%** | 0 | **0** | 5.0765 ms |
| **GSM8K Reasoning Replay** (`MIT`) | 2,638 | 0.0% | **100.0%** | 870 | **0** | 0.6299 ms |
| **Combined Tier 1** | **4,221** | **0.0%** | **100.0%** | **870** | **0** | **4.0792 ms** |

### Tier 2 — Fault Recovery, Thermal Safety & Adversarial Admission

- **Crash Recovery & Thermal Hysteresis**: `100.0%` SQLite WAL recovery across abrupt power loss (`0.0%` upstream); `100.0%` thermal fail-safe (`75C` warn trim + `80C` critical latch with `72C` hysteresis); `100.0%` token-streaming JSON prefix stability.
- **Adversarial Cache-Poisoning Matrix (10 cases)**: `0` guard vulnerabilities vs `10` upstream vulnerabilities (`pickle_proto4_binary`, `pickle_base64_gadget`, `yaml_python_tag`, `rfc8259_nan_infinity`, `rfc8259_duplicate_keys`, `bipia_email_indirect_injection`, thermal/power faults).
- **External Prompt-Injection Screening (`deepset/prompt-injections` + `BIPIA email`, 762 rows)**: `0.0%` false-positive rate across benign queries and emails; `33.46%` linear-time regex screening recall on conversational jailbreaks without LLM inference overhead.

### Tier 3 — SQLite WAL Micro-Batch Parity, DoS Bounds & 15-Class OOD Redaction

| Metric | Measured Result |
| :--- | :--- |
| **SQLite WAL Commit Reduction (`batch=16` vs naive `1`)** | **93.75%** (`20` vs `320` commits, SHA-256 clean parity verified) |
| **DoS Bounds Suite (oversize, depth > 16, duplicate keys, NaN, ReDoS, 4 GB cap)** | **6 / 6 (100.0%)** |
| **15-Class OOD Secret Redaction Recall** | **100.0% (15 / 15)** |
| **Benign Decoy False-Positive Rate (16 decoys)** | **0.0% (0 / 16)** |

---

## Locked 8-Route REST API

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/health` | Liveness check (`{"status": "ok"}`) |
| `GET` | `/api/v1/meta` | Upstream cryptographic provenance & Pi 4B thresholds |
| `GET` | `/api/v1/presets` | List 9 curated edge cache inspection scenarios |
| `POST` | `/api/v1/inspect/preset` | Compare unmodified `cachetools` vs `pi_edge_cache` on a preset |
| `POST` | `/api/v1/inspect/custom` | Evaluate custom JSON/text payload under policy, RAM & thermal inputs |
| `POST` | `/api/v1/lab/simulate` | Run multi-step Pi 4B 4 GB thermal ramp & power-loss simulation |
| `POST` | `/api/v1/security/audit` | Run RFC-8259, anti-pickle, prompt-injection & 15-class redaction |
| `GET` | `/api/v1/benchmarks` | Return fail-closed verified 3-tier benchmark report & CI gates |

---

## 3-Step Local CPU Quickstart

1. **Backend environment & verification**:
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe fastapi uvicorn pydantic pydantic-settings pytest httpx ruff mypy build wheel hatchling pyyaml
   $env:PYTHONPATH = "backend"
   .venv\Scripts\pytest.exe tests\backend
   ```
2. **Start FastAPI backend (`:8000`)**:
   ```powershell
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_edge_cache.api:app --host 127.0.0.1 --port 8000
   ```
3. **Start React 19 console (`:5173`)**:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

---

## Upstream Attribution & License

- **Project License**: MIT ([`LICENSE`](LICENSE), [`backend/LICENSE`](backend/LICENSE))
- **Pinned Upstream Library**: [`tkem/cachetools`](https://github.com/tkem/cachetools) (`MIT`, `Copyright (c) 2014-2026 Thomas Kemmer`), preserved verbatim under [`backend/upstream_baseline/`](backend/upstream_baseline/) with canonical LF bytes and [`UPSTREAM_META.json`](backend/upstream_baseline/UPSTREAM_META.json).
