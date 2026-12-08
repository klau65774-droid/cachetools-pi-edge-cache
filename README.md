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
| `keys.hashkey` requires hashable input and raw text keys are sensitive to whitespace | Canonical SHA-256 keys gave a `99.75%` hit rate on the BFCL v4 replay |
| Volatile RAM storage loses cached entries on restart | SQLite WAL with `synchronous=FULL` recovered all committed entries in the local fault scenario and reduced commits by `93.75%` in the batching replay |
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

## Console Screenshots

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

## Three-Tier Sealed Replay on Local CPU

The runner verified **12 external files totaling 7,851,643 bytes** and passed **10/10 CI gates** with zero source drift (`sanitize_and_publish.ps1 -DryRun` reports `0` first-party privacy/path/secret findings; immutable upstream MIT package metadata in `backend/upstream_baseline/pyproject.toml` is preserved verbatim per upstream license). [Benchmark metrics](docs/test_metrics.json) · [Independent audit](docs/AUDIT_AND_TEST_REPORT.md)

### Tier 1 — Public Workloads and Byte-Budget Compliance

| Corpus (license) | Rows | Upstream exact | Upstream variant | Guard variant | Upstream byte-budget breaches | Guard breaches | Guard p95 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| BFCL v4 (`Apache-2.0`) | 1,583 | 100.0% | 0.0% | 99.75% | 0 | 0 | 8.0066 ms |
| GSM8K (`MIT`) | 2,638 | 100.0% | 0.0% | 100.0% | 2,159 | 0 | 1.0222 ms |
| **Combined** | **4,221** | **100.0%** | **0.0%** | **99.91%** | **2,159** | **0** | **6.4596 ms** |

Variant keys change JSON member order or text whitespace. Four BFCL rows triggered admission policy and remained in the hit-rate denominator. Both suites had zero unexpected errors. The memory counter measures modeled byte-budget breaches.

### Tier 2 — Fault Recovery, Thermal Safety & Adversarial Admission

- The guard passed all 10 fault and admission scenarios. The upstream comparison passed zero. The local restart recovered all committed WAL entries, thermal fail-safe passed at 75 °C and 80 °C with 72 °C hysteresis, and incomplete JSON prefixes were rejected.
- The labeled deepset test split and clean BIPIA email contexts provided 166 screening rows. Prompt-injection recall was **45.0% (27/60)** and the benign false-positive rate was **0.0% (0/106)**. The recall metric is outside the ten CI gate criteria.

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
- The upstream source and MIT copyright notice are preserved in the pinned inventory. [Baseline](backend/upstream_baseline/) · [Upstream license](backend/upstream_baseline/LICENSE)
