# Topic Proposal — cachetools-pi-edge-cache

## 1. Orthogonal Embedded AI Workflow Gap (Raspberry Pi 4B, 4 GB RAM, Cortex-A72 ARM64)

Prior Raspberry Pi 4B edge AI projects in this series cover:
- **Task Queuing & DAG Execution**: `huey-pi-ai-workflow` (`coleifer/huey`)
- **Safety-Interlocked Statecharts**: `statemachine-pi-safety-fsm` (`python-statemachine`)
- **Retry, Circuit-Breaking & WAL Outbox**: `tenacity-pi-edge-resilience` (`jd/tenacity`)

**Uncovered Gap**: **Memory-Bounded, Thermally Adaptive, Crash-Durable & Admission-Firewalled Edge Inference Cache**.
On a 4 GB Raspberry Pi 4B running local quantized language/vision models or tool-calling agents, repeated inference and function-call evaluations take seconds per request. Without a hardened edge cache, systems either re-run expensive inference on equivalent JSON tool arguments or crash under memory/thermal/power-loss stress.

## 2. Selected Indie Upstream Base (Verified Non-Big-Tech)

| Attribute | Value |
| :--- | :--- |
| Repository | `tkem/cachetools` (<https://github.com/tkem/cachetools>) |
| Owner Type | `User` (`tkem`, individual maintainer — strictly outside `org_blocklist.txt`) |
| Pinned Commit | `e1d6511a04d61a819c61691965b5bbdc7511418c` |
| License | MIT. Original notice is preserved in the upstream LICENSE. |
| Footprint & Activity | 769 KB repo (< 3 MB), 2,798 stars, pushed 2026-12-01, pure Python, 500/500 upstream tests passing |

## 3. Concrete Upstream Bottlenecks & Security Gaps

1. **Item-Count Cap Ignores Byte Footprint & 4 GB RAM / Thermal Limits**: Default `LRUCache`/`TTLCache` counts items (`getsizeof` defaults to `1`), allowing multi-KB AI outputs to breach byte budgets and trigger OOM or 75C/80C thermal throttling on Pi 4B.
2. **100% Volatile In-Memory Storage**: Brownouts or watchdog restarts wipe all cached inference outputs (0% recovery).
3. **Unhashable Nested Args & Canonical Misses**: `cachetools.keys.hashkey` raises `TypeError` on nested dicts/lists and misses equivalent JSON payloads with different key order or whitespace.
4. **Zero Admission Firewall or Secret Redaction**: Accepts pickle gadgets, RFC-8259 non-compliant `NaN`/`Infinity`, prompt-injection payloads, and raw credentials/PII directly into cache entries.

## 4. Hardened Architecture & Sealed External Benchmarks

- **Engine (`pi_edge_cache`)**: Byte-bounded + 4 GB RAM / 75C / 80C thermal-governed LRU/LFU/TTL/TLRU cache, SQLite WAL (`synchronous=FULL`) micro-batched persistence, strict RFC-8259 + anti-pickle + prompt-injection admission firewall, and 15-class OOD credential redaction.
- **Sealed External Datasets (MIT / Apache-2.0, stored outside repo)**:
  - **Tier 1**: `ShishirPatil/gorilla` (`BFCL v4`, Apache-2.0) + `openai/grade-school-math` (`GSM8K`, MIT)
  - **Tier 2**: `deepset/prompt-injections` (Apache-2.0 / MIT prompt-injection benchmark) + `microsoft/BIPIA` (`email_test.jsonl` / `email_train.jsonl`, MIT) + crash/thermal fault harness
  - **Tier 3**: 15-class OOD synthetic secret redaction vs >= 15 benign decoys + DoS budget checks + SQLite WAL micro-batch parity
