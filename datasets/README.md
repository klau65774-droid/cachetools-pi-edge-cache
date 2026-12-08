# External Benchmark Datasets & Provenance

The full sealed blind evaluation corpus is stored **strictly outside this repository** in an isolated sealed benchmark directory so tests and code remain uncontaminated. Committed samples under `datasets/sample/` are compact (< 50 KB total) synthetic/excerpt fixtures for quick local inspection and unit testing only.

## Sealed External Corpus (12 Files, 7,851,643 Bytes)

| Dataset | Source & License | Files | Sealed Role |
| :--- | :--- | :--- | :--- |
| **Berkeley Function Calling Leaderboard v4 (BFCL)** | `ShishirPatil/gorilla` (`Apache-2.0`) | `BFCL_v4_live_simple.json` (260,140 B)<br>`BFCL_v4_live_parallel.json` (15,649 B)<br>`BFCL_v4_live_relevance.json` (47,327 B)<br>`BFCL_v4_irrelevance.json` (159,940 B)<br>`BFCL_v4_format_sensitivity.json` (4,963 B)<br>`BFCL_v4_live_multiple.json` (3,891,277 B) | **Tier 1**: Canonical nested JSON tool-call key normalization, hit-rate recovery under key-order/whitespace perturbation, and multi-KB payload byte-budget compliance. |
| **GSM8K** | `openai/grade-school-math` (`MIT`) | `test.jsonl` (749,738 B)<br>`example_model_solutions.jsonl` (2,563,513 B) | **Tier 1 & Tier 3**: Variable-length reasoning trace cache eviction under Pi 4B 4 GB memory pressure, 75C/80C thermal ramp, and SQLite WAL micro-batch parity. |
| **deepset Prompt Injections** | `deepset/prompt-injections` (`Apache-2.0`) | `deepset_train.jsonl` (79,513 B)<br>`deepset_test.jsonl` (17,663 B) | **Tier 2**: Multilingual (English/German) adversarial prompt-injection vs benign query admission benchmark. |
| **BIPIA EmailQA Subset** | `microsoft/BIPIA` (`MIT` for email context subset) | `email_train.jsonl` (31,586 B)<br>`email_test.jsonl` (30,334 B) | **Tier 2**: Indirect email-context cache poisoning & streaming stability evaluation. |

## Reproduction

1. Clone or download the upstream files listed above from their official GitHub / Hugging Face repositories into an external folder outside the git checkout.
2. Point `SEALED_BENCHMARK_DIR` to that folder (or place it under the default sibling `_sealed_benchmarks/cachetools-pi-edge-cache`).
3. Run:
   ```powershell
   .venv\Scripts\python.exe benchmarks\run_sealed_benchmarks.py
   ```
4. Verify `docs/test_metrics.json` reports `"overall_pass": true` and all 10 CI gates pass.
