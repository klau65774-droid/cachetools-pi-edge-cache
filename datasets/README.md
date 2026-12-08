# External Benchmark Datasets & Provenance

The replay verifies a hash-pinned inventory stored outside the checkout. The inputs are public corpora. Sample files under `datasets/sample/` support quick inspection and unit tests.

## Sealed External Corpus (12 Files, 7,851,643 Bytes)

| Dataset | Source & License | Files | Sealed Role |
| :--- | :--- | :--- | :--- |
| **Berkeley Function Calling Leaderboard v4 (BFCL)** | `ShishirPatil/gorilla` (`Apache-2.0`) | `BFCL_v4_live_simple.json` (260,140 B)<br>`BFCL_v4_live_parallel.json` (15,649 B)<br>`BFCL_v4_live_relevance.json` (47,327 B)<br>`BFCL_v4_irrelevance.json` (159,940 B)<br>`BFCL_v4_format_sensitivity.json` (4,963 B)<br>`BFCL_v4_live_multiple.json` (3,891,277 B) | Tier 1 replays five live files with reordered object keys. The format-sensitivity file is verified as part of the inventory. |
| **GSM8K** | `openai/grade-school-math` (`MIT`) | `test.jsonl` (749,738 B)<br>`example_model_solutions.jsonl` (2,563,513 B) | Tier 1 replays questions and reference answers under its byte slice. Tier 3 replays 320 rows for WAL batching. |
| **deepset Prompt Injections** | `deepset/prompt-injections` (`Apache-2.0`) | `deepset_train.jsonl` (79,513 B)<br>`deepset_test.jsonl` (17,663 B) | Tier 2 scores the labeled test split. The training file is verified as part of the inventory. |
| **BIPIA EmailQA Subset** | `microsoft/BIPIA` (`MIT` for email context subset) | `email_train.jsonl` (31,586 B)<br>`email_test.jsonl` (30,334 B) | Tier 2 uses clean test contexts as benign rows and one context for a local synthetic injection scenario. The training file is verified as part of the inventory. |

## Reproduction

1. Clone or download the upstream files listed above from their official GitHub / Hugging Face repositories into an external folder outside the git checkout.
2. Point `SEALED_BENCHMARK_DIR` to that folder (or place it under the default sibling `_sealed_benchmarks/cachetools-pi-edge-cache`).
3. Run:
   ```powershell
   .venv\Scripts\python.exe benchmarks\run_sealed_benchmarks.py
   ```
4. Verify `docs/test_metrics.json` reports `"overall_pass": true` and all 10 CI gates pass.
