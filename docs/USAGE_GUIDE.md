# Usage Guide — cachetools-pi-edge-cache

## 1. Prerequisites

- Python 3.12+ (`uv` or `pip`)
- Node.js 20+ (`npm`)
- 100% CPU-local execution (no GPU, Docker, Redis, or external paid API keys required)

## 2. Backend Setup & Verification

```powershell
uv venv .venv --python 3.12
uv pip install --python .venv\Scripts\python.exe fastapi uvicorn pydantic pydantic-settings pytest httpx ruff mypy build wheel hatchling pyyaml
$env:PYTHONPATH = "backend"
.venv\Scripts\ruff.exe check backend benchmarks tests
.venv\Scripts\mypy.exe --config-file backend\pyproject.toml --strict backend\pi_edge_cache benchmarks tests\backend
.venv\Scripts\pytest.exe tests\backend
```

### Verifying Unmodified Upstream Baseline

Run unmodified `tkem/cachetools` tests directly from an isolated temporary directory without polluting `backend/upstream_baseline/` with `.pyc` files:

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
$auditPython = (Resolve-Path ".venv\Scripts\python.exe").Path
$upstreamCopy = Join-Path ([IO.Path]::GetTempPath()) ("upstream-tests-" + [guid]::NewGuid())
Copy-Item -LiteralPath "backend\upstream_baseline" -Destination $upstreamCopy -Recurse
Push-Location -LiteralPath $upstreamCopy
try {
  $env:PYTHONPATH = "src"
  & $auditPython -B -m pytest -c pyproject.toml -p no:cacheprovider tests -q
} finally {
  Pop-Location
}
```

## 3. Running the Console

1. Start the API server on `http://127.0.0.1:8000`:
   ```powershell
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_edge_cache.api:app --host 127.0.0.1 --port 8000
   ```
2. Start the frontend console on `http://127.0.0.1:5173`:
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```
3. Production build & audit:
   ```powershell
   cd frontend
   npx vitest --run
   npx tsc --noEmit
   npx vite build
   npm audit --registry=https://registry.npmjs.org --json
   ```

## 4. Raspberry Pi 4B (4 GB RAM) Configuration

Configure runtime limits via environment variables (see `.env.example`):

- `PI_CACHE_RAM_CAP_MB=4096` bounds the configured cache slice by the headroom indicated by supplied RAM readings.
- `PI_CACHE_THERMAL_WARN_C=75.0` enters `WARN` and caps the slice at 60% of its initial budget.
- `PI_CACHE_THERMAL_CRIT_C=80.0` latches `CRITICAL`, caps the slice at 25% of its initial budget, and blocks writes. The latch clears at `PI_CACHE_THERMAL_HYSTERESIS_C=72.0` when RAM use also falls to 80% of the cap or below.
- `PI_CACHE_WAL_BATCH_SIZE=16` configures the default write grouping. SQLite opens in WAL mode with `synchronous=FULL`. Committed changes survive the tested process restart, and staged changes are discarded.

## 5. Reproducing Sealed Benchmarks

See [`datasets/README.md`](../datasets/README.md) for external dataset downloads and run:

```powershell
$env:SEALED_BENCHMARK_DIR = "<path-to-external-sealed-dir>"
.venv\Scripts\python.exe benchmarks\run_sealed_benchmarks.py
```
