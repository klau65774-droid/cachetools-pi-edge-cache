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
$env:PYTHONPATH = "backend\upstream_baseline\src"
.venv\Scripts\python.exe -B -m pytest backend\upstream_baseline\tests -q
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

- `PI_CACHE_RAM_CAP_MB=4096`: Hard memory ceiling aligned to Raspberry Pi 4B 4 GB LPDDR4.
- `PI_CACHE_THERMAL_WARN_C=75.0`: Enters `WARN` state and trims cache byte budget to 60%.
- `PI_CACHE_THERMAL_CRIT_C=80.0`: Enters latched `CRITICAL` state, sheds cache down to 25% reserve, and blocks new writes until SoC cools to `<= 72.0 C`.
- `PI_CACHE_WAL_BATCH_SIZE=16`: Micro-batches SQLite WAL (`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;`) commits for SD-card longevity and 100% crash recovery.

## 5. Reproducing Sealed Benchmarks

See [`datasets/README.md`](../datasets/README.md) for external dataset downloads and run:

```powershell
$env:SEALED_BENCHMARK_DIR = "<path-to-external-sealed-dir>"
.venv\Scripts\python.exe benchmarks\run_sealed_benchmarks.py
```
