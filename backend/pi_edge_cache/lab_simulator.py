"""Deterministic Raspberry Pi 4B (4 GB RAM) thermal, memory-pressure & crash-recovery cache simulator."""

from __future__ import annotations

import json
import random
import tempfile
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .cache_runtime import CachePolicy, PiEdgeCache
from .errors import EdgeCacheError
from .upstream_bridge import load_unmodified_cachetools


@dataclass(frozen=True, slots=True)
class LabStepTelemetry:
    """Per-step simulation telemetry comparing upstream vs hardened cache."""

    step: int
    ram_used_mb: int
    soc_temp_c: float
    thermal_state: str
    cache_bytes: int
    entries_count: int
    upstream_entries_count: int
    upstream_bytes: int
    hit_rate_pct: float
    evictions_total: int
    event: str


@dataclass(frozen=True, slots=True)
class LabSimulationSummary:
    """Aggregate comparison of unmodified cachetools vs pi_edge_cache under Pi 4B stress."""

    policy: CachePolicy
    workload_size: int
    ram_budget_mb: int
    max_bytes: int
    peak_temp_c: float
    upstream_hit_rate_pct: float
    guard_hit_rate_pct: float
    upstream_oom_breaches: int
    guard_oom_breaches: int
    upstream_recovery_pct: float
    guard_recovery_pct: float
    wal_commits_naive: int
    wal_commits_batched: int
    wal_commit_reduction_pct: float
    wal_parity_sha256: str
    steps: list[LabStepTelemetry]


def run_pi4b_lab_simulation(
    *,
    policy: CachePolicy = "lru",
    max_bytes: int = 16_384,
    ram_budget_mb: int = 4096,
    initial_temp_c: float = 54.0,
    peak_temp_c: float = 82.0,
    workload_size: int = 48,
    batch_size: int = 8,
    inject_power_loss: bool = True,
    seed: int = 42,
    thermal_warn_c: float = 75.0,
    thermal_crit_c: float = 80.0,
    thermal_hysteresis_c: float = 72.0,
) -> LabSimulationSummary:
    """Simulate a realistic Raspberry Pi 4B 4 GB inference workload with thermal ramp and crash recovery."""
    rng = random.Random(seed)
    ct = load_unmodified_cachetools()
    upstream_cls: dict[str, Callable[[], Any]] = {
        "lru": lambda: ct.LRUCache(maxsize=64),
        "lfu": lambda: ct.LFUCache(maxsize=64),
        "ttl": lambda: ct.TTLCache(maxsize=64, ttl=300.0),
        "tlru": lambda: ct.TLRUCache(maxsize=64, ttu=lambda _k, _v, now: now + 300.0),
    }
    upstream_cache = upstream_cls[policy]()

    with tempfile.TemporaryDirectory(prefix="pi_edge_cache_lab_") as tmpdir, ExitStack() as cleanup:
        wal_path = Path(tmpdir) / "lab_wal.sqlite3"
        guard = PiEdgeCache(
            policy=policy,
            max_bytes=max_bytes,
            ram_cap_mb=ram_budget_mb,
            thermal_warn_c=thermal_warn_c,
            thermal_crit_c=thermal_crit_c,
            thermal_hysteresis_c=thermal_hysteresis_c,
            ttl_seconds=300.0,
            wal_path=wal_path,
            wal_batch_size=batch_size,
        )
        cleanup.callback(guard.close)
        wal = guard.wal
        assert wal is not None

        # Synthetic Zipf-like repeated prompt keys (with equivalent whitespace/key-order variants)
        pool_size = max(6, workload_size // 3)
        upstream_bytes = 0
        upstream_hits = 0
        upstream_total = 0
        upstream_oom_breaches = 0
        guard_oom_breaches = 0
        steps: list[LabStepTelemetry] = []
        crash_step = workload_size // 2
        peak_step = max(1, round(workload_size * 0.65))
        guard_recovered = 0
        committed_before_crash = 0
        upstream_before_crash = 0

        for idx in range(1, workload_size + 1):
            progress = idx / workload_size
            # Ramp up to peak_temp_c around 65% of run, then cool down below hysteresis
            if idx <= peak_step:
                soc_temp = initial_temp_c + (peak_temp_c - initial_temp_c) * idx / peak_step
            else:
                cool_ratio = (idx - peak_step) / (workload_size - peak_step)
                soc_temp = peak_temp_c - (peak_temp_c - min(initial_temp_c, 64.0)) * cool_ratio

            ram_used = int(ram_budget_mb * (0.58 + 0.36 * (1.0 - abs(progress - 0.55) * 1.4)))

            item_id = rng.randrange(pool_size)
            # Reordered dict keys on repeated lookups to demonstrate canonical key normalization
            if idx % 2 == 0:
                key_obj: dict[str, Any] = {"prompt_id": item_id, "meta": {"model": "qwen2-1.5b", "quant": "q4"}}
            else:
                key_obj = {"meta": {"quant": "q4", "model": "qwen2-1.5b"}, "prompt_id": item_id}

            payload_text = f"reasoning_step_{item_id}_" + ("tok " * rng.randint(40, 220))
            val_obj = {"answer": payload_text, "item": item_id}
            now_ts = float(idx)

            event = "lookup_or_admit"
            # Give both caches the same logical key and value. Native upstream uses a hashable JSON string.
            up_key = json.dumps(key_obj, separators=(",", ":"))
            upstream_total += 1
            if up_key in upstream_cache:
                upstream_hits += 1
            else:
                upstream_cache[up_key] = json.dumps(val_obj, separators=(",", ":"))
                upstream_bytes = sum(len(k.encode("utf-8")) + len(v.encode("utf-8")) for k, v in upstream_cache.items())
            if upstream_bytes > max_bytes or ram_used >= ram_budget_mb:
                upstream_oom_breaches += 1

            # Hardened PiEdgeCache probe
            existing = guard.get(key_obj, now=now_ts)
            if existing is not None:
                decision = guard.apply_environment(ram_used_mb=ram_used, soc_temp_c=soc_temp, now=now_ts)
                event = "canonical_cache_hit"
            else:
                try:
                    _, decision = guard.put(
                        key_obj,
                        val_obj,
                        ram_used_mb=ram_used,
                        soc_temp_c=soc_temp,
                        now=now_ts,
                        immediate_commit=False,
                    )
                    event = "admitted_to_wal"
                except EdgeCacheError as exc:
                    decision = guard.apply_environment(ram_used_mb=ram_used, soc_temp_c=soc_temp, now=now_ts)
                    event = f"guarded:{exc.code.lower()}"

            if guard.current_bytes > decision.effective_max_bytes:
                guard_oom_breaches += 1

            if inject_power_loss and idx == crash_step:
                wal.flush()
                committed_before_crash = len(guard)
                upstream_before_crash = len(upstream_cache)
                upstream_cache = upstream_cls[policy]()
                upstream_bytes = 0
                guard_recovered = guard.simulate_power_loss_recover(now=now_ts)
                event = f"power_loss_recovered_{guard_recovered}_entries"

            total_lookups = guard.hits + guard.misses
            guard_hr = round(100.0 * guard.hits / max(1, total_lookups), 2)
            steps.append(
                LabStepTelemetry(
                    step=idx,
                    ram_used_mb=ram_used,
                    soc_temp_c=round(soc_temp, 2),
                    thermal_state=decision.thermal_state,
                    cache_bytes=guard.current_bytes,
                    entries_count=len(guard),
                    upstream_entries_count=len(upstream_cache),
                    upstream_bytes=upstream_bytes,
                    hit_rate_pct=guard_hr,
                    evictions_total=guard.evictions,
                    event=event,
                )
            )

        wal.flush()
        wal_commits_batched = wal.wal_commits_executed
        wal_commits_naive = wal.wal_changes_logical
        reduction_pct = (
            round(100.0 * (1.0 - wal_commits_batched / wal_commits_naive), 2) if wal_commits_naive else 0.0
        )
        parity_sha = wal.parity_fingerprint()

    guard_total = guard.hits + guard.misses
    guard_hr_final = round(100.0 * guard.hits / max(1, guard_total), 2)
    upstream_hr_final = round(100.0 * upstream_hits / max(1, upstream_total), 2)
    guard_rec_pct = 100.0 if not inject_power_loss else round(100.0 * guard_recovered / max(1, committed_before_crash), 2)

    return LabSimulationSummary(
        policy=policy,
        workload_size=workload_size,
        ram_budget_mb=ram_budget_mb,
        max_bytes=max_bytes,
        peak_temp_c=peak_temp_c,
        upstream_hit_rate_pct=upstream_hr_final,
        guard_hit_rate_pct=guard_hr_final,
        upstream_oom_breaches=upstream_oom_breaches,
        guard_oom_breaches=guard_oom_breaches,
        upstream_recovery_pct=0.0 if inject_power_loss and upstream_before_crash else 100.0,
        guard_recovery_pct=guard_rec_pct,
        wal_commits_naive=wal_commits_naive,
        wal_commits_batched=wal_commits_batched,
        wal_commit_reduction_pct=reduction_pct,
        wal_parity_sha256=parity_sha,
        steps=steps,
    )
