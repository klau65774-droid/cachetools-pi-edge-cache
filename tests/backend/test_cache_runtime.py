"""Tests for canonical keys, 4 GB RAM & 75C/80C thermal eviction, policies, and SQLite WAL crash recovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from pi_edge_cache.cache_runtime import PiEdgeCache, canonical_cache_key
from pi_edge_cache.errors import MemoryBudgetExceededError, ThermalCriticalError


def test_canonical_cache_key_normalizes_nested_order_and_whitespace() -> None:
    k1, j1 = canonical_cache_key({"b": 2, "a": {"y": [1, 2], "x": "hello"}})
    k2, j2 = canonical_cache_key('  { "a" : { "x" : "hello" , "y" : [ 1 , 2 ] } , "b" : 2 }  ')
    assert k1 == k2
    assert j1 == j2


def test_lru_lfu_ttl_tlru_eviction_and_byte_budget() -> None:
    cache_lru = PiEdgeCache(policy="lru", max_bytes=320)
    cache_lru.put("k1", "a" * 120, now=1.0)
    cache_lru.put("k2", "b" * 120, now=2.0)
    assert cache_lru.get("k1", now=3.0) is not None
    cache_lru.put("k3", "c" * 140, now=4.0)
    assert cache_lru.current_bytes <= 320
    assert cache_lru.get("k2", now=5.0) is None
    assert cache_lru.get("k1", now=5.0) is not None

    cache_ttl = PiEdgeCache(policy="ttl", max_bytes=4096, ttl_seconds=5.0)
    cache_ttl.put("ephemeral", {"ok": True}, now=10.0)
    assert cache_ttl.get("ephemeral", now=14.0) is not None
    assert cache_ttl.get("ephemeral", now=16.0) is None

    cache_lfu = PiEdgeCache(policy="lfu", max_bytes=320)
    cache_lfu.put("hot", "a" * 120, now=1.0)
    cache_lfu.get("hot", now=2.0)
    cache_lfu.get("hot", now=3.0)
    cache_lfu.put("cold", "b" * 120, now=4.0)
    cache_lfu.put("new", "c" * 120, now=5.0)
    assert cache_lfu.get("hot", now=6.0) is not None
    assert cache_lfu.get("cold", now=6.0) is None


def test_thermal_75c_warn_and_80c_critical_hysteresis_plus_4gb_ram_cap() -> None:
    cache = PiEdgeCache(policy="lru", max_bytes=1000, ram_cap_mb=4096)
    for i in range(4):
        cache.put(f"item_{i}", "x" * 160, ram_used_mb=2000, soc_temp_c=60.0, now=float(i))
    assert cache.current_bytes <= 1000

    warn_dec = cache.apply_environment(ram_used_mb=2200, soc_temp_c=76.0, now=10.0)
    assert warn_dec.thermal_state == "WARN"
    assert cache.current_bytes <= 600

    crit_dec = cache.apply_environment(ram_used_mb=2200, soc_temp_c=81.0, now=11.0)
    assert crit_dec.thermal_state == "CRITICAL"
    assert cache.current_bytes <= 250

    with pytest.raises(ThermalCriticalError):
        cache.put("blocked_during_latch", "small", ram_used_mb=2200, soc_temp_c=74.0, now=12.0)

    # Cools below 72C hysteresis -> unlatches
    rec, dec_ok = cache.put("recovered", "small", ram_used_mb=2200, soc_temp_c=71.0, now=13.0)
    assert dec_ok.thermal_state == "NOMINAL"
    assert rec.byte_size > 0

    with pytest.raises(ThermalCriticalError):
        cache.put("ram_exceeded", "small", ram_used_mb=4096, soc_temp_c=55.0, now=14.0)

    with pytest.raises(MemoryBudgetExceededError):
        cache.put("too_big", "z" * 1500, ram_used_mb=1500, soc_temp_c=50.0, now=15.0)


def test_sqlite_wal_synchronous_full_and_power_loss_recovery(tmp_path: Path) -> None:
    wal_db = tmp_path / "edge_cache.sqlite3"
    cache = PiEdgeCache(policy="lru", max_bytes=65536, wal_path=wal_db, wal_batch_size=8)
    assert cache.wal is not None
    pragmas = cache.wal.pragma_state()
    assert pragmas["journal_mode"].lower() == "wal"
    assert pragmas["synchronous"] == "2"

    for i in range(16):
        cache.put(f"durable_{i}", {"step": i}, immediate_commit=False, now=float(i))
    assert cache.wal.wal_commits_executed == 2  # 16 ops / batch_size 8

    # Uncommitted write in flight rolled back cleanly while 16 committed entries survive power loss
    cache.put("unflushed", {"step": 99}, immediate_commit=False, now=20.0)
    recovered = cache.simulate_power_loss_recover()
    assert recovered == 16
    assert cache.get("durable_15", now=25.0) is not None
    assert cache.get("unflushed", now=25.0) is None
    cache.close()
