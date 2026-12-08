"""Tests for canonical keys, 4 GB RAM & 75C/80C thermal eviction, policies, and SQLite WAL crash recovery."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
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


def test_redacted_keys_keep_distinct_identities_and_support_utf8_bytes(tmp_path: Path) -> None:
    prefix = "s" + "k-proj-"
    first, second = prefix + "a" * 24, prefix + "b" * 24
    path = tmp_path / "distinct.sqlite3"
    cache = PiEdgeCache(wal_path=path)
    try:
        one, _ = cache.put({"token": first}, b"one", immediate_commit=True)
        two, _ = cache.put({"token": second}, b"two", immediate_commit=True)
        assert one.cache_key != two.cache_key
        assert one.canonical_key_json == two.canonical_key_json == '{"token":"[REDACTED:OPENAI_API_KEY]"}'
        assert cache.simulate_power_loss_recover() == 2
        hit = cache.get(json.dumps({"token": first}).encode("utf-8"))
        assert hit is not None and json.loads(hit.value_json) == "one"
        assert cache.get({"token": "[REDACTED:OPENAI_API_KEY]"}) is None
    finally:
        cache.close()


def test_ttl_lru_tlru_and_wall_clock_reopen(tmp_path: Path) -> None:
    ttl = PiEdgeCache(policy="ttl", max_bytes=280)
    ttl.put("first", "x" * 110, now=0)
    ttl.put("second", "x" * 110, now=1)
    assert ttl.get("first", now=2)
    ttl.put("third", "x" * 110, now=3)
    assert ttl.get("second", now=4) is None

    tlru = PiEdgeCache(policy="tlru", max_bytes=280)
    tlru.put("long", "x" * 110, ttl_seconds=50, now=0)
    tlru.put("short", "x" * 110, ttl_seconds=10, now=1)
    assert tlru.get("short", now=2)
    tlru.put("third", "x" * 110, ttl_seconds=100, now=3)
    assert tlru.get("short", now=4) is None

    path = tmp_path / "ttl.sqlite3"
    ts = time.time()
    cache = PiEdgeCache(policy="ttl", wal_path=path)
    cache.put("fresh", 1, ttl_seconds=60, now=ts, immediate_commit=True)
    cache.put("past_clock", 2, ttl_seconds=60, now=0, immediate_commit=True)
    cache.close()
    cache = PiEdgeCache(policy="ttl", wal_path=path)
    try:
        assert len(cache) == 1
        assert cache.get("fresh", now=ts + 59)
        assert cache.get("fresh", now=ts + 60) is None
    finally:
        cache.close()


def test_governor_small_budgets_and_ram_headroom() -> None:
    cache = PiEdgeCache(max_bytes=256)
    assert cache.apply_environment(soc_temp_c=75).effective_max_bytes == 153
    assert cache.apply_environment(soc_temp_c=80).effective_max_bytes == 64
    assert not cache.apply_environment(soc_temp_c=72.01).allow_write
    assert cache.apply_environment(soc_temp_c=72).allow_write
    large_cache = PiEdgeCache(max_bytes=16 * 1024 * 1024)
    assert large_cache.apply_environment(ram_used_mb=4095).effective_max_bytes == 1024 * 1024
    assert large_cache.apply_environment(ram_used_mb=4096).effective_max_bytes == 0


def test_failed_wal_replacement_rolls_back_its_eviction_and_preserves_prior_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache = PiEdgeCache(max_bytes=256, wal_path=tmp_path / "atomic.sqlite3", wal_batch_size=16)
    assert cache.wal is not None
    first, _ = cache.put("first", "x" * 120)
    cache.put("second", "y" * 100)

    def fail(_record: object) -> None:
        raise sqlite3.OperationalError("fixture write failure")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(cache.wal, "_upsert_unlocked", fail)
            with pytest.raises(sqlite3.OperationalError, match="fixture write failure"):
                cache.put("third", "z" * 130, immediate_commit=True)
        assert cache.get("first") and cache.get("second")
        assert cache.get("third") is None
        assert cache.wal.wal_writes_logical == 2
        cache.wal.flush()
        assert cache.simulate_power_loss_recover() == 2
        assert cache.get("first") is not None and cache.current_bytes > first.byte_size
    finally:
        cache.close()


def test_concurrent_cache_operations_and_abrupt_child_exit(tmp_path: Path) -> None:
    path = tmp_path / "threads.sqlite3"
    cache = PiEdgeCache(max_bytes=8192, wal_path=path, wal_batch_size=8)

    def insert_and_lookup(index: int) -> bool:
        cache.put({"index": index}, {"index": index})
        return cache.get({"index": index}) is not None

    try:
        with ThreadPoolExecutor(max_workers=8) as pool:
            assert all(pool.map(insert_and_lookup, range(96)))
        assert len(cache) == 96 and cache.hits == 96
        assert cache.wal is not None
        cache.wal.flush()
        assert len(cache.wal.load_all()) == 96
    finally:
        cache.close()

    child_path = tmp_path / "child.sqlite3"
    program = """
import os
import sys
from pathlib import Path
from pi_edge_cache.cache_runtime import PiEdgeCache

cache = PiEdgeCache(wal_path=Path(sys.argv[1]))
cache.put("committed", 1, immediate_commit=True)
cache.put("pending", 2)
os._exit(0)
"""
    subprocess.run([sys.executable, "-B", "-c", program, str(child_path)], timeout=15, check=True)
    recovered = PiEdgeCache(wal_path=child_path)
    try:
        assert recovered.get("committed") and recovered.get("pending") is None
    finally:
        recovered.close()
