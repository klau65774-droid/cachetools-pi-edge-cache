"""Cryptographic immutability and isolated loading tests for pinned unmodified tkem/cachetools."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from pi_edge_cache import upstream_bridge
from pi_edge_cache.errors import UpstreamBaselineError
from pi_edge_cache.upstream_bridge import (
    load_unmodified_cachetools,
    probe_upstream_cache,
    resolve_upstream_dir,
    verify_upstream_provenance,
)


def test_upstream_provenance_verified_27_files_zero_pyc() -> None:
    prov = verify_upstream_provenance()
    assert prov.verified is True
    assert prov.file_count == 27
    assert prov.license == "MIT"
    assert prov.owner_type == "User"
    assert prov.commit == "e1d6511a04d61a819c61691965b5bbdc7511418c"
    root, _ = resolve_upstream_dir()
    assert list(root.rglob("*.pyc")) == []
    assert list(root.rglob("__pycache__")) == []


def test_isolated_loader_does_not_pollute_sys_path_or_flags() -> None:
    before_path = list(sys.path)
    before_flag = sys.dont_write_bytecode
    mod = load_unmodified_cachetools()
    assert hasattr(mod, "LRUCache")
    assert hasattr(mod, "TTLCache")
    assert hasattr(mod, "LFUCache")
    assert hasattr(mod, "TLRUCache")
    assert list(sys.path) == before_path
    assert sys.dont_write_bytecode == before_flag


def test_upstream_probe_exposes_unhashable_nested_dict_and_power_loss_gaps() -> None:
    nested = probe_upstream_cache(
        policy="lru",
        key_payload={"tool": "weather", "args": {"city": "Osaka"}},
        value_payload={"temp": 20},
        max_bytes=4096,
        ram_used_mb=2048,
    )
    assert nested.supported is False
    assert nested.failure_reason is not None and "TypeError" in nested.failure_reason

    power_loss = probe_upstream_cache(
        policy="lru",
        key_payload="flat_key",
        value_payload="ok",
        max_bytes=4096,
        ram_used_mb=2048,
        simulate_power_loss=True,
    )
    assert power_loss.crash_recovery_pct == 0.0
    assert power_loss.hit is False


def test_cold_concurrent_loader_preserves_ambient_module_identity() -> None:
    code = """
import importlib
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from types import ModuleType

from pi_edge_cache.upstream_bridge import load_unmodified_cachetools

ambient = ModuleType('cachetools')
ambient_keys = ModuleType('cachetools.keys')
sys.modules['cachetools'] = ambient
sys.modules['cachetools.keys'] = ambient_keys
path_before = list(sys.path)
flags_before = sys.dont_write_bytecode
reading_source = Event()
continue_load = Event()
original_read = Path.read_bytes

def observe_actual_load(path):
    if path.name == '__init__.py' and path.parent.name == 'cachetools':
        reading_source.set()
        assert continue_load.wait(5)
    return original_read(path)

from pi_edge_cache import upstream_bridge
original_verify = upstream_bridge.verify_upstream_provenance
def verify_then_observe():
    result = original_verify()
    Path.read_bytes = observe_actual_load
    return result
upstream_bridge.verify_upstream_provenance = verify_then_observe

with ThreadPoolExecutor(max_workers=8) as executor:
    first_load = executor.submit(load_unmodified_cachetools)
    try:
        assert reading_source.wait(5)
        assert importlib.import_module('cachetools') is ambient
        assert sys.modules['cachetools.keys'] is ambient_keys
        assert sys.dont_write_bytecode is flags_before
    finally:
        continue_load.set()
    first = first_load.result(timeout=5)
    loaded = list(executor.map(lambda _: load_unmodified_cachetools(), range(24)))

assert all(mod is first for mod in loaded)
assert first is not ambient
assert first.keys is not ambient_keys
assert sys.modules['cachetools'] is ambient
assert sys.modules['cachetools.keys'] is ambient_keys
assert sys.path == path_before
assert sys.dont_write_bytecode is flags_before
c = first.LRUCache(maxsize=4)
c['a'] = 1
assert c['a'] == 1
assert first.cached(c)(lambda: 2)() == 2
assert first.func.lru_cache(4)(lambda: 3)() == 3
"""
    result = subprocess.run([sys.executable, "-B", "-c", code], capture_output=True, text=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr


def test_pinned_manifest_digest_is_verified_independently(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upstream_bridge, "_PINNED_META_SHA256", "0" * 64)
    with pytest.raises(UpstreamBaselineError, match="digest mismatch"):
        verify_upstream_provenance()


def test_wheel_resolution_prefers_embedded_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package_dir = tmp_path / "package"
    bundled = package_dir / "_bundled_upstream"
    bundled.mkdir(parents=True)
    adjacent_checkout = tmp_path / "upstream_baseline"
    adjacent_checkout.mkdir()
    (adjacent_checkout / "UPSTREAM_META.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(upstream_bridge, "__file__", str(package_dir / "upstream_bridge.py"))
    assert resolve_upstream_dir() == (bundled.resolve(), "wheel")
    with pytest.raises(UpstreamBaselineError, match="UPSTREAM_META"):
        verify_upstream_provenance()


def test_failed_private_import_removes_partial_modules(tmp_path: Path) -> None:
    (tmp_path / "__init__.py").write_text("def (", encoding="utf-8")
    (tmp_path / "keys.py").write_text("", encoding="utf-8")
    before = {name for name in sys.modules if name.startswith("pi_edge_cache._upstream_cachetools_")}
    with pytest.raises(SyntaxError):
        upstream_bridge._load_pkg_isolated(tmp_path)
    assert {name for name in sys.modules if name.startswith("pi_edge_cache._upstream_cachetools_")} == before
    assert not list(tmp_path.glob("__pycache__"))
