"""Cryptographic provenance verification and isolated loader for pinned unmodified tkem/cachetools."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

from .errors import UpstreamBaselineError

_PINNED_META_SHA256 = "e717ed6ccf8d15ddbb75779f4b88a2db8eb651a7c60cdbfd6158de4ff97a6da2"
_PINNED_META_FILE_SHA256 = "43f2add102df1845aeb861fb16debc91b20bc901b2e7e5c9a0ee37a17d234313"
_PINNED_COMMIT = "e1d6511a04d61a819c61691965b5bbdc7511418c"
_PINNED_REPO = "https://github.com/tkem/cachetools"
_PINNED_LICENSE = "MIT"
_PINNED_OWNER_TYPE = "User"
_SUBMODULES = ("_decorator", "_descriptor", "_cached", "_cachedmethod", "func")

_LOAD_LOCK = threading.Lock()
_CACHED_MODULE: ModuleType | None = None
_CACHED_ROOT: Path | None = None


@dataclass(frozen=True, slots=True)
class UpstreamProvenance:
    """Verified cryptographic provenance summary for pinned tkem/cachetools."""

    verified: bool
    repo: str
    commit: str
    license: str
    owner_type: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    source_mode: str


@dataclass(frozen=True, slots=True)
class UpstreamProbeResult:
    """Measured behavior of unmodified tkem/cachetools on a workload/input."""

    policy: str
    supported: bool
    admitted: bool
    hit: bool
    evictions: int
    byte_footprint: int
    ram_budget_respected: bool
    crash_recovery_pct: float
    redacted_count: int
    admission_blocked: bool
    latency_ms: float
    failure_reason: str | None


def resolve_upstream_dir() -> tuple[Path, str]:
    """Resolve pinned upstream directory, preferring embedded wheel bundle over checkout."""
    package_dir = Path(__file__).resolve().parent
    bundled = package_dir / "_bundled_upstream"
    if bundled.is_dir():
        return bundled.resolve(), "wheel"

    backend_root = package_dir.parent
    checkout = backend_root / "upstream_baseline"
    if checkout.is_dir():
        return checkout.resolve(), "checkout"

    raise UpstreamBaselineError("Pinned upstream_baseline directory not found")


def verify_upstream_provenance() -> UpstreamProvenance:
    """Verify every pinned upstream file's length, SHA-256, Git blob SHA-1, and zero .pyc artifacts."""
    root, source_mode = resolve_upstream_dir()

    pyc_files = list(root.rglob("*.pyc")) + list(root.rglob("*.pyo")) + list(root.rglob("__pycache__"))
    if pyc_files:
        raise UpstreamBaselineError(f"Upstream baseline contains bytecode artifacts: {pyc_files[0].name}")

    meta_path = root / "UPSTREAM_META.json"
    if not meta_path.is_file():
        raise UpstreamBaselineError("Failed to read pinned UPSTREAM_META.json")

    try:
        raw_meta = meta_path.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw_meta).hexdigest() != _PINNED_META_FILE_SHA256:
            raise UpstreamBaselineError("UPSTREAM_META.json file digest mismatch")
        meta = json.loads(raw_meta.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpstreamBaselineError(f"Failed to parse pinned UPSTREAM_META.json: {exc}") from exc

    core = {
        "file_count": meta.get("file_count"),
        "files": meta.get("files"),
        "total_bytes": meta.get("total_bytes"),
        "upstream_commit": meta.get("upstream_commit"),
        "upstream_license": meta.get("upstream_license"),
        "upstream_owner_type": meta.get("upstream_owner_type"),
        "upstream_repo": meta.get("upstream_repo"),
    }
    canonical = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual_meta_sha256 = hashlib.sha256(canonical).hexdigest()

    if meta.get("meta_sha256") != actual_meta_sha256 or actual_meta_sha256 != _PINNED_META_SHA256:
        raise UpstreamBaselineError("UPSTREAM_META.json digest mismatch against pinned baseline")

    if meta.get("upstream_commit") != _PINNED_COMMIT or meta.get("upstream_repo") != _PINNED_REPO:
        raise UpstreamBaselineError("Upstream commit or repository mismatch")

    files_meta = meta.get("files")
    if not isinstance(files_meta, dict):
        raise UpstreamBaselineError("UPSTREAM_META.json files inventory invalid")

    paths = list(root.rglob("*"))
    if any(path.is_symlink() or path.is_junction() for path in paths):
        raise UpstreamBaselineError("Upstream baseline contains a filesystem link")
    actual_files = {p.relative_to(root).as_posix(): p for p in paths if p.is_file() and p != meta_path}
    if set(actual_files.keys()) != set(files_meta.keys()):
        raise UpstreamBaselineError("Upstream file set differs from pinned UPSTREAM_META.json")

    total_bytes = 0
    for rel, expected in files_meta.items():
        raw = actual_files[rel].read_bytes()
        if b"\r" in raw:
            raise UpstreamBaselineError(f"CRLF byte found in canonical LF baseline file: {rel}")
        sha256 = hashlib.sha256(raw).hexdigest()
        blob_sha1 = hashlib.sha1(f"blob {len(raw)}\0".encode("ascii") + raw).hexdigest()
        if (
            len(raw) != expected.get("bytes")
            or sha256 != expected.get("sha256")
            or blob_sha1 != expected.get("git_blob_sha1")
        ):
            raise UpstreamBaselineError(f"Cryptographic mismatch in upstream baseline file: {rel}")
        total_bytes += len(raw)

    if total_bytes != meta.get("total_bytes"):
        raise UpstreamBaselineError("Upstream baseline total_bytes mismatch")

    return UpstreamProvenance(
        verified=True,
        repo=_PINNED_REPO,
        commit=_PINNED_COMMIT,
        license=_PINNED_LICENSE,
        owner_type=_PINNED_OWNER_TYPE,
        file_count=len(files_meta),
        total_bytes=total_bytes,
        meta_sha256=actual_meta_sha256,
        source_mode=source_mode,
    )


def _load_pkg_isolated(pkg_dir: Path) -> ModuleType:
    """Execute verified source under private names without touching ambient import state."""
    suffix = hashlib.sha256(str(pkg_dir).encode("utf-8")).hexdigest()
    namespace = f"{__package__}._upstream_cachetools_{suffix}"
    loaded_names: list[str] = []

    def register(name: str, path: Path, *, package: bool = False) -> ModuleType:
        spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=[] if package else None)
        if spec is None or spec.loader is None:
            raise UpstreamBaselineError("Unable to construct ModuleSpec for upstream cachetools")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        loaded_names.append(name)
        return module

    def execute_source(module: ModuleType, path: Path) -> None:
        # Compile the verified source directly so importlib never reads or writes a bytecode cache.
        exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)

    init_file = pkg_dir / "__init__.py"
    try:
        root_mod = register(namespace, init_file, package=True)
        keys_path = pkg_dir / "keys.py"
        keys_module = register(f"{namespace}.keys", keys_path)
        execute_source(keys_module, keys_path)
        root_mod.__dict__["keys"] = keys_module
        execute_source(root_mod, init_file)
        for sub_name in _SUBMODULES:
            sub_path = pkg_dir / f"{sub_name}.py"
            sub_module = register(f"{namespace}.{sub_name}", sub_path)
            execute_source(sub_module, sub_path)
            setattr(root_mod, sub_name, sub_module)
        return root_mod
    except BaseException:
        for name in loaded_names:
            del sys.modules[name]
        raise


def load_unmodified_cachetools() -> ModuleType:
    """Return thread-safe cached reference to unmodified pinned tkem/cachetools."""
    global _CACHED_MODULE, _CACHED_ROOT
    root, _ = resolve_upstream_dir()
    with _LOAD_LOCK:
        if _CACHED_MODULE is not None and root == _CACHED_ROOT:
            return _CACHED_MODULE
        verify_upstream_provenance()
        pkg_dir = root / "src" / "cachetools"
        mod = _load_pkg_isolated(pkg_dir)
        _CACHED_MODULE = mod
        _CACHED_ROOT = root
        return mod


def probe_upstream_cache(
    *,
    policy: str,
    key_payload: Any,
    value_payload: Any,
    max_bytes: int,
    ram_used_mb: int,
    ram_cap_mb: int = 4096,
    soc_temp_c: float = 55.0,
    thermal_crit_c: float = 80.0,
    ttl_seconds: float = 60.0,
    simulate_power_loss: bool = False,
    variant_key_payload: Any | None = None,
) -> UpstreamProbeResult:
    """Probe unmodified tkem/cachetools on the exact same input to reveal baseline behavior & gaps."""
    ct = load_unmodified_cachetools()
    start = time.perf_counter()

    cache_cls_map: dict[str, Callable[[], Any]] = {
        "lru": lambda: ct.LRUCache(maxsize=64),
        "lfu": lambda: ct.LFUCache(maxsize=64),
        "ttl": lambda: ct.TTLCache(maxsize=64, ttl=ttl_seconds),
        "tlru": lambda: ct.TLRUCache(maxsize=64, ttu=lambda _k, _v, now: now + ttl_seconds),
    }
    factory = cache_cls_map.get(policy, cache_cls_map["lru"])
    cache = factory()

    encoded_val = json.dumps(value_payload, ensure_ascii=False, allow_nan=True) if not isinstance(value_payload, str) else value_payload
    encoded_key = json.dumps(key_payload, ensure_ascii=False, allow_nan=True) if not isinstance(key_payload, str) else key_payload
    byte_footprint = len(encoded_key.encode("utf-8", errors="replace")) + len(encoded_val.encode("utf-8", errors="replace"))

    # Upstream hashkey fails on nested dicts/lists; measure exact raw behavior
    failure_reason: str | None = None
    hit = False
    supported = True
    admitted = False
    recovered = False
    try:
        raw_key = ct.keys.hashkey(key_payload)
        cache[raw_key] = value_payload
        admitted = True
        if simulate_power_loss:
            # Volatile in-memory upstream cache is completely lost on power cycle
            cache = factory()
        recovered = raw_key in cache
        lookup_payload = variant_key_payload if variant_key_payload is not None else key_payload
        lookup_key = ct.keys.hashkey(lookup_payload)
        hit = lookup_key in cache
        if not hit and simulate_power_loss:
            failure_reason = "Volatile RAM cache wiped on power loss (0% recovery)"
        elif not hit and variant_key_payload is not None:
            failure_reason = "Non-canonical JSON whitespace/key-order caused cache miss"
    except TypeError:
        supported = False
        failure_reason = "Upstream hashkey TypeError on unhashable nested structure"

    if not admitted:
        byte_footprint = 0
    if (byte_footprint > max_bytes or ram_used_mb >= ram_cap_mb or soc_temp_c >= thermal_crit_c) and failure_reason is None:
        failure_reason = "Count-based upstream maxsize does not enforce the configured byte, RAM, or thermal limits"
    ram_respected = byte_footprint <= max_bytes and ram_used_mb < ram_cap_mb

    elapsed_ms = round((time.perf_counter() - start) * 1000.0, 4)
    return UpstreamProbeResult(
        policy=policy,
        supported=supported,
        admitted=admitted,
        hit=hit,
        evictions=0,
        byte_footprint=byte_footprint,
        ram_budget_respected=ram_respected,
        crash_recovery_pct=100.0 if recovered else 0.0,
        redacted_count=0,
        admission_blocked=False,
        latency_ms=elapsed_ms,
        failure_reason=failure_reason,
    )
