"""Hardened Pi 4B (4 GB RAM) edge cache engine with canonical keys, thermal/RAM governor, and SQLite WAL recovery."""

from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from .errors import AdmissionRejectedError, MemoryBudgetExceededError, PayloadValidationError, ThermalCriticalError
from .security import MAX_ENTRY_BYTES, MAX_JSON_DEPTH, SecurityScanResult, admit_or_raise, parse_json_document

CachePolicy = Literal["lru", "lfu", "ttl", "tlru"]
ThermalState = Literal["NOMINAL", "WARN", "CRITICAL"]
PI4B_RAM_CAP_MB = 4096


def canonicalize_value(value: Any, *, depth: int = 0) -> Any:
    """Recursively normalize Python/JSON structures into strict RFC-8259 canonical primitives."""
    if depth > MAX_JSON_DEPTH:
        raise PayloadValidationError("Cache payload exceeds JSON nesting limit", code="JSON_DEPTH_EXCEEDED")
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise PayloadValidationError("Non-RFC-8259 float (NaN/Infinity) rejected", code="NON_RFC8259_JSON")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise PayloadValidationError("JSON object keys must be strings", code="UNSUPPORTED_TYPE")
        return {key: canonicalize_value(item, depth=depth + 1) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(item, depth=depth + 1) for item in value]
    raise PayloadValidationError("Unsupported non-JSON type in cache payload", code="UNSUPPORTED_TYPE")


def _canonical_json(value: Any) -> str:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        encoded.encode("utf-8")
    except ValueError as exc:
        raise PayloadValidationError("Cache payload could not be encoded as UTF-8 JSON", code="INVALID_JSON") from exc
    return encoded


def _cache_time(now: float | None) -> float:
    timestamp = time.time() if now is None else now
    if not math.isfinite(timestamp):
        raise PayloadValidationError("Invalid cache clock value", code="INVALID_TTL")
    return timestamp


def canonical_cache_key(key_payload: Any) -> tuple[str, str]:
    """Produce deterministic SHA-256 cache key and canonical RFC-8259 JSON representation."""
    if isinstance(key_payload, str):
        stripped = key_payload.strip()
        if stripped.startswith(("{", "[")):
            parsed = parse_json_document(stripped)
            canon_obj = canonicalize_value(parsed)
        else:
            canon_obj = " ".join(stripped.split())
    else:
        canon_obj = canonicalize_value(key_payload)

    canonical_json = _canonical_json(canon_obj)
    digest = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    return digest, canonical_json


def prepare_cache_key(key_payload: Any) -> tuple[str, str, SecurityScanResult]:
    """Hash the original canonical key and prepare a credential-free display/storage value."""
    if isinstance(key_payload, (bytes, bytearray)):
        raw_key = bytes(key_payload)
        admit_or_raise(raw_key)
        key_payload = raw_key.decode("utf-8")
    if isinstance(key_payload, str) and not key_payload.lstrip().startswith(("{", "[")):
        scan = admit_or_raise(key_payload)
        digest, _ = canonical_cache_key(key_payload)
        return digest, _canonical_json(" ".join(scan.redacted_text.split())), scan

    digest, canonical = canonical_cache_key(key_payload)
    scan = admit_or_raise(canonical, enforce_json=True)
    if scan.redaction_hits:
        parse_json_document(scan.redacted_text)
    return digest, scan.redacted_text, scan


def _prepare_cache_value(payload: Any, *, enforce_json: bool) -> tuple[str, SecurityScanResult]:
    if isinstance(payload, (str, bytes, bytearray)):
        raw = bytes(payload) if isinstance(payload, bytearray) else payload
        scan = admit_or_raise(raw, enforce_json=enforce_json)
        value = parse_json_document(scan.redacted_text) if enforce_json else scan.redacted_text
        return _canonical_json(value), scan

    scan = admit_or_raise(_canonical_json(canonicalize_value(payload)), enforce_json=True)
    # Redacting object member names can introduce duplicates. Reject ambiguous persisted JSON.
    parse_json_document(scan.redacted_text)
    return scan.redacted_text, scan


@dataclass(frozen=True, slots=True)
class CacheEntryRecord:
    """In-memory and WAL-backed representation of a single cached inference entry."""

    cache_key: str
    canonical_key_json: str
    value_json: str
    byte_size: int
    payload_sha256: str
    ttl_seconds: float
    expires_at: float | None
    hits: int
    created_seq: int
    updated_seq: int
    redacted_classes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GovernorDecision:
    """Thermal and 4 GB RAM admission/shedding decision."""

    thermal_state: ThermalState
    effective_max_bytes: int
    ram_used_mb: int
    ram_cap_mb: int
    soc_temp_c: float
    allow_write: bool
    shed_target_ratio: float
    reason: str


class Pi4BThermalAndMemoryGovernor:
    """Enforces 4 GB Pi 4B RAM cap and 75C warn / 80C critical thermal hysteresis."""

    def __init__(
        self,
        *,
        ram_cap_mb: int = 4096,
        thermal_warn_c: float = 75.0,
        thermal_crit_c: float = 80.0,
        thermal_hysteresis_c: float = 72.0,
    ) -> None:
        if not 0 < ram_cap_mb <= PI4B_RAM_CAP_MB:
            raise ValueError("RAM cap must fit the Pi 4B 4 GB envelope")
        if not 0 < thermal_hysteresis_c < thermal_warn_c < thermal_crit_c < math.inf:
            raise ValueError("Thermal thresholds must rise from hysteresis to warning to critical")
        self.ram_cap_mb = ram_cap_mb
        self.thermal_warn_c = thermal_warn_c
        self.thermal_crit_c = thermal_crit_c
        self.thermal_hysteresis_c = thermal_hysteresis_c
        self._latched_critical = False

    def evaluate(self, *, max_bytes: int, ram_used_mb: int, soc_temp_c: float) -> GovernorDecision:
        """Evaluate current thermal and 4 GB RAM state and return bounded cache capacity."""
        if ram_used_mb < 0 or not math.isfinite(soc_temp_c):
            raise PayloadValidationError("Invalid temperature or RAM reading", code="INVALID_ENVIRONMENT")
        headroom = max(0, self.ram_cap_mb - ram_used_mb) * 1024 * 1024
        usable_bytes = min(max_bytes, headroom)
        if soc_temp_c >= self.thermal_crit_c or ram_used_mb >= self.ram_cap_mb:
            self._latched_critical = True
            return GovernorDecision(
                thermal_state="CRITICAL",
                effective_max_bytes=min(usable_bytes, max_bytes // 4),
                ram_used_mb=ram_used_mb,
                ram_cap_mb=self.ram_cap_mb,
                soc_temp_c=soc_temp_c,
                allow_write=False,
                shed_target_ratio=0.25,
                reason=(
                    f"Critical latch active (SoC {soc_temp_c:.1f}C / RAM {ram_used_mb} MB vs {self.ram_cap_mb} MB cap)"
                ),
            )

        if self._latched_critical:
            if soc_temp_c <= self.thermal_hysteresis_c and ram_used_mb <= int(self.ram_cap_mb * 0.80):
                self._latched_critical = False
            else:
                return GovernorDecision(
                    thermal_state="CRITICAL",
                    effective_max_bytes=min(usable_bytes, max_bytes // 4),
                    ram_used_mb=ram_used_mb,
                    ram_cap_mb=self.ram_cap_mb,
                    soc_temp_c=soc_temp_c,
                    allow_write=False,
                    shed_target_ratio=0.25,
                    reason=f"Critical thermal/RAM latch held until <= {self.thermal_hysteresis_c:.1f}C",
                )

        if soc_temp_c >= self.thermal_warn_c or ram_used_mb >= int(self.ram_cap_mb * 0.85):
            return GovernorDecision(
                thermal_state="WARN",
                effective_max_bytes=min(usable_bytes, max_bytes * 3 // 5),
                ram_used_mb=ram_used_mb,
                ram_cap_mb=self.ram_cap_mb,
                soc_temp_c=soc_temp_c,
                allow_write=True,
                shed_target_ratio=0.60,
                reason=f"Warn throttle active at {soc_temp_c:.1f}C / {ram_used_mb} MB RAM (trimmed to 60% budget)",
            )

        return GovernorDecision(
            thermal_state="NOMINAL",
            effective_max_bytes=usable_bytes,
            ram_used_mb=ram_used_mb,
            ram_cap_mb=self.ram_cap_mb,
            soc_temp_c=soc_temp_c,
            allow_write=True,
            shed_target_ratio=1.0,
            reason="Nominal thermal & 4 GB RAM envelope",
        )


class SQLiteWalCacheStore:
    """Crash-durable SQLite WAL (synchronous=FULL) cache backing store with micro-batching."""

    def __init__(self, db_path: Path, *, batch_size: int = 16) -> None:
        self.db_path = db_path
        self.batch_size = max(1, batch_size)
        self._lock = threading.Lock()
        self._closed = False
        self._pending_ops = 0
        self.wal_commits_executed = 0
        self.wal_writes_logical = 0
        self.wal_changes_logical = 0
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._open_connection()
        try:
            self._init_schema()
        except BaseException:
            self._conn.close()
            raise

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        try:
            if conn.execute("PRAGMA journal_mode=WAL;").fetchone()[0] != "wal":
                raise sqlite3.OperationalError("SQLite WAL mode is unavailable")
            conn.execute("PRAGMA synchronous=FULL;")
            if conn.execute("PRAGMA synchronous;").fetchone()[0] != 2:
                raise sqlite3.OperationalError("SQLite FULL synchronization is unavailable")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.execute("PRAGMA temp_store=MEMORY;")
            conn.execute("PRAGMA busy_timeout=5000;")
        except BaseException:
            conn.close()
            raise
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_entries (
                    cache_key TEXT PRIMARY KEY,
                    canonical_key_json TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    byte_size INTEGER NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    ttl_seconds REAL NOT NULL,
                    expires_at REAL,
                    hits INTEGER NOT NULL DEFAULT 1,
                    created_seq INTEGER NOT NULL,
                    updated_seq INTEGER NOT NULL,
                    redacted_classes TEXT NOT NULL
                );
                """
            )
            self._conn.execute("PRAGMA wal_checkpoint(PASSIVE);")

    def pragma_state(self) -> dict[str, str]:
        """Return live SQLite PRAGMA journal_mode and synchronous values."""
        with self._lock:
            jm = str(self._conn.execute("PRAGMA journal_mode;").fetchone()[0])
            sync = str(self._conn.execute("PRAGMA synchronous;").fetchone()[0])
        return {"journal_mode": jm, "synchronous": sync}

    def upsert(self, record: CacheEntryRecord, *, immediate_commit: bool = False) -> None:
        """Stage or commit an entry to SQLite WAL."""
        self.apply_changes((), record, immediate_commit=immediate_commit)

    def delete(self, cache_key: str, *, immediate_commit: bool = False) -> None:
        """Delete an evicted or expired entry from SQLite WAL."""
        self.apply_changes((cache_key,), None, immediate_commit=immediate_commit)

    def _upsert_unlocked(self, record: CacheEntryRecord) -> None:
        self._conn.execute(
                """
                INSERT INTO cache_entries (
                    cache_key, canonical_key_json, value_json, byte_size, payload_sha256,
                    ttl_seconds, expires_at, hits, created_seq, updated_seq, redacted_classes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    canonical_key_json = excluded.canonical_key_json,
                    value_json = excluded.value_json,
                    byte_size = excluded.byte_size,
                    payload_sha256 = excluded.payload_sha256,
                    ttl_seconds = excluded.ttl_seconds,
                    expires_at = excluded.expires_at,
                    hits = excluded.hits,
                    created_seq = excluded.created_seq,
                    updated_seq = excluded.updated_seq,
                    redacted_classes = excluded.redacted_classes;
                """,
                (
                    record.cache_key,
                    record.canonical_key_json,
                    record.value_json,
                    record.byte_size,
                    record.payload_sha256,
                    record.ttl_seconds,
                    record.expires_at,
                    record.hits,
                    record.created_seq,
                    record.updated_seq,
                    json.dumps(list(record.redacted_classes)),
                ),
        )

    def apply_changes(
        self, deleted: tuple[str, ...], record: CacheEntryRecord | None, *, immediate_commit: bool
    ) -> None:
        """Stage every eviction and the corresponding write as a single change."""
        writes = len(deleted) + (record is not None)
        if not writes:
            return
        with self._lock:
            had_pending = self._conn.in_transaction
            self._conn.execute("SAVEPOINT cache_change;" if had_pending else "BEGIN IMMEDIATE;")
            pending = self._pending_ops + writes
            commit = immediate_commit or pending >= self.batch_size
            try:
                if deleted:
                    self._conn.executemany("DELETE FROM cache_entries WHERE cache_key = ?;", ((key,) for key in deleted))
                if record is not None:
                    self._upsert_unlocked(record)
                if commit:
                    self._conn.execute("COMMIT;")
                elif had_pending:
                    self._conn.execute("RELEASE cache_change;")
            except BaseException:
                if not self._conn.in_transaction:
                    self._pending_ops = 0
                elif had_pending:
                    self._conn.execute("ROLLBACK TO cache_change;")
                    self._conn.execute("RELEASE cache_change;")
                else:
                    self._conn.execute("ROLLBACK;")
                raise
            self.wal_writes_logical += writes
            self.wal_changes_logical += 1
            self._pending_ops = 0 if commit else pending
            self.wal_commits_executed += int(commit)

    def _flush_unlocked(self) -> None:
        if self._conn.in_transaction:
            self._conn.execute("COMMIT;")
            self.wal_commits_executed += 1
            self._pending_ops = 0

    def flush(self) -> None:
        """Commit any open micro-batch transaction cleanly."""
        with self._lock:
            self._flush_unlocked()

    def simulate_abrupt_power_loss(self) -> int:
        """Simulate power-loss restart: drop un-committed RAM batch, reopen WAL, verify checksums, and reload."""
        with self._lock:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
                self._pending_ops = 0
            self._conn.close()
            self._conn = self._open_connection()
            return sum(1 for _ in self._iter_records_unlocked())

    def _iter_records_unlocked(self) -> Iterator[CacheEntryRecord]:
        """Load and checksum-verify all persisted WAL rows."""
        cursor = self._conn.execute(
            """
            SELECT cache_key, canonical_key_json, value_json, byte_size, payload_sha256,
                   ttl_seconds, expires_at, hits, created_seq, updated_seq, redacted_classes
            FROM cache_entries
            WHERE byte_size BETWEEN 1 AND ?
              AND length(CAST(canonical_key_json AS BLOB)) + length(CAST(value_json AS BLOB)) = byte_size
              AND length(redacted_classes) <= 1024
            ORDER BY updated_seq ASC;
            """,
            (MAX_ENTRY_BYTES,),
        )
        for row in cursor:
            try:
                key, canonical, value, size, digest, ttl, expiry, hits, created, updated, raw_classes = row
                value_bytes = value.encode("utf-8")
                canonical_bytes = canonical.encode("utf-8")
                classes = json.loads(raw_classes)
                if (
                    len(key) != 64 or any(char not in "0123456789abcdef" for char in key)
                    or ("[REDACTED:" not in canonical and hashlib.sha256(canonical_bytes).hexdigest() != key)
                    or size != len(value_bytes) + len(canonical_bytes)
                    or hashlib.sha256(value_bytes).hexdigest() != digest
                    or not isinstance(classes, list)
                    or not all(isinstance(cls, str) for cls in classes)
                    or not all(isinstance(field, int) and field >= 1 for field in (hits, created, updated))
                    or created > updated
                    or not math.isfinite(ttl)
                    or ttl <= 0
                    or (expiry is not None and not math.isfinite(expiry))
                ):
                    continue
                yield CacheEntryRecord(key, canonical, value, size, digest, ttl, expiry, hits, created, updated, tuple(classes))
            except (AttributeError, TypeError, ValueError):
                continue

    @contextmanager
    def records(self) -> Iterator[Iterator[CacheEntryRecord]]:
        """Stream rows under the store lock while a cache rebuilds its bounded resident set."""
        with self._lock:
            yield self._iter_records_unlocked()

    def load_all(self) -> list[CacheEntryRecord]:
        """Thread-safe checksum-verified load of all persisted WAL rows."""
        with self.records() as records:
            return list(records)

    def parity_fingerprint(self) -> str:
        """Compute deterministic SHA-256 fingerprint over sorted committed WAL rows."""
        with self._lock:
            if self._conn.in_transaction:
                raise RuntimeError("Flush pending cache writes before fingerprinting durable rows")
            rows = sorted(self._iter_records_unlocked(), key=lambda r: r.cache_key)
        canonical = json.dumps(
            [[r.cache_key, r.payload_sha256, r.byte_size] for r in rows],
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def close(self) -> None:
        """Flush and close SQLite connection cleanly."""
        with self._lock:
            if not self._closed:
                try:
                    self._flush_unlocked()
                finally:
                    self._conn.close()
                    self._closed = True


class PiEdgeCache:
    """Memory-bounded, thermally governed, crash-durable, admission-firewalled Pi 4B edge cache."""

    def __init__(
        self,
        *,
        policy: CachePolicy = "lru",
        max_bytes: int = 1024 * 1024,
        ram_cap_mb: int = 4096,
        thermal_warn_c: float = 75.0,
        thermal_crit_c: float = 80.0,
        thermal_hysteresis_c: float = 72.0,
        ttl_seconds: float = 300.0,
        wal_path: Path | None = None,
        wal_batch_size: int = 16,
    ) -> None:
        self.policy = policy
        self.max_bytes = max(1, max_bytes)
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("Cache TTL must be positive and finite")
        self.ttl_seconds = ttl_seconds
        self.governor = Pi4BThermalAndMemoryGovernor(
            ram_cap_mb=ram_cap_mb,
            thermal_warn_c=thermal_warn_c,
            thermal_crit_c=thermal_crit_c,
            thermal_hysteresis_c=thermal_hysteresis_c,
        )
        self.wal = SQLiteWalCacheStore(wal_path, batch_size=wal_batch_size) if wal_path is not None else None
        self._entries: OrderedDict[str, CacheEntryRecord] = OrderedDict()
        self._current_bytes = 0
        self._effective_max_bytes = self.max_bytes
        self._seq = 0
        self._closed = False
        self.evictions = 0
        self.hits = 0
        self.misses = 0
        self.redactions_total = 0
        self.rejections_total = 0
        self._lock = threading.Lock()

        if self.wal is not None:
            try:
                self._restore(time.time())
            except BaseException:
                self.wal.close()
                raise

    @property
    def current_bytes(self) -> int:
        with self._lock:
            return self._current_bytes

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("Cache is closed")

    def _victims(self, bytes_to_free: int, now: float, *, replacing: str | None = None) -> tuple[str, ...]:
        if bytes_to_free <= 0:
            return ()
        ordered: Iterable[CacheEntryRecord] = self._entries.values()
        if self.policy == "lfu":
            ordered = sorted(ordered, key=lambda rec: (rec.hits, rec.updated_seq))
        elif self.policy in ("ttl", "tlru"):
            ordered = sorted(
                ordered,
                key=lambda rec: (
                    rec.expires_at is None or rec.expires_at > now,
                    rec.expires_at if self.policy == "tlru" and rec.expires_at is not None else math.inf,
                    rec.updated_seq,
                ),
            )
        victims: list[str] = []
        for rec in ordered:
            if rec.cache_key != replacing:
                victims.append(rec.cache_key)
                bytes_to_free -= rec.byte_size
                if bytes_to_free <= 0:
                    break
        return tuple(victims)

    def _remove_entries(self, keys: tuple[str, ...]) -> None:
        for key in keys:
            self._current_bytes -= self._entries.pop(key).byte_size
        self.evictions += len(keys)

    def _restore(self, now: float, *, prune: bool = True) -> None:
        assert self.wal is not None
        self._entries.clear()
        self._current_bytes = 0
        discard: list[str] = []
        with self.wal.records() as records:
            for rec in records:
                self._seq = max(self._seq, rec.updated_seq)
                ambiguous_legacy_key = (
                    "[REDACTED:" in rec.canonical_key_json
                    and bool(rec.redacted_classes)
                    and hashlib.sha256(rec.canonical_key_json.encode("utf-8")).hexdigest() == rec.cache_key
                )
                if ambiguous_legacy_key or rec.byte_size > self._effective_max_bytes or (
                    rec.expires_at is not None and rec.expires_at <= now
                ):
                    discard.append(rec.cache_key)
                    continue
                self._entries[rec.cache_key] = rec
                self._current_bytes += rec.byte_size
                victims = self._victims(self._current_bytes - self._effective_max_bytes, now)
                discard.extend(victims)
                self._remove_entries(victims)
        if prune:
            self.wal.apply_changes(tuple(discard), None, immediate_commit=True)

    def _persist(
        self, deleted: tuple[str, ...], record: CacheEntryRecord | None, now: float, *, immediate_commit: bool
    ) -> None:
        if self.wal is not None:
            try:
                self.wal.apply_changes(deleted, record, immediate_commit=immediate_commit)
            except sqlite3.Error:
                # SQLite may roll back the whole pending batch after an I/O error.
                self._restore(now, prune=False)
                raise

    def _apply_environment(self, ram_used_mb: int, soc_temp_c: float, now: float) -> GovernorDecision:
        decision = self.governor.evaluate(max_bytes=self.max_bytes, ram_used_mb=ram_used_mb, soc_temp_c=soc_temp_c)
        self._effective_max_bytes = decision.effective_max_bytes
        victims = self._victims(self._current_bytes - self._effective_max_bytes, now)
        self._persist(victims, None, now, immediate_commit=True)
        self._remove_entries(victims)
        return decision

    def apply_environment(
        self,
        *,
        ram_used_mb: int = 2048,
        soc_temp_c: float = 55.0,
        now: float | None = None,
    ) -> GovernorDecision:
        """Apply Pi 4B RAM and thermal policy, shedding excess entries when needed."""
        with self._lock:
            self._ensure_open()
            return self._apply_environment(ram_used_mb, soc_temp_c, _cache_time(now))

    def put(
        self,
        key_payload: Any,
        value_payload: Any,
        *,
        ram_used_mb: int = 2048,
        soc_temp_c: float = 55.0,
        ttl_seconds: float | None = None,
        now: float | None = None,
        immediate_commit: bool = False,
        enforce_json_value: bool = False,
    ) -> tuple[CacheEntryRecord, GovernorDecision]:
        """Admit, redact, canonically key, and persist an entry under Pi 4B RAM/thermal bounds."""
        with self._lock:
            self._ensure_open()
            ts = _cache_time(now)
            decision = self._apply_environment(ram_used_mb, soc_temp_c, ts)
            if not decision.allow_write:
                self.rejections_total += 1
                raise ThermalCriticalError(decision.reason)

            try:
                digest, canonical, key_scan = prepare_cache_key(key_payload)
                value, value_scan = _prepare_cache_value(value_payload, enforce_json=enforce_json_value)
                ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
                if not math.isfinite(ttl) or ttl <= 0 or not math.isfinite(ts + ttl):
                    raise PayloadValidationError("Invalid cache expiration time", code="INVALID_TTL")
                value_bytes = value.encode("utf-8")
                byte_size = len(canonical.encode("utf-8")) + len(value_bytes)
                if byte_size > min(MAX_ENTRY_BYTES, decision.effective_max_bytes):
                    raise MemoryBudgetExceededError(
                        f"Entry size {byte_size} bytes exceeds effective Pi 4B cache budget ({decision.effective_max_bytes} bytes)"
                    )
            except (AdmissionRejectedError, MemoryBudgetExceededError, PayloadValidationError):
                self.rejections_total += 1
                raise

            old = self._entries.get(digest)
            if old is not None and old.expires_at is not None and old.expires_at <= ts:
                old = None
            replaced_bytes = self._entries[digest].byte_size if digest in self._entries else 0
            victims = self._victims(self._current_bytes + byte_size - replaced_bytes - self._effective_max_bytes, ts, replacing=digest)
            seq = self._seq + 1
            record = CacheEntryRecord(
                cache_key=digest,
                canonical_key_json=canonical,
                value_json=value,
                byte_size=byte_size,
                payload_sha256=hashlib.sha256(value_bytes).hexdigest(),
                ttl_seconds=ttl,
                expires_at=ts + ttl if self.policy in ("ttl", "tlru") else None,
                hits=old.hits if old else 1,
                created_seq=old.created_seq if old else seq,
                updated_seq=seq,
                redacted_classes=tuple(sorted(set(key_scan.classes_triggered) | set(value_scan.classes_triggered))),
            )
            self._persist(victims, record, ts, immediate_commit=immediate_commit)
            self._remove_entries(victims)
            self._entries[digest] = record
            self._entries.move_to_end(digest)
            self._current_bytes += byte_size - replaced_bytes
            self._seq = seq
            self.redactions_total += len(key_scan.redaction_hits) + len(value_scan.redaction_hits)
            return record, decision

    def get(self, key_payload: Any, *, now: float | None = None) -> CacheEntryRecord | None:
        """Look up the canonical digest, expiring stale records before returning a hit."""
        digest, _, _ = prepare_cache_key(key_payload)
        with self._lock:
            self._ensure_open()
            ts = _cache_time(now)
            rec = self._entries.get(digest)
            if rec is None:
                self.misses += 1
                return None
            if rec.expires_at is not None and rec.expires_at <= ts:
                self._persist((digest,), None, ts, immediate_commit=True)
                self._remove_entries((digest,))
                self.misses += 1
                return None
            self.hits += 1
            self._seq += 1
            updated = replace(rec, hits=rec.hits + 1, updated_seq=self._seq)
            self._entries[digest] = updated
            self._entries.move_to_end(digest)
            return updated

    def simulate_power_loss_recover(self, *, now: float | None = None) -> int:
        """Discard uncommitted writes and reload only valid, live persistent entries."""
        with self._lock:
            self._ensure_open()
            ts = _cache_time(now)
            if self.wal is None:
                self._entries.clear()
                self._current_bytes = 0
            else:
                self.wal.simulate_abrupt_power_loss()
                self._restore(ts)
            return len(self._entries)

    def close(self) -> None:
        with self._lock:
            try:
                if self.wal is not None:
                    self.wal.close()
            finally:
                self._closed = True
