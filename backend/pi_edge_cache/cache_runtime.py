"""Hardened Pi 4B (4 GB RAM) edge cache engine with canonical keys, thermal/RAM governor, and SQLite WAL recovery."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .errors import AdmissionRejectedError, MemoryBudgetExceededError, PayloadValidationError, ThermalCriticalError
from .security import MAX_ENTRY_BYTES, audit_and_redact_payload, parse_json_document, redact_secrets

CachePolicy = Literal["lru", "lfu", "ttl", "tlru"]
ThermalState = Literal["NOMINAL", "WARN", "CRITICAL"]


def canonicalize_value(value: Any) -> Any:
    """Recursively normalize Python/JSON structures into strict RFC-8259 canonical primitives."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise PayloadValidationError("Non-RFC-8259 float (NaN/Infinity) rejected", code="NON_RFC8259_JSON")
        return value
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        normalized: dict[str, Any] = {}
        for k in sorted(value.keys(), key=lambda item: str(item)):
            normalized[str(k)] = canonicalize_value(value[k])
        return normalized
    if isinstance(value, (list, tuple)):
        return [canonicalize_value(item) for item in value]
    raise PayloadValidationError(f"Unsupported non-JSON type in cache payload: {type(value).__name__}", code="UNSUPPORTED_TYPE")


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

    canonical_json = json.dumps(canon_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    digest = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    return digest, canonical_json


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
        self.ram_cap_mb = ram_cap_mb
        self.thermal_warn_c = thermal_warn_c
        self.thermal_crit_c = thermal_crit_c
        self.thermal_hysteresis_c = thermal_hysteresis_c
        self._latched_critical = False

    def evaluate(self, *, max_bytes: int, ram_used_mb: int, soc_temp_c: float) -> GovernorDecision:
        """Evaluate current thermal and 4 GB RAM state and return bounded cache capacity."""
        if soc_temp_c >= self.thermal_crit_c or ram_used_mb >= self.ram_cap_mb:
            self._latched_critical = True
            return GovernorDecision(
                thermal_state="CRITICAL",
                effective_max_bytes=max(256, int(max_bytes * 0.25)),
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
                    effective_max_bytes=max(256, int(max_bytes * 0.25)),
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
                effective_max_bytes=max(512, int(max_bytes * 0.60)),
                ram_used_mb=ram_used_mb,
                ram_cap_mb=self.ram_cap_mb,
                soc_temp_c=soc_temp_c,
                allow_write=True,
                shed_target_ratio=0.60,
                reason=f"Warn throttle active at {soc_temp_c:.1f}C / {ram_used_mb} MB RAM (trimmed to 60% budget)",
            )

        return GovernorDecision(
            thermal_state="NOMINAL",
            effective_max_bytes=max_bytes,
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
        self._pending_ops = 0
        self.wal_commits_executed = 0
        self.wal_writes_logical = 0
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None, check_same_thread=False)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA busy_timeout=5000;")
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
        with self._lock:
            if not self._conn.in_transaction:
                self._conn.execute("BEGIN IMMEDIATE;")
            self._conn.execute(
                """
                INSERT INTO cache_entries (
                    cache_key, canonical_key_json, value_json, byte_size, payload_sha256,
                    ttl_seconds, expires_at, hits, created_seq, updated_seq, redacted_classes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    byte_size = excluded.byte_size,
                    payload_sha256 = excluded.payload_sha256,
                    ttl_seconds = excluded.ttl_seconds,
                    expires_at = excluded.expires_at,
                    hits = excluded.hits,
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
            self.wal_writes_logical += 1
            self._pending_ops += 1
            if immediate_commit or self._pending_ops >= self.batch_size:
                self._conn.execute("COMMIT;")
                self.wal_commits_executed += 1
                self._pending_ops = 0

    def delete(self, cache_key: str, *, immediate_commit: bool = False) -> None:
        """Delete an evicted or expired entry from SQLite WAL."""
        with self._lock:
            if not self._conn.in_transaction:
                self._conn.execute("BEGIN IMMEDIATE;")
            self._conn.execute("DELETE FROM cache_entries WHERE cache_key = ?;", (cache_key,))
            self.wal_writes_logical += 1
            self._pending_ops += 1
            if immediate_commit or self._pending_ops >= self.batch_size:
                self._conn.execute("COMMIT;")
                self.wal_commits_executed += 1
                self._pending_ops = 0

    def flush(self) -> None:
        """Commit any open micro-batch transaction cleanly."""
        with self._lock:
            if self._conn.in_transaction:
                self._conn.execute("COMMIT;")
                self.wal_commits_executed += 1
                self._pending_ops = 0

    def simulate_abrupt_power_loss(self) -> int:
        """Simulate power-loss restart: drop un-committed RAM batch, reopen WAL, verify checksums, and reload."""
        with self._lock:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK;")
                self._pending_ops = 0
            self._conn.close()
            self._conn = self._open_connection()
            rows = self.load_all_unlocked()
        return len(rows)

    def load_all_unlocked(self) -> list[CacheEntryRecord]:
        """Load and checksum-verify all persisted WAL rows."""
        cursor = self._conn.execute(
            """
            SELECT cache_key, canonical_key_json, value_json, byte_size, payload_sha256,
                   ttl_seconds, expires_at, hits, created_seq, updated_seq, redacted_classes
            FROM cache_entries
            ORDER BY updated_seq ASC;
            """
        )
        records: list[CacheEntryRecord] = []
        for row in cursor.fetchall():
            expected_sha = hashlib.sha256(str(row[2]).encode("utf-8")).hexdigest()
            if expected_sha != row[4]:
                continue
            classes = tuple(json.loads(str(row[10])))
            records.append(
                CacheEntryRecord(
                    cache_key=str(row[0]),
                    canonical_key_json=str(row[1]),
                    value_json=str(row[2]),
                    byte_size=int(row[3]),
                    payload_sha256=str(row[4]),
                    ttl_seconds=float(row[5]),
                    expires_at=float(row[6]) if row[6] is not None else None,
                    hits=int(row[7]),
                    created_seq=int(row[8]),
                    updated_seq=int(row[9]),
                    redacted_classes=classes,
                )
            )
        return records

    def load_all(self) -> list[CacheEntryRecord]:
        """Thread-safe checksum-verified load of all persisted WAL rows."""
        with self._lock:
            return self.load_all_unlocked()

    def parity_fingerprint(self) -> str:
        """Compute deterministic SHA-256 fingerprint over sorted committed WAL rows."""
        rows = sorted(self.load_all(), key=lambda r: r.cache_key)
        canonical = json.dumps(
            [[r.cache_key, r.payload_sha256, r.byte_size] for r in rows],
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def close(self) -> None:
        """Flush and close SQLite connection cleanly."""
        self.flush()
        with self._lock:
            self._conn.close()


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
        self.policy: CachePolicy = policy
        self.max_bytes = max(256, max_bytes)
        self.ttl_seconds = max(0.01, ttl_seconds)
        self.governor = Pi4BThermalAndMemoryGovernor(
            ram_cap_mb=ram_cap_mb,
            thermal_warn_c=thermal_warn_c,
            thermal_crit_c=thermal_crit_c,
            thermal_hysteresis_c=thermal_hysteresis_c,
        )
        self.wal: SQLiteWalCacheStore | None = (
            SQLiteWalCacheStore(wal_path, batch_size=wal_batch_size) if wal_path is not None else None
        )
        self._entries: OrderedDict[str, CacheEntryRecord] = OrderedDict()
        self._current_bytes = 0
        self._seq = 0
        self.evictions = 0
        self.hits = 0
        self.misses = 0
        self.redactions_total = 0
        self.rejections_total = 0
        self._lock = threading.Lock()

        if self.wal is not None:
            for rec in self.wal.load_all():
                self._entries[rec.cache_key] = rec
                self._current_bytes += rec.byte_size
                self._seq = max(self._seq, rec.updated_seq)

    @property
    def current_bytes(self) -> int:
        return self._current_bytes

    def __len__(self) -> int:
        return len(self._entries)

    def _evict_one(self, now: float, *, immediate_commit: bool) -> bool:
        if not self._entries:
            return False

        # Purge expired entries first for ttl / tlru
        if self.policy in ("ttl", "tlru"):
            for k, rec in list(self._entries.items()):
                if rec.expires_at is not None and rec.expires_at <= now:
                    del self._entries[k]
                    self._current_bytes -= rec.byte_size
                    self.evictions += 1
                    if self.wal is not None:
                        self.wal.delete(k, immediate_commit=immediate_commit)
                    return True

        if self.policy == "lfu":
            victim_key = min(self._entries.keys(), key=lambda k: (self._entries[k].hits, self._entries[k].updated_seq))
        elif self.policy == "tlru":
            victim_key = min(
                self._entries.keys(),
                key=lambda k: (
                    self._entries[k].expires_at if self._entries[k].expires_at is not None else float("inf"),
                    self._entries[k].updated_seq,
                ),
            )
        else:
            victim_key = next(iter(self._entries))

        rec = self._entries.pop(victim_key)
        self._current_bytes -= rec.byte_size
        self.evictions += 1
        if self.wal is not None:
            self.wal.delete(victim_key, immediate_commit=immediate_commit)
        return True

    def _enforce_budget(self, budget_bytes: int, now: float, *, immediate_commit: bool) -> int:
        evicted = 0
        while self._current_bytes > budget_bytes and self._entries:
            if not self._evict_one(now, immediate_commit=immediate_commit):
                break
            evicted += 1
        return evicted

    def apply_environment(
        self,
        *,
        ram_used_mb: int = 2048,
        soc_temp_c: float = 55.0,
        now: float | None = None,
    ) -> GovernorDecision:
        """Apply Pi 4B RAM & thermal policy immediately, shedding excess entries when needed."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            decision = self.governor.evaluate(max_bytes=self.max_bytes, ram_used_mb=ram_used_mb, soc_temp_c=soc_temp_c)
            self._enforce_budget(decision.effective_max_bytes, ts, immediate_commit=True)
            return decision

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
        ts = time.monotonic() if now is None else now
        with self._lock:
            decision = self.governor.evaluate(max_bytes=self.max_bytes, ram_used_mb=ram_used_mb, soc_temp_c=soc_temp_c)
            self._enforce_budget(decision.effective_max_bytes, ts, immediate_commit=True)

            if not decision.allow_write:
                self.rejections_total += 1
                raise ThermalCriticalError(decision.reason)

            # Canonicalize & validate key
            if isinstance(key_payload, (bytes, bytearray)):
                key_audit = audit_and_redact_payload(bytes(key_payload))
                if not key_audit.admitted:
                    self.rejections_total += 1
                    raise AdmissionRejectedError(
                        f"Key blocked by admission firewall: {', '.join(key_audit.rejection_reasons)}"
                    )
                cache_key, canon_key_json = canonical_cache_key(key_audit.redacted_text)
            else:
                raw_key_str = (
                    key_payload
                    if isinstance(key_payload, str)
                    else json.dumps(canonicalize_value(key_payload), ensure_ascii=False, allow_nan=False)
                )
                key_audit = audit_and_redact_payload(raw_key_str)
                if not key_audit.admitted:
                    self.rejections_total += 1
                    raise AdmissionRejectedError(
                        f"Key blocked by admission firewall: {', '.join(key_audit.rejection_reasons)}"
                    )
                cache_key, canon_key_json = canonical_cache_key(
                    key_audit.redacted_text if isinstance(key_payload, str) else json.loads(key_audit.redacted_text)
                )

            # Validate & redact value
            if isinstance(value_payload, (bytes, bytearray)):
                val_raw: str | bytes = bytes(value_payload)
                val_audit = audit_and_redact_payload(val_raw, enforce_json=enforce_json_value)
            elif isinstance(value_payload, str):
                val_audit = audit_and_redact_payload(value_payload, enforce_json=enforce_json_value)
            else:
                canon_val_obj = canonicalize_value(value_payload)
                val_str = json.dumps(canon_val_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
                val_audit = audit_and_redact_payload(val_str, enforce_json=True)

            if not val_audit.admitted:
                self.rejections_total += 1
                raise AdmissionRejectedError(
                    f"Value blocked by admission firewall: {', '.join(val_audit.rejection_reasons)}"
                )

            redacted_val_str = val_audit.redacted_text
            if enforce_json_value and isinstance(value_payload, str):
                parsed_redacted = parse_json_document(redacted_val_str)
                value_json = json.dumps(parsed_redacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
            elif isinstance(value_payload, str):
                value_json = json.dumps(redacted_val_str, ensure_ascii=False, allow_nan=False)
            else:
                parsed_redacted = parse_json_document(redacted_val_str)
                value_json = json.dumps(parsed_redacted, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)

            byte_size = len(canon_key_json.encode("utf-8")) + len(value_json.encode("utf-8"))
            if byte_size > MAX_ENTRY_BYTES or byte_size > decision.effective_max_bytes:
                self.rejections_total += 1
                raise MemoryBudgetExceededError(
                    f"Entry size {byte_size} bytes exceeds effective Pi 4B cache budget ({decision.effective_max_bytes} bytes)"
                )

            if cache_key in self._entries:
                old = self._entries.pop(cache_key)
                self._current_bytes -= old.byte_size

            while self._current_bytes + byte_size > decision.effective_max_bytes and self._entries:
                self._evict_one(ts, immediate_commit=immediate_commit)

            self._seq += 1
            eff_ttl = self.ttl_seconds if ttl_seconds is None else max(0.01, ttl_seconds)
            expires_at = (ts + eff_ttl) if self.policy in ("ttl", "tlru") else None
            payload_sha256 = hashlib.sha256(value_json.encode("utf-8")).hexdigest()
            classes = tuple(sorted(set(key_audit.classes_triggered) | set(val_audit.classes_triggered)))
            self.redactions_total += len(key_audit.redaction_hits) + len(val_audit.redaction_hits)

            record = CacheEntryRecord(
                cache_key=cache_key,
                canonical_key_json=canon_key_json,
                value_json=value_json,
                byte_size=byte_size,
                payload_sha256=payload_sha256,
                ttl_seconds=eff_ttl,
                expires_at=expires_at,
                hits=1,
                created_seq=self._seq,
                updated_seq=self._seq,
                redacted_classes=classes,
            )
            self._entries[cache_key] = record
            self._current_bytes += byte_size
            if self.wal is not None:
                self.wal.upsert(record, immediate_commit=immediate_commit)
            return record, decision

    def get(self, key_payload: Any, *, now: float | None = None) -> CacheEntryRecord | None:
        """Fetch entry by canonical redacted key, updating LRU/LFU metadata and purging expired TTL entries."""
        ts = time.monotonic() if now is None else now
        if isinstance(key_payload, (bytes, bytearray)):
            return None
        if isinstance(key_payload, str):
            redacted_key, _ = redact_secrets(key_payload)
            cache_key, _ = canonical_cache_key(redacted_key)
        else:
            raw_key_str = json.dumps(canonicalize_value(key_payload), ensure_ascii=False, allow_nan=False)
            redacted_key, _ = redact_secrets(raw_key_str)
            cache_key, _ = canonical_cache_key(json.loads(redacted_key))
        with self._lock:
            rec = self._entries.get(cache_key)
            if rec is None:
                self.misses += 1
                return None
            if rec.expires_at is not None and rec.expires_at <= ts:
                del self._entries[cache_key]
                self._current_bytes -= rec.byte_size
                self.evictions += 1
                self.misses += 1
                if self.wal is not None:
                    self.wal.delete(cache_key, immediate_commit=True)
                return None
            self.hits += 1
            self._seq += 1
            updated = CacheEntryRecord(
                cache_key=rec.cache_key,
                canonical_key_json=rec.canonical_key_json,
                value_json=rec.value_json,
                byte_size=rec.byte_size,
                payload_sha256=rec.payload_sha256,
                ttl_seconds=rec.ttl_seconds,
                expires_at=rec.expires_at,
                hits=rec.hits + 1,
                created_seq=rec.created_seq,
                updated_seq=self._seq,
                redacted_classes=rec.redacted_classes,
            )
            self._entries[cache_key] = updated
            if self.policy == "lru":
                self._entries.move_to_end(cache_key)
            return updated

    def simulate_power_loss_recover(self) -> int:
        """Simulate power failure and recover durable entries from SQLite WAL."""
        if self.wal is None:
            with self._lock:
                self._entries.clear()
                self._current_bytes = 0
            return 0
        with self._lock:
            recovered_count = self.wal.simulate_abrupt_power_loss()
            self._entries.clear()
            self._current_bytes = 0
            for rec in self.wal.load_all():
                self._entries[rec.cache_key] = rec
                self._current_bytes += rec.byte_size
                self._seq = max(self._seq, rec.updated_seq)
            return recovered_count

    def close(self) -> None:
        if self.wal is not None:
            self.wal.close()
