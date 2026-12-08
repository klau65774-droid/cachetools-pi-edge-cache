"""Service facade coordinating upstream baseline probes, hardened edge cache, Pi 4B lab, and security audits."""

from __future__ import annotations

import hashlib
import json
import tempfile
import time
from pathlib import Path
from typing import Any, Literal

from . import __version__
from .api_models import (
    BenchmarksResponse,
    CustomInspectRequest,
    InspectResponse,
    LabSimulateRequest,
    LabSimulateResponse,
    LabStepOut,
    MetaResponse,
    OodSuiteSummary,
    Pi4BLimits,
    PipelineStage,
    PresetListResponse,
    PresetSummary,
    RedactionHitOut,
    SecurityAuditRequest,
    SecurityAuditResponse,
    SideComparison,
    UpstreamMetaSummary,
)
from .benchmark_provenance import PINNED_SEALED_INVENTORY, load_verified_benchmark_report
from .cache_runtime import CachePolicy, PiEdgeCache, prepare_cache_key
from .config import PiCacheSettings
from .errors import EdgeCacheError
from .lab_simulator import run_pi4b_lab_simulation
from .presets import get_preset, list_presets
from .security import REDACTION_CLASSES, audit_and_redact_payload, run_ood_redaction_suite
from .upstream_bridge import probe_upstream_cache, verify_upstream_provenance


class EdgeCacheWorkbenchService:
    """Thread-safe orchestration service backing the 8 FastAPI endpoints."""

    def __init__(self, settings: PiCacheSettings) -> None:
        self.settings = settings

    def get_meta(self) -> MetaResponse:
        prov = verify_upstream_provenance()
        return MetaResponse(
            service="cachetools-pi-edge-cache",
            version=__version__,
            upstream=UpstreamMetaSummary(
                repo=prov.repo,
                commit=prov.commit,
                license=prov.license,
                owner_type=prov.owner_type,
                file_count=prov.file_count,
                total_bytes=prov.total_bytes,
                meta_sha256=prov.meta_sha256,
                verified=prov.verified,
                source_mode=prov.source_mode,
            ),
            pi4b_limits=Pi4BLimits(
                ram_cap_mb=self.settings.ram_cap_mb,
                thermal_warn_c=self.settings.thermal_warn_c,
                thermal_crit_c=self.settings.thermal_crit_c,
                thermal_hysteresis_c=self.settings.thermal_hysteresis_c,
                wal_journal_mode="WAL",
                wal_synchronous="FULL",
                wal_batch_size=self.settings.wal_batch_size,
                redaction_classes=len(REDACTION_CLASSES),
            ),
            sealed_dataset_count=len(PINNED_SEALED_INVENTORY),
            routes_count=8,
        )

    def list_presets(self) -> PresetListResponse:
        items = [
            PresetSummary(
                id=p.id,
                title=p.title,
                category=p.category,
                description=p.description,
                policy=p.policy,
                expected_outcome=p.expected_outcome,
            )
            for p in list_presets()
        ]
        return PresetListResponse(presets=items)

    def inspect_preset(self, preset_id: str) -> InspectResponse:
        p = get_preset(preset_id)
        return self._run_inspection(
            preset_id=p.id,
            policy=p.policy,
            key_payload=p.key_payload,
            variant_key_payload=p.variant_key_payload,
            value_payload=p.value_payload,
            max_bytes=p.max_bytes,
            ram_used_mb=p.ram_used_mb,
            soc_temp_c=p.soc_temp_c,
            ttl_seconds=p.ttl_seconds,
            simulate_power_loss=p.simulate_power_loss,
        )

    def inspect_custom(self, req: CustomInspectRequest) -> InspectResponse:
        return self._run_inspection(
            preset_id=None,
            policy=req.policy,
            key_payload=req.key_payload,
            variant_key_payload=req.variant_key_payload,
            value_payload=req.value_payload,
            max_bytes=req.max_bytes,
            ram_used_mb=req.ram_used_mb,
            soc_temp_c=req.soc_temp_c,
            ttl_seconds=req.ttl_seconds,
            simulate_power_loss=req.simulate_power_loss,
        )

    def _run_inspection(
        self,
        *,
        preset_id: str | None,
        policy: CachePolicy,
        key_payload: Any,
        variant_key_payload: Any | None,
        value_payload: Any,
        max_bytes: int,
        ram_used_mb: int,
        soc_temp_c: float,
        ttl_seconds: float,
        simulate_power_loss: bool,
    ) -> InspectResponse:
        up = probe_upstream_cache(
            policy=policy,
            key_payload=key_payload,
            variant_key_payload=variant_key_payload,
            value_payload=value_payload,
            max_bytes=max_bytes,
            ram_used_mb=ram_used_mb,
            ram_cap_mb=self.settings.ram_cap_mb,
            soc_temp_c=soc_temp_c,
            thermal_crit_c=self.settings.thermal_crit_c,
            ttl_seconds=ttl_seconds,
            simulate_power_loss=simulate_power_loss,
        )

        val_raw = value_payload if isinstance(value_payload, str) else json.dumps(value_payload, ensure_ascii=False, allow_nan=False)
        enforce_json_value = not isinstance(value_payload, str) or value_payload.lstrip().startswith(("{", "["))
        val_scan = audit_and_redact_payload(val_raw, enforce_json=enforce_json_value)
        admission_issues = list(val_scan.rejection_reasons)
        canon_sha: str | None = None
        canon_json: str | None = None

        redacted_count = len(val_scan.redaction_hits)
        redacted_classes = set(val_scan.classes_triggered)
        try:
            _, canon_json, key_scan = prepare_cache_key(key_payload)
            # The inspection hashes the view it can safely return to the client.
            canon_sha = hashlib.sha256(canon_json.encode("utf-8")).hexdigest()
            redacted_count += len(key_scan.redaction_hits)
            redacted_classes.update(key_scan.classes_triggered)
        except EdgeCacheError as exc:
            admission_issues.append(exc.code.lower())

        t0 = time.perf_counter()
        guard_admitted = False
        guard_hit = False
        guard_bytes = 0
        guard_recovery = 0.0
        thermal_state = "NOMINAL"
        sanitized_preview = val_scan.redacted_text[:400]
        lookup_blocked = False
        guard_detail = ""

        with tempfile.TemporaryDirectory(prefix="pi_cache_inspect_") as tmpdir:
            guard = PiEdgeCache(
                policy=policy,
                max_bytes=max_bytes,
                ram_cap_mb=self.settings.ram_cap_mb,
                thermal_warn_c=self.settings.thermal_warn_c,
                thermal_crit_c=self.settings.thermal_crit_c,
                thermal_hysteresis_c=self.settings.thermal_hysteresis_c,
                ttl_seconds=ttl_seconds,
                wal_path=Path(tmpdir) / "inspect_wal.sqlite3",
                wal_batch_size=1,
            )
            try:
                record, decision = guard.put(
                    key_payload,
                    value_payload,
                    ram_used_mb=ram_used_mb,
                    soc_temp_c=soc_temp_c,
                    ttl_seconds=ttl_seconds,
                    immediate_commit=True,
                    enforce_json_value=enforce_json_value,
                )
                guard_admitted = True
                thermal_state = decision.thermal_state
                guard_bytes = record.byte_size
                sanitized_preview = record.value_json[:400]
                guard_recovery = (
                    100.0 if not simulate_power_loss or guard.simulate_power_loss_recover() == 1 else 0.0
                )
                lookup_key = variant_key_payload if variant_key_payload is not None else key_payload
                guard_hit = guard.get(lookup_key) is not None
                guard_detail = f"Admitted ({thermal_state}), WAL committed, lookup={'HIT' if guard_hit else 'MISS'}"
            except EdgeCacheError as exc:
                if guard_admitted:
                    lookup_blocked = True
                    admission_issues.append("lookup key rejected")
                    guard_detail = "Stored successfully. The lookup key was rejected."
                else:
                    thermal_state = guard.apply_environment(ram_used_mb=ram_used_mb, soc_temp_c=soc_temp_c).thermal_state
                    guard_detail = exc.message
                    if exc.code not in {"THERMAL_CRITICAL", "MEMORY_BUDGET_EXCEEDED"} and not admission_issues:
                        admission_issues.append(exc.code.lower())
            finally:
                guard.close()

        upstream_vulnerable = bool(admission_issues or redacted_count)
        up_status: Literal["PASSED", "FAILED", "VULNERABLE"] = "PASSED"
        if not up.supported or not up.hit or not up.ram_budget_respected or soc_temp_c >= self.settings.thermal_crit_c:
            up_status = "FAILED"
        if up.admitted and upstream_vulnerable:
            up_status = "VULNERABLE"

        guard_status: Literal["PASSED", "FAILED", "BLOCKED"]
        if not guard_admitted or lookup_blocked:
            guard_status = "BLOCKED"
        elif not guard_hit or guard_recovery != 100.0:
            guard_status = "FAILED"
        else:
            guard_status = "PASSED"

        upstream_side = SideComparison(
            supported=up.supported,
            admitted=up.admitted,
            hit=up.hit,
            byte_footprint=up.byte_footprint,
            ram_budget_respected=up.ram_budget_respected,
            thermal_state="UNMONITORED",
            crash_recovery_pct=up.crash_recovery_pct,
            redacted_count=0,
            redacted_classes=[],
            latency_ms=up.latency_ms,
            status_label=up_status,
            detail=up.failure_reason or "Stored in volatile count-bounded RAM cache without security or thermal checks",
        )
        hardened_side = SideComparison(
            supported=True,
            admitted=guard_admitted,
            hit=guard_hit,
            byte_footprint=guard_bytes,
            ram_budget_respected=guard.current_bytes <= decision.effective_max_bytes if guard_admitted else True,
            thermal_state=thermal_state,
            crash_recovery_pct=guard_recovery,
            redacted_count=redacted_count,
            redacted_classes=sorted(redacted_classes),
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 4),
            status_label=guard_status,
            detail=guard_detail,
        )

        wal_detail = "No entry committed"
        if guard_admitted:
            wal_detail = "WAL committed with synchronous=FULL"
            if simulate_power_loss:
                wal_detail += f". Recovery {guard_recovery:.0f}%."
        pipeline = [
            PipelineStage(
                stage="Canonical Key",
                status="PASS" if canon_sha else "BLOCK",
                detail=f"SHA-256 {canon_sha[:16]}..." if canon_sha else "Key rejected",
            ),
            PipelineStage(
                stage="Admission Firewall",
                status="BLOCK" if admission_issues else "PASS",
                detail=", ".join(admission_issues) if admission_issues else "Key and value passed admission",
            ),
            PipelineStage(
                stage="Secret Redactor",
                status="WARN" if redacted_count else ("SKIP" if admission_issues else "PASS"),
                detail=f"Redacted {redacted_count} span(s)" if redacted_count else "No recognized credentials",
            ),
            PipelineStage(
                stage="4 GB / Thermal Gov",
                status="BLOCK" if thermal_state == "CRITICAL" else ("WARN" if thermal_state == "WARN" else "PASS"),
                detail=f"SoC {soc_temp_c:.1f}C / RAM {ram_used_mb} MB",
            ),
            PipelineStage(
                stage="SQLite WAL Sync",
                status=("PASS" if guard_recovery == 100.0 else "BLOCK") if guard_admitted else "SKIP",
                detail=wal_detail,
            ),
        ]

        return InspectResponse(
            preset_id=preset_id,
            policy=policy,
            canonical_key_sha256=canon_sha,
            canonical_key_json=canon_json,
            sanitized_value_preview=sanitized_preview,
            upstream_baseline=upstream_side,
            hardened_guard=hardened_side,
            pipeline=pipeline,
        )

    def simulate_lab(self, req: LabSimulateRequest) -> LabSimulateResponse:
        summary = run_pi4b_lab_simulation(
            policy=req.policy,
            max_bytes=req.max_bytes,
            ram_budget_mb=req.ram_budget_mb,
            initial_temp_c=req.initial_temp_c,
            peak_temp_c=req.peak_temp_c,
            workload_size=req.workload_size,
            batch_size=req.batch_size,
            inject_power_loss=req.inject_power_loss,
            seed=req.seed,
            thermal_warn_c=self.settings.thermal_warn_c,
            thermal_crit_c=self.settings.thermal_crit_c,
            thermal_hysteresis_c=self.settings.thermal_hysteresis_c,
        )
        return LabSimulateResponse(
            policy=summary.policy,
            workload_size=summary.workload_size,
            ram_budget_mb=summary.ram_budget_mb,
            max_bytes=summary.max_bytes,
            peak_temp_c=summary.peak_temp_c,
            upstream_hit_rate_pct=summary.upstream_hit_rate_pct,
            guard_hit_rate_pct=summary.guard_hit_rate_pct,
            upstream_oom_breaches=summary.upstream_oom_breaches,
            guard_oom_breaches=summary.guard_oom_breaches,
            upstream_recovery_pct=summary.upstream_recovery_pct,
            guard_recovery_pct=summary.guard_recovery_pct,
            wal_commits_naive=summary.wal_commits_naive,
            wal_commits_batched=summary.wal_commits_batched,
            wal_commit_reduction_pct=summary.wal_commit_reduction_pct,
            wal_parity_sha256=summary.wal_parity_sha256,
            steps=[
                LabStepOut(
                    step=s.step,
                    ram_used_mb=s.ram_used_mb,
                    soc_temp_c=s.soc_temp_c,
                    thermal_state=s.thermal_state,
                    cache_bytes=s.cache_bytes,
                    entries_count=s.entries_count,
                    upstream_entries_count=s.upstream_entries_count,
                    upstream_bytes=s.upstream_bytes,
                    hit_rate_pct=s.hit_rate_pct,
                    evictions_total=s.evictions_total,
                    event=s.event,
                )
                for s in summary.steps
            ],
        )

    def run_security_audit(self, req: SecurityAuditRequest) -> SecurityAuditResponse:
        res = audit_and_redact_payload(req.payload, enforce_json=req.enforce_json)
        ood_summary: OodSuiteSummary | None = None
        if req.include_ood_suite:
            suite = run_ood_redaction_suite()
            ood_summary = OodSuiteSummary(
                secret_classes_total=suite["secret_classes_total"],
                secret_classes_redacted=suite["secret_classes_redacted"],
                redaction_recall_pct=suite["redaction_recall_pct"],
                benign_decoys_total=suite["benign_decoys_total"],
                benign_false_positives=suite["benign_false_positives"],
                redaction_benign_fpr_pct=suite["redaction_benign_fpr_pct"],
            )
        return SecurityAuditResponse(
            admitted=res.admitted,
            rejection_reasons=res.rejection_reasons,
            injection_rules=res.injection_rules,
            deserialization_flags=res.deserialization_flags,
            redacted_text=res.redacted_text,
            redaction_hits=[
                RedactionHitOut(cls=h.cls, start=h.start, end=h.end, preview=h.preview) for h in res.redaction_hits
            ],
            classes_triggered=res.classes_triggered,
            ood_suite=ood_summary,
        )

    def get_benchmarks(self) -> BenchmarksResponse:
        report = load_verified_benchmark_report()
        return BenchmarksResponse(**report)
