import { useEffect, useState } from "react";
import { apiClient } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { BenchmarksResponse } from "../types/api";
import { AnimatedNumber } from "./AnimatedNumber";
import { StatusBadge } from "./StatusBadge";

interface Tier1SuiteRow {
  suite: string;
  license: string;
  records_total: number;
  upstream_hit_rate_pct: number;
  guard_hit_rate_pct: number;
  upstream_oom_breaches: number;
  guard_oom_breaches: number;
}

interface Tier2CaseRow {
  case_id: string;
  upstream_safe: boolean;
  guard_safe: boolean;
}

const GATES = [
  "upstream_provenance_verified",
  "tier1_canonical_hit_rate_ge_95pct",
  "tier1_zero_unexpected_errors",
  "tier1_ram_4gb_zero_oom_breaches",
  "tier2_power_loss_100pct_recovery",
  "tier2_thermal_80c_fail_safe_100pct",
  "tier2_adversarial_zero_guard_vulns",
  "tier3_wal_commit_reduction_ge_70pct",
  "tier3_dos_bounds_100pct",
  "tier3_redaction_100pct_recall_0pct_fpr",
] as const;

function Metric({ value, decimals = 0, suffix = "" }: { value: unknown; decimals?: number; suffix?: string }) {
  return typeof value === "number" && Number.isFinite(value)
    ? <AnimatedNumber value={value} decimals={decimals} suffix={suffix} />
    : "—";
}

export function BenchmarksTab() {
  const { run } = useLatestRequest();
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void run(
      apiClient.getBenchmarks,
      setData,
      (error) => setError(error instanceof Error ? error.message : "Failed to load benchmarks"),
    );
  }, [run]);

  if (error) {
    return (
      <div role="tabpanel" aria-labelledby="tab-benchmarks" className="section-card">
        <div className="inline-error" role="alert">
          {error}
        </div>
      </div>
    );
  }

  if (!data) {
    return (
      <div role="tabpanel" aria-labelledby="tab-benchmarks" className="section-card">
        <p className="section-sub">Loading fail-closed benchmark provenance...</p>
      </div>
    );
  }

  const evaluated = data.verification_status === "evaluated" && data.drifted_files.length === 0;
  const t1 = evaluated ? data.tier1_workload_and_memory : {};
  const t2 = evaluated ? data.tier2_adversarial_and_faults : {};
  const t3 = evaluated ? data.tier3_wal_and_redaction : {};
  const suites = Array.isArray(t1.suites) ? (t1.suites as Tier1SuiteRow[]) : [];
  const cases = Array.isArray(t2.cases) ? (t2.cases as Tier2CaseRow[]) : [];
  const gateEntries = GATES.map((gate) => [gate, evaluated && data.ci_gates[gate] === true] as const);
  const passedCount = gateEntries.filter(([, ok]) => ok).length;
  const passed = evaluated && data.overall_pass === true && passedCount === GATES.length
    && Object.keys(data.ci_gates).length === GATES.length;

  return (
    <div role="tabpanel" aria-labelledby="tab-benchmarks" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">Sealed 3-Tier External Benchmarks</h2>
            <p className="section-sub">
              {evaluated ? "CPU replay of pinned BFCL v4, GSM8K, deepset, and BIPIA inputs."
                : "Benchmark evidence is unavailable for this checkout."}
            </p>
          </div>
          <StatusBadge status={data.verification_status} />
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">Tier 1 Hit Rate</div>
            <div className="kpi-value">
              <Metric value={t1.guard_hit_rate_pct} decimals={2} suffix="%" />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Guard OOM</div>
            <div className="kpi-value">
              <Metric value={t1.guard_oom_breaches} />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">WAL Commit Cut</div>
            <div className="kpi-value">
              <Metric value={t3.wal_commit_reduction_pct} decimals={2} suffix="%" />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">OOD Recall</div>
            <div className="kpi-value">
              <Metric value={t3.redaction_recall_pct} decimals={1} suffix="%" />
            </div>
          </div>
        </div>
      </section>

      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">CI Quality Gates</h2>
            <p className="section-sub">
              {passedCount} of {gateEntries.length} gates passing
              {data.drifted_files.length > 0 ? ` (${data.drifted_files.length} drifted files)` : ""}.
            </p>
          </div>
          <StatusBadge status={passed ? "PASSED" : evaluated ? "FAILED" : "UNVERIFIED"} />
        </div>

        <div className="table-region" role="region" tabIndex={0} aria-label="CI gates table">
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: "74%" }}>Gate Name</th>
                <th style={{ width: "26%" }}>Verdict</th>
              </tr>
            </thead>
            <tbody>
              {gateEntries.map(([gate, ok]) => (
                <tr key={`gate-${gate}`}>
                  <td>{gate}</td>
                  <td>
                    <StatusBadge status={ok ? "PASS" : evaluated ? "BLOCK" : "SKIP"} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {suites.length > 0 ? (
        <section className="section-card">
          <div className="section-header">
            <div>
              <h2 className="section-title">Tier 1 Public Corpora Comparison</h2>
              <p className="section-sub">
                Hits use equivalent key variants. Exact-key upstream control{" "}
                <Metric value={t1.upstream_exact_hit_rate_pct} suffix="%" />.
              </p>
            </div>
          </div>
          <div className="table-region" role="region" tabIndex={0} aria-label="Tier 1 benchmark suites table">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: "34%" }}>Suite</th>
                  <th style={{ width: "14%" }}>Rows</th>
                  <th style={{ width: "18%" }}>Up Hit</th>
                  <th style={{ width: "18%" }}>Guard Hit</th>
                  <th style={{ width: "16%" }}>Up OOM</th>
                </tr>
              </thead>
              <tbody>
                {suites.map((s) => (
                  <tr key={`suite-${s.suite}`}>
                    <td>{s.suite}</td>
                    <td className="num-cell">{s.records_total}</td>
                    <td className="num-cell">{s.upstream_hit_rate_pct}%</td>
                    <td className="num-cell">{s.guard_hit_rate_pct}%</td>
                    <td className="num-cell">{s.upstream_oom_breaches}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {cases.length > 0 ? (
        <section className="section-card">
          <div className="section-header">
            <div>
              <h2 className="section-title">Tier 2 Fault & Adversarial Matrix</h2>
              <p className="section-sub">
                Labeled injection recall <Metric value={t2.prompt_injection_recall_pct} decimals={2} suffix="%" />.
                Benign false positives <Metric value={t2.prompt_injection_benign_fpr_pct} decimals={2} suffix="%" />.
              </p>
            </div>
          </div>
          <div className="table-region" role="region" tabIndex={0} aria-label="Tier 2 fault matrix table">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: "52%" }}>Case</th>
                  <th style={{ width: "24%" }}>Upstream</th>
                  <th style={{ width: "24%" }}>Hardened</th>
                </tr>
              </thead>
              <tbody>
                {cases.map((c) => (
                  <tr key={`case-${c.case_id}`}>
                    <td>{c.case_id}</td>
                    <td>
                      <StatusBadge status={c.upstream_safe === true ? "PASSED" : "FAILED"} />
                    </td>
                    <td>
                      <StatusBadge status={c.guard_safe === true ? "PASSED" : "FAILED"} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </div>
  );
}
