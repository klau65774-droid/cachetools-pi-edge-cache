import { useEffect, useState } from "react";
import { apiClient } from "../api/client";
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

export function BenchmarksTab() {
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const ctrl = new AbortController();
    apiClient
      .getBenchmarks(ctrl.signal)
      .then((res) => setData(res))
      .catch((err: unknown) => {
        if (!(err instanceof DOMException && err.name === "AbortError")) {
          setError(err instanceof Error ? err.message : "Failed to load benchmarks");
        }
      });
    return () => ctrl.abort();
  }, []);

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

  const t1 = data.tier1_workload_and_memory;
  const t2 = data.tier2_adversarial_and_faults;
  const t3 = data.tier3_wal_and_redaction;
  const suites = Array.isArray(t1.suites) ? (t1.suites as Tier1SuiteRow[]) : [];
  const cases = Array.isArray(t2.cases) ? (t2.cases as Tier2CaseRow[]) : [];
  const gateEntries = Object.entries(data.ci_gates);

  return (
    <div role="tabpanel" aria-labelledby="tab-benchmarks" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">Sealed 3-Tier External Benchmarks</h2>
            <p className="section-sub">
              Provenance-verified CPU evaluation across BFCL v4, GSM8K, deepset, and BIPIA external corpora.
            </p>
          </div>
          <StatusBadge status={data.verification_status} />
        </div>

        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-label">Tier 1 Hit Rate</div>
            <div className="kpi-value">
              <AnimatedNumber value={Number(t1.guard_hit_rate_pct ?? 0)} decimals={1} suffix="%" />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">Guard OOM</div>
            <div className="kpi-value">
              <AnimatedNumber value={Number(t1.guard_oom_breaches ?? 0)} />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">WAL Commit Cut</div>
            <div className="kpi-value">
              <AnimatedNumber value={Number(t3.wal_commit_reduction_pct ?? 0)} decimals={2} suffix="%" />
            </div>
          </div>
          <div className="kpi-card">
            <div className="kpi-label">OOD Recall</div>
            <div className="kpi-value">
              <AnimatedNumber value={Number(t3.redaction_recall_pct ?? 0)} decimals={1} suffix="%" />
            </div>
          </div>
        </div>
      </section>

      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">CI Quality Gates</h2>
            <p className="section-sub">
              {gateEntries.filter(([, ok]) => ok).length} of {gateEntries.length} gates passing
              {data.drifted_files.length > 0 ? ` (${data.drifted_files.length} drifted files)` : ""}.
            </p>
          </div>
          <StatusBadge status={data.overall_pass ? "PASSED" : "FAILED"} />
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
                    <StatusBadge status={ok ? "PASS" : "BLOCK"} />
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
            <h2 className="section-title">Tier 1 Public Corpora Comparison</h2>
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
            <h2 className="section-title">Tier 2 Fault & Adversarial Matrix</h2>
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
                      <StatusBadge status={c.upstream_safe ? "PASSED" : "VULNERABLE"} />
                    </td>
                    <td>
                      <StatusBadge status={c.guard_safe ? "PASSED" : "FAILED"} />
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
