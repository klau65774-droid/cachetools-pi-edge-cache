import { useCallback, useEffect, useState } from "react";
import { apiClient } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { CachePolicy, LabSimulateResponse } from "../types/api";
import { AnimatedNumber } from "./AnimatedNumber";
import { StatusBadge } from "./StatusBadge";

export function Pi4BLabTab() {
  const { run, loading } = useLatestRequest();
  const [policy, setPolicy] = useState<CachePolicy>("lru");
  const [maxBytes, setMaxBytes] = useState(16384);
  const [peakTemp, setPeakTemp] = useState(82);
  const [injectCrash, setInjectCrash] = useState(true);
  const [sim, setSim] = useState<LabSimulateResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const executeSim = useCallback(
    (nextPolicy: CachePolicy, nextBytes: number, nextTemp: number, nextCrash: boolean) => {
      setError(null);
      setSim(null);
      void run(
        (sig) =>
          apiClient.simulateLab(
            {
              policy: nextPolicy,
              max_bytes: nextBytes,
              ram_budget_mb: 4096,
              initial_temp_c: 54,
              peak_temp_c: nextTemp,
              workload_size: 36,
              batch_size: 8,
              inject_power_loss: nextCrash,
              seed: 42,
            },
            sig,
          ),
        setSim,
        (error) => setError(error instanceof Error ? error.message : "Simulation failed"),
      );
    },
    [run],
  );

  useEffect(() => {
    void executeSim(policy, maxBytes, peakTemp, injectCrash);
  }, [executeSim, policy, maxBytes, peakTemp, injectCrash]);

  const visibleSteps = sim ? sim.steps.filter((_, i) => i % 3 === 0).slice(0, 11) : [];
  const lastStep = sim?.steps.at(-1);
  if (lastStep && !visibleSteps.includes(lastStep)) visibleSteps.push(lastStep);

  return (
    <div role="tabpanel" aria-labelledby="tab-lab" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">Pi 4B 4 GB Thermal & Crash Lab</h2>
            <p className="section-sub">Simulate ARM64 SoC thermal ramp, byte-budget eviction, and SQLite WAL recovery.</p>
          </div>
          {loading ? <StatusBadge status="RUNNING" /> : null}
        </div>

        <div className="form-grid">
          <div className="field">
            <label htmlFor="lab-policy">Eviction Policy</label>
            <select id="lab-policy" value={policy} onChange={(e) => setPolicy(e.target.value as CachePolicy)}>
              <option value="lru">LRU</option>
              <option value="lfu">LFU</option>
              <option value="ttl">TTL</option>
              <option value="tlru">TLRU</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="lab-bytes">Slice Cap (Bytes)</label>
            <select id="lab-bytes" value={maxBytes} onChange={(e) => setMaxBytes(Number(e.target.value))}>
              <option value={8192}>8 KB</option>
              <option value={16384}>16 KB</option>
              <option value={32768}>32 KB</option>
              <option value={65536}>64 KB</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="lab-temp">Peak Temp (C)</label>
            <select id="lab-temp" value={peakTemp} onChange={(e) => setPeakTemp(Number(e.target.value))}>
              <option value={70}>70 C (Nominal)</option>
              <option value={77}>77 C (Warn Trim)</option>
              <option value={82}>82 C (Critical Latch)</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="lab-crash">Power-Loss Fault</label>
            <select
              id="lab-crash"
              value={injectCrash ? "yes" : "no"}
              onChange={(e) => setInjectCrash(e.target.value === "yes")}
            >
              <option value="yes">Inject Brownout (Step 18)</option>
              <option value="no">Continuous Power</option>
            </select>
          </div>
        </div>

        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
      </section>

      {sim ? (
        <>
          <section className="kpi-grid" aria-label="Simulation summary">
            <div className="kpi-card">
              <div className="kpi-label">Guard OOM Breaches</div>
              <div className="kpi-value">
                <AnimatedNumber value={sim.guard_oom_breaches} />
                {" / "}
                {sim.upstream_oom_breaches}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">WAL Recovery</div>
              <div className="kpi-value">
                {injectCrash ? <AnimatedNumber value={sim.guard_recovery_pct} suffix="%" /> : "—"}
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">WAL Commit Cut</div>
              <div className="kpi-value">
                <AnimatedNumber value={sim.wal_commit_reduction_pct} decimals={1} suffix="%" />
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Guard Hit Rate</div>
              <div className="kpi-value">
                <AnimatedNumber value={sim.guard_hit_rate_pct} decimals={1} suffix="%" />
              </div>
            </div>
          </section>

          <section className="section-card">
            <div className="section-header">
              <div>
                <h2 className="section-title">Workload Step Telemetry</h2>
                <p className="section-sub">Showing {visibleSteps.length} sampled steps from {sim.steps.length} total workload operations.</p>
              </div>
              <StatusBadge status={sim.guard_oom_breaches === 0 && (!injectCrash || sim.guard_recovery_pct === 100) ? "PASSED" : "FAILED"} />
            </div>

            <div className="table-region" role="region" tabIndex={0} aria-label="Simulation step telemetry table">
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: "12%" }}>Step</th>
                    <th style={{ width: "16%" }}>SoC C</th>
                    <th style={{ width: "18%" }}>State</th>
                    <th style={{ width: "20%" }}>Cache B</th>
                    <th style={{ width: "34%" }}>Event</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleSteps.map((s) => (
                    <tr key={`step-${s.step}`}>
                      <td className="num-cell">{s.step}</td>
                      <td className="num-cell">{s.soc_temp_c.toFixed(1)}</td>
                      <td>
                        <StatusBadge status={s.thermal_state} />
                      </td>
                      <td className="num-cell">{s.cache_bytes.toLocaleString()}</td>
                      <td>{s.event}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
