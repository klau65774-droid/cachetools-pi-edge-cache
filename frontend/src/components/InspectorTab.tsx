import { ChevronDown, ChevronRight } from "lucide-react";
import { useEffect, useState } from "react";
import { apiClient } from "../api/client";
import { useLatestRequest } from "../hooks/useLatestRequest";
import type { CachePolicy, InspectResponse, PresetSummary } from "../types/api";
import { AnimatedNumber } from "./AnimatedNumber";
import { ConfirmClearControl } from "./ConfirmClearControl";
import { CopyButton } from "./CopyButton";
import { StatusBadge } from "./StatusBadge";

const DEFAULT_CUSTOM_KEY = '{"tool":"get_weather","args":{"city":"Taipei","units":"metric"}}';
const DEFAULT_CUSTOM_VAL = '{"temp_c":22.4,"condition":"clear"}';

export function InspectorTab() {
  const { run } = useLatestRequest();
  const [presets, setPresets] = useState<PresetSummary[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("");
  const [result, setResult] = useState<InspectResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [customOpen, setCustomOpen] = useState(false);
  const [policy, setPolicy] = useState<CachePolicy>("lru");
  const [keyInput, setKeyInput] = useState(DEFAULT_CUSTOM_KEY);
  const [valueInput, setValueInput] = useState(DEFAULT_CUSTOM_VAL);
  const [previousInputs, setPreviousInputs] = useState<{ k: string; v: string } | null>(null);
  const [maxBytes, setMaxBytes] = useState(65536);
  const [ramUsedMb, setRamUsedMb] = useState(2048);
  const [socTempC, setSocTempC] = useState(55);
  const [powerLoss, setPowerLoss] = useState(false);

  useEffect(() => {
    let active = true;
    const ctrl = new AbortController();
    apiClient
      .listPresets(ctrl.signal)
      .then((res) => {
        if (!active) return;
        setPresets(res.presets);
        if (res.presets.length > 0) {
          const first = res.presets[0].id;
          setSelectedPresetId(first);
          setLoading(true);
          run((sig) => apiClient.inspectPreset(first, sig))
            .then((insp) => {
              if (active && insp) setResult(insp);
            })
            .catch((e: unknown) => {
              if (active) setError(e instanceof Error ? e.message : "Inspection failed");
            })
            .finally(() => {
              if (active) setLoading(false);
            });
        }
      })
      .catch((e: unknown) => {
        if (active && !(e instanceof DOMException && e.name === "AbortError")) {
          setError(e instanceof Error ? e.message : "Failed to load presets");
        }
      });
    return () => {
      active = false;
      ctrl.abort();
    };
  }, [run]);

  const handleSelectPreset = async (presetId: string) => {
    setSelectedPresetId(presetId);
    setError(null);
    setLoading(true);
    try {
      const insp = await run((sig) => apiClient.inspectPreset(presetId, sig));
      if (insp) setResult(insp);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Preset inspection failed");
    } finally {
      setLoading(false);
    }
  };

  const handleRunCustom = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    let parsedKey: unknown = keyInput;
    let parsedVal: unknown = valueInput;
    try {
      if (keyInput.trim().startsWith("{") || keyInput.trim().startsWith("[")) {
        parsedKey = JSON.parse(keyInput);
      }
    } catch {
      parsedKey = keyInput;
    }
    try {
      if (valueInput.trim().startsWith("{") || valueInput.trim().startsWith("[")) {
        parsedVal = JSON.parse(valueInput);
      }
    } catch {
      parsedVal = valueInput;
    }

    try {
      const insp = await run((sig) =>
        apiClient.inspectCustom(
          {
            policy,
            key_payload: parsedKey,
            value_payload: parsedVal,
            max_bytes: maxBytes,
            ram_used_mb: ramUsedMb,
            soc_temp_c: socTempC,
            ttl_seconds: 300,
            simulate_power_loss: powerLoss,
          },
          sig,
        ),
      );
      if (insp) {
        setSelectedPresetId("");
        setResult(insp);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Custom inspection failed");
    } finally {
      setLoading(false);
    }
  };

  const handleClearCustom = () => {
    setPreviousInputs({ k: keyInput, v: valueInput });
    setKeyInput("");
    setValueInput("");
  };

  const handleUndoClear = () => {
    if (!previousInputs) return;
    setKeyInput(previousInputs.k);
    setValueInput(previousInputs.v);
    setPreviousInputs(null);
  };

  const shortSha = result?.canonical_key_sha256 ? result.canonical_key_sha256.slice(0, 12) : "Rejected";

  return (
    <div role="tabpanel" aria-labelledby="tab-inspector" style={{ display: "flex", flexDirection: "column", gap: "16px" }}>
      <section className="section-card">
        <div className="section-header">
          <div>
            <h2 className="section-title">Edge Cache Scenarios</h2>
            <p className="section-sub">Compare unmodified tkem/cachetools against the hardened Pi 4B engine.</p>
          </div>
          {loading ? <StatusBadge status="RUNNING" /> : null}
        </div>

        <div className="preset-strip" role="group" aria-label="Inspection presets">
          {presets.map((p) => (
            <button
              key={p.id}
              type="button"
              className="preset-chip"
              aria-pressed={selectedPresetId === p.id}
              onClick={() => handleSelectPreset(p.id)}
            >
              {p.title}
            </button>
          ))}
        </div>

        {error ? (
          <div className="inline-error" role="alert">
            {error}
          </div>
        ) : null}
      </section>

      {result ? (
        <>
          <section className="kpi-grid" aria-label="Inspection metrics">
            <div className="kpi-card">
              <div className="kpi-label">Canonical Key</div>
              <div className="kpi-value">{shortSha}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Guard Footprint</div>
              <div className="kpi-value">
                <AnimatedNumber value={result.hardened_guard.byte_footprint} suffix=" B" />
              </div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">Thermal State</div>
              <div className="kpi-value">{result.hardened_guard.thermal_state}</div>
            </div>
            <div className="kpi-card">
              <div className="kpi-label">WAL Recovery</div>
              <div className="kpi-value">
                <AnimatedNumber value={result.hardened_guard.crash_recovery_pct} suffix="%" />
              </div>
            </div>
          </section>

          <section className="section-card">
            <div className="section-header">
              <div>
                <h2 className="section-title">Admission & Eviction Pipeline</h2>
                <p className="section-sub">Canonicalization, deserialization firewall, secret redaction, thermal governor, and WAL sync.</p>
              </div>
              {result.canonical_key_json ? <CopyButton text={result.canonical_key_json} label="Copy key" /> : null}
            </div>

            <div className="pipeline-grid">
              {result.pipeline.map((stage, idx) => (
                <div key={`stage-${idx}-${stage.stage}`} className="pipeline-stage">
                  <div className="pipeline-stage-head">
                    <span className="pipeline-stage-name">{stage.stage}</span>
                    <StatusBadge status={stage.status} />
                  </div>
                  <div className="pipeline-stage-detail">{stage.detail}</div>
                </div>
              ))}
            </div>
          </section>

          <section className="compare-grid" aria-label="Baseline vs hardened comparison">
            <article className="compare-pane">
              <div className="compare-pane-head">
                <h3 className="compare-pane-title">Upstream Baseline (tkem/cachetools)</h3>
                <StatusBadge status={result.upstream_baseline.status_label} />
              </div>
              <div className="stat-list">
                <div className="stat-row">
                  <span className="stat-k">Lookup Hit</span>
                  <span className="stat-v">{result.upstream_baseline.hit ? "HIT" : "MISS"}</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">4 GB RAM Budget</span>
                  <span className="stat-v">{result.upstream_baseline.ram_budget_respected ? "WITHIN" : "BREACHED"}</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">Crash Recovery</span>
                  <span className="stat-v">{result.upstream_baseline.crash_recovery_pct}%</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">Latency</span>
                  <span className="stat-v">{result.upstream_baseline.latency_ms.toFixed(3)} ms</span>
                </div>
              </div>
              <p className="section-sub" style={{ marginTop: "10px" }}>
                {result.upstream_baseline.detail}
              </p>
            </article>

            <article className="compare-pane">
              <div className="compare-pane-head">
                <h3 className="compare-pane-title">Hardened Pi Edge Cache</h3>
                <StatusBadge status={result.hardened_guard.status_label} />
              </div>
              <div className="stat-list">
                <div className="stat-row">
                  <span className="stat-k">Lookup Hit</span>
                  <span className="stat-v">{result.hardened_guard.hit ? "HIT" : "BLOCKED"}</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">Redacted Spans</span>
                  <span className="stat-v">{result.hardened_guard.redacted_count}</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">Crash Recovery</span>
                  <span className="stat-v">{result.hardened_guard.crash_recovery_pct}%</span>
                </div>
                <div className="stat-row">
                  <span className="stat-k">Latency</span>
                  <span className="stat-v">{result.hardened_guard.latency_ms.toFixed(3)} ms</span>
                </div>
              </div>
              <p className="section-sub" style={{ marginTop: "10px" }}>
                {result.hardened_guard.detail}
              </p>
            </article>
          </section>
        </>
      ) : null}

      <section className="section-card">
        <div className="section-header" style={{ marginBottom: customOpen ? "12px" : "0" }}>
          <button
            type="button"
            className="secondary-btn"
            aria-expanded={customOpen}
            onClick={() => setCustomOpen((prev) => !prev)}
          >
            {customOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
            <span>Custom Payload Probe</span>
          </button>
          <span className="section-sub">Test arbitrary JSON keys, thermal thresholds, or power-loss recovery.</span>
        </div>

        <div className="disclosure-grid" data-open={customOpen} inert={!customOpen ? true : undefined}>
          <div className="disclosure-inner">
            <form onSubmit={handleRunCustom} style={{ display: "flex", flexDirection: "column", gap: "12px", paddingTop: "4px" }}>
              <div className="form-grid">
                <div className="field">
                  <label htmlFor="custom-policy">Eviction Policy</label>
                  <select id="custom-policy" value={policy} onChange={(e) => setPolicy(e.target.value as CachePolicy)}>
                    <option value="lru">LRU (Byte-Bounded)</option>
                    <option value="lfu">LFU (Byte-Bounded)</option>
                    <option value="ttl">TTL (Expiring)</option>
                    <option value="tlru">TLRU (Time-Aware)</option>
                  </select>
                </div>
                <div className="field">
                  <label htmlFor="custom-max-bytes">Cache Cap (Bytes)</label>
                  <input
                    id="custom-max-bytes"
                    type="number"
                    min={256}
                    max={16777216}
                    value={maxBytes}
                    onChange={(e) => setMaxBytes(Number(e.target.value) || 256)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="custom-ram">Pi 4B RAM (MB / 4096)</label>
                  <input
                    id="custom-ram"
                    type="number"
                    min={128}
                    max={8192}
                    value={ramUsedMb}
                    onChange={(e) => setRamUsedMb(Number(e.target.value) || 128)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="custom-temp">SoC Temp (C)</label>
                  <input
                    id="custom-temp"
                    type="number"
                    step="0.5"
                    min={15}
                    max={105}
                    value={socTempC}
                    onChange={(e) => setSocTempC(Number(e.target.value) || 55)}
                  />
                </div>
              </div>

              <div className="compare-grid">
                <div className="field">
                  <label htmlFor="custom-key-payload">Key Payload (JSON or String)</label>
                  <textarea id="custom-key-payload" value={keyInput} onChange={(e) => setKeyInput(e.target.value)} />
                </div>
                <div className="field">
                  <label htmlFor="custom-val-payload">Value Payload (JSON or Text)</label>
                  <textarea id="custom-val-payload" value={valueInput} onChange={(e) => setValueInput(e.target.value)} />
                </div>
              </div>

              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: "10px" }}>
                <label style={{ display: "inline-flex", alignItems: "center", gap: "8px", fontSize: "var(--text-sm)" }}>
                  <input type="checkbox" checked={powerLoss} onChange={(e) => setPowerLoss(e.target.checked)} />
                  <span>Simulate SD-card power loss after write</span>
                </label>
                <div style={{ display: "inline-flex", gap: "8px", flexWrap: "wrap" }}>
                  <ConfirmClearControl
                    onConfirmClear={handleClearCustom}
                    onUndo={handleUndoClear}
                    canUndo={previousInputs !== null}
                  />
                  <button type="submit" className="primary-btn" disabled={loading}>
                    Run Inspection
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      </section>
    </div>
  );
}
