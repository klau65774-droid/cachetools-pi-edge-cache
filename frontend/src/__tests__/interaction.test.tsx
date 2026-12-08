import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { StatusBadge } from "../components/StatusBadge";

const mockPresets = {
  presets: [
    {
      id: "canonical_nested_tool_hit",
      title: "Canonical Nested JSON Tool Call",
      category: "canonical_keys",
      description: "Nested dict key normalization.",
      policy: "lru",
      expected_outcome: "HARDENED_HIT_UPSTREAM_TYPEERROR",
    },
  ],
};

const mockInspect = {
  preset_id: "canonical_nested_tool_hit",
  policy: "lru",
  canonical_key_sha256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
  canonical_key_json: '{"tool":"get_weather"}',
  sanitized_value_preview: '{"temp_c":22.4}',
  upstream_baseline: {
    supported: false,
    admitted: true,
    hit: false,
    byte_footprint: 120,
    ram_budget_respected: true,
    thermal_state: "UNMONITORED",
    crash_recovery_pct: 100,
    redacted_count: 0,
    redacted_classes: [],
    latency_ms: 0.05,
    status_label: "FAILED",
    detail: "Upstream hashkey TypeError on unhashable dict",
  },
  hardened_guard: {
    supported: true,
    admitted: true,
    hit: true,
    byte_footprint: 96,
    ram_budget_respected: true,
    thermal_state: "NOMINAL",
    crash_recovery_pct: 100,
    redacted_count: 0,
    redacted_classes: [],
    latency_ms: 0.42,
    status_label: "PASSED",
    detail: "Admitted (NOMINAL), WAL committed, lookup=HIT",
  },
  pipeline: [
    { stage: "Canonical Key", status: "PASS", detail: "SHA-256 abcdef012345" },
    { stage: "Admission Firewall", status: "PASS", detail: "RFC-8259 ok" },
    { stage: "Secret Redactor", status: "PASS", detail: "0 secrets" },
    { stage: "4 GB / Thermal Gov", status: "PASS", detail: "NOMINAL" },
    { stage: "SQLite WAL Sync", status: "PASS", detail: "WAL FULL" },
  ],
};

describe("Apple HIG console UX & invariants", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/api/v1/presets")) {
        return new Response(JSON.stringify(mockPresets), { status: 200 });
      }
      if (url.includes("/api/v1/inspect/preset")) {
        return new Response(JSON.stringify(mockInspect), { status: 200 });
      }
      if (url.includes("/api/v1/benchmarks")) {
        return new Response(
          JSON.stringify({
            verification_status: "evaluated",
            overall_pass: true,
            ci_gates: { upstream_provenance_verified: true },
            drifted_files: [],
            provenance: {},
            tier1_workload_and_memory: { guard_hit_rate_pct: 100, guard_oom_breaches: 0, suites: [] },
            tier2_adversarial_and_faults: { cases: [] },
            tier3_wal_and_redaction: { wal_commit_reduction_pct: 93.75, redaction_recall_pct: 100 },
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify({}), { status: 200 });
    });
  });

  it("renders segmented tabs with .tab-glider and zero aria-controls", async () => {
    const { container } = render(<App />);
    const tabs = screen.getAllByRole("tab");
    expect(tabs).toHaveLength(4);
    for (const tab of tabs) {
      expect(tab.hasAttribute("aria-controls")).toBe(false);
    }
    expect(container.querySelector(".tab-glider")).toBeInTheDocument();

    fireEvent.keyDown(screen.getByRole("tablist"), { key: "End" });
    await waitFor(() => {
      expect(screen.getByRole("tab", { name: "Benchmarks" })).toHaveAttribute("aria-selected", "true");
    });
  });

  it("renders FAILED/VULNERABLE badges with status-fail class (no false greens)", () => {
    render(
      <>
        <StatusBadge status="FAILED" />
        <StatusBadge status="VULNERABLE" />
      </>,
    );
    expect(screen.getByText("FAILED").className).toContain("status-fail");
    expect(screen.getByText("VULNERABLE").className).toContain("status-fail");
  });

  it("keeps compact table regions keyboard-focusable with tabIndex=0 and role=region", async () => {
    render(<App />);
    fireEvent.click(screen.getByRole("tab", { name: "Benchmarks" }));
    await waitFor(() => {
      const region = screen.getByRole("region", { name: "CI gates table" });
      expect(region).toHaveAttribute("tabindex", "0");
    });
  });
});
