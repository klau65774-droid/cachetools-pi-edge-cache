import type {
  BenchmarksResponse,
  CustomInspectRequest,
  InspectResponse,
  LabSimulateRequest,
  LabSimulateResponse,
  MetaResponse,
  PresetListResponse,
  SecurityAuditResponse,
} from "../types/api";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  const text = await res.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    throw new Error(`Invalid JSON response (${res.status})`);
  }
  if (!res.ok) {
    const errObj = parsed as { error?: { code?: string; message?: string } } | null;
    const msg = errObj?.error?.message ?? `HTTP ${res.status}`;
    throw new Error(msg);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Unexpected API response");
  }
  return parsed as T;
}

export const apiClient = {
  getMeta: (signal?: AbortSignal) => requestJson<MetaResponse>("/api/v1/meta", { signal }),
  listPresets: (signal?: AbortSignal) => requestJson<PresetListResponse>("/api/v1/presets", { signal }),
  inspectPreset: (preset_id: string, signal?: AbortSignal) =>
    requestJson<InspectResponse>("/api/v1/inspect/preset", {
      method: "POST",
      body: JSON.stringify({ preset_id }),
      signal,
    }),
  inspectCustom: (body: CustomInspectRequest, signal?: AbortSignal) =>
    requestJson<InspectResponse>("/api/v1/inspect/custom", {
      method: "POST",
      body: JSON.stringify(body),
      signal,
    }),
  simulateLab: (body: LabSimulateRequest, signal?: AbortSignal) =>
    requestJson<LabSimulateResponse>("/api/v1/lab/simulate", {
      method: "POST",
      body: JSON.stringify(body),
      signal,
    }),
  auditSecurity: (payload: string, enforce_json: boolean, signal?: AbortSignal) =>
    requestJson<SecurityAuditResponse>("/api/v1/security/audit", {
      method: "POST",
      body: JSON.stringify({ payload, enforce_json, include_ood_suite: true }),
      signal,
    }),
  getBenchmarks: (signal?: AbortSignal) => requestJson<BenchmarksResponse>("/api/v1/benchmarks", { signal }),
};
