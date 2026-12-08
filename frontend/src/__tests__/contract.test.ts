import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

describe("OpenAPI contract alignment", () => {
  it("matches all 8 locked routes from backend/docs/openapi.json", () => {
    const openapiPath = resolve(process.cwd(), "../backend/docs/openapi.json");
    const spec = JSON.parse(readFileSync(openapiPath, "utf-8")) as {
      paths: Record<string, unknown>;
      components?: { schemas?: Record<string, unknown> };
    };
    const routes = Object.keys(spec.paths).sort();
    expect(routes).toEqual([
      "/api/v1/benchmarks",
      "/api/v1/inspect/custom",
      "/api/v1/inspect/preset",
      "/api/v1/lab/simulate",
      "/api/v1/meta",
      "/api/v1/presets",
      "/api/v1/security/audit",
      "/health",
    ]);
    expect(spec.components?.schemas).toHaveProperty("InspectResponse");
    expect(spec.components?.schemas).toHaveProperty("LabSimulateResponse");
    expect(spec.components?.schemas).toHaveProperty("SecurityAuditResponse");
    expect(spec.components?.schemas).toHaveProperty("BenchmarksResponse");
  });
});
