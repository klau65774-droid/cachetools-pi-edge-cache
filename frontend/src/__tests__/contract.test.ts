import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

describe("OpenAPI contract alignment", () => {
  it("matches all 8 documented paths, methods, success schemas, and error envelopes", () => {
    const openapiPath = resolve(process.cwd(), "../backend/docs/openapi.json");
    const spec = JSON.parse(readFileSync(openapiPath, "utf-8")) as {
      paths: Record<string, Record<string, {
        responses: Record<string, {
          headers: Record<string, unknown>;
          content: { "application/json": { schema: { $ref: string } } };
        }>;
      }>>;
      components: { schemas: Record<string, { properties: Record<string, unknown> }> };
    };
    const contract = readFileSync(resolve(process.cwd(), "../docs/API_CONTRACT.md"), "utf-8");
    const documented = [...contract.matchAll(/^\d+\. `(GET|POST) (\/[^`]+)` -> `(\w+)`/gm)];
    const routes = [
      ["GET", "/health", "HealthResponse"],
      ["GET", "/api/v1/meta", "MetaResponse"],
      ["GET", "/api/v1/presets", "PresetListResponse"],
      ["POST", "/api/v1/inspect/preset", "InspectResponse"],
      ["POST", "/api/v1/inspect/custom", "InspectResponse"],
      ["POST", "/api/v1/lab/simulate", "LabSimulateResponse"],
      ["POST", "/api/v1/security/audit", "SecurityAuditResponse"],
      ["GET", "/api/v1/benchmarks", "BenchmarksResponse"],
    ];
    expect(documented.map((match) => match.slice(1))).toEqual(routes);
    expect(Object.keys(spec.paths).sort()).toEqual(routes.map((route) => route[1]).sort());
    for (const [method, path, success] of routes) {
      const operation = spec.paths[path];
      expect(Object.keys(operation)).toEqual([method.toLowerCase()]);
      const responses = operation[method.toLowerCase()].responses;
      const statuses = ["200", "400", "413", "422", "500"];
      if (path === "/api/v1/inspect/preset") statuses.push("404");
      expect(Object.keys(responses).sort()).toEqual(statuses.sort());
      for (const status of statuses) {
        expect(responses[status].headers).toHaveProperty("X-Request-Id");
        expect(responses[status].content["application/json"].schema.$ref)
          .toBe("#/components/schemas/" + (status === "200" ? success : "ErrorResponse"));
      }
    }
    expect(Object.keys(spec.components.schemas.ErrorDetail.properties).sort()).toEqual([
      "code", "message", "request_id",
    ]);
  });
});
