import { describe, expect, it } from "vitest";

// @ts-expect-error 报表脚本是 plain ESM，无独立类型声明
import { formatReport } from "../../scripts/request-metrics-report.mjs";

describe("request metrics report", () => {
  it("aggregates route and method by hour without query data", () => {
    const report = formatReport([
      { hour_ts: Date.UTC(2026, 11, 14, 2), route: "/t/:tenant/jwks.json", method: "GET", requests: 20 },
      { hour_ts: Date.UTC(2026, 11, 14, 2), route: "/t/:tenant/introspect", method: "POST", requests: 7 },
      { hour_ts: Date.UTC(2026, 11, 14, 3), route: "/t/:tenant/jwks.json", method: "GET", requests: 3 }
    ], "2026-12-14T02:00:00Z", "2026-12-14T04:00:00Z");

    expect(report).toContain("total_worker_requests=30");
    expect(report).toContain("GET /t/:tenant/jwks.json: requests=23");
    expect(report).toContain("2026-12-14T02:00:00Z total=27 GET /t/:tenant/jwks.json=20 POST /t/:tenant/introspect=7");
  });
});
