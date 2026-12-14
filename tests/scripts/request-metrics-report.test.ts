import { describe, expect, it } from "vitest";

// @ts-expect-error 报表脚本是 plain ESM，无独立类型声明
import { formatHttpRequestsReport, formatReport, normalizeHttpPath } from "../../scripts/request-metrics-report.mjs";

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

describe("ma edge http request report", () => {
  it("normalizes tenant and credential-like path segments", () => {
    expect(normalizeHttpPath("/t/ck/jwks.json")).toBe("/t/:tenant/jwks.json");
    expect(normalizeHttpPath("/admin/tenants/123e4567-e89b-42d3-a456-426614174000/users/123e4567-e89b-42d3-a456-426614174001")).toBe("/admin/tenants/:uuid/users/:uuid");
    expect(normalizeHttpPath("/api/login/ck/abcdefghijklmnopqrstuvwxyz123456")).toBe("/api/login/ck/:token");
  });

  it("aggregates host path status cache source and user agent by hour", () => {
    const report = formatHttpRequestsReport([
      {
        count: 18,
        sum: { crossZoneSubrequests: 2 },
        dimensions: {
          datetimeHour: "2026-12-14T15:00:00Z",
          clientRequestHttpHost: "o.maplayer.top",
          clientRequestHttpMethodName: "GET",
          clientRequestPath: "/t/ck/jwks.json",
          edgeResponseStatus: 200,
          cacheStatus: "hit",
          requestSource: "eyeball",
          userAgent: "python-urllib/3.13"
        }
      },
      {
        count: 4,
        sum: { crossZoneSubrequests: 0 },
        dimensions: {
          datetimeHour: "2026-12-14T15:00:00Z",
          clientRequestHttpHost: "o.maplayer.top",
          clientRequestHttpMethodName: "POST",
          clientRequestPath: "/t/ck/token",
          edgeResponseStatus: 200,
          cacheStatus: "dynamic",
          requestSource: "eyeball",
          userAgent: "Bun/1.3"
        }
      }
    ], "2026-12-14T15:00:00Z", "2026-12-14T16:00:00Z");

    expect(report).toContain("total_edge_requests=22");
    expect(report).toContain("cross_zone_subrequests=2");
    expect(report).toContain("GET o.maplayer.top/t/:tenant/jwks.json status=200 cache=hit source=eyeball ua=python-urllib: requests=18 crossZone=2");
    expect(report).toContain("2026-12-14T15:00:00Z total=22 GET o.maplayer.top/t/:tenant/jwks.json status=200 cache=hit source=eyeball ua=python-urllib=18");
  });
});
