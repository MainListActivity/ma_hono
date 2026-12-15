import { describe, expect, it } from "vitest";

// @ts-expect-error 报表脚本是 plain ESM，无独立类型声明
import { formatClientEventsReport, formatClientRegistryReport, formatHttpRequestsReport, formatReport, normalizeHttpPath } from "../../scripts/request-metrics-report.mjs";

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

  it("keeps route status-class totals when present", () => {
    const report = formatReport([
      { hour_ts: Date.UTC(2026, 11, 14, 15), route: "/t/:tenant/token", method: "POST", requests: 42, err4xx: 2, err5xx: 1 }
    ], "2026-12-14T15:00:00Z", "2026-12-14T16:00:00Z");

    expect(report).toContain("POST /t/:tenant/token: requests=42 err4xx=2 err5xx=1");
    expect(report).toContain("POST /t/:tenant/token=42/err4xx=2/err5xx=1");
  });
});

describe("token and client attribution report", () => {
  it("aggregates refresh issuance by hour client resource and grant kind", () => {
    const report = formatClientEventsReport([
      { hour_key: "2026-12-14T15", client_id: "ck-remote", resource: "https://auth.example/ops", grant_kind: "remote-refresh-token-issued", events: 8 },
      { hour_key: "2026-12-14T15", client_id: "ck-web", resource: "", grant_kind: "refresh-token-issued", events: 2 }
    ], "2026-12-14T15:00:00Z", "2026-12-14T16:00:00Z", {
      title: "refresh_token_issue_totals",
      totalLabel: "total_refresh_tokens_issued",
      countLabel: "issued"
    });

    expect(report).toContain("total_refresh_tokens_issued=10");
    expect(report).toContain("remote-refresh-token-issued client=ck-remote resource=https://auth.example/ops: issued=8");
    expect(report).toContain("refresh-token-issued client=ck-web resource=(default-resource): issued=2");
    expect(report).toContain("2026-12-14T15:00:00Z total=10");
  });

  it("aggregates token audit events by client and event kind", () => {
    const report = formatClientEventsReport([
      { hour_key: "2026-12-14T15", client_id: "company-runner", resource: "", event_kind: "oidc.client_credentials.succeeded", events: 37 }
    ], "2026-12-14T15:00:00Z", "2026-12-14T16:00:00Z", {
      title: "token_endpoint_audit_totals",
      totalLabel: "total_token_endpoint_audit_events",
      countLabel: "events"
    });

    expect(report).toContain("total_token_endpoint_audit_events=37");
    expect(report).toContain("oidc.client_credentials.succeeded client=company-runner resource=(default-resource): events=37");
  });

  it("prints client metadata without secrets", () => {
    const report = formatClientRegistryReport([
      { client_id: "ck-web", client_name: "web", application_type: "web", token_endpoint_auth_method: "none", access_token_audience: "https://l.example/api", grant_types: '["authorization_code"]' }
    ]);

    expect(report).toContain("client=ck-web name=web type=web auth=none audience=https://l.example/api");
    expect(report).not.toContain("secret_hash");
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
