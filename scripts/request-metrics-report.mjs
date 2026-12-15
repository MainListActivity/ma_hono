#!/usr/bin/env node
// ma-auth 入站请求只读报告。D1 request_metrics_minute 只含 Worker 执行后的
// Hono 路由模板/方法/状态档；Cloudflare zone httpRequestsAdaptiveGroups 补充
// 边缘看到的 host/path/status/cache/UA 维度，用于拆分 cache hit 与未执行请求。
// 两边都不读取 query/body/IP。
const API_BASE = "https://api.cloudflare.com/client/v4";
const GRAPHQL = `${API_BASE}/graphql`;
const DEFAULT_MA_HOSTS = ["o.maplayer.top", "auth.maplayer.top"];

function count(value) {
  return Math.round(typeof value === "number" && Number.isFinite(value) ? value : 0);
}

export function formatReport(rows, since, until) {
  const routes = new Map();
  const hours = new Map();
  let total = 0;
  for (const row of rows) {
    const route = `${row.method || "UNKNOWN"} ${row.route || "(unknown)"}`;
    const hourTs = count(row.hour_ts);
    const hour = hourTs > 0 ? new Date(hourTs).toISOString().replace(".000Z", "Z") : "(unknown)";
    const n = count(row.requests);
    total += n;
    const err4xx = count(row.err4xx);
    const err5xx = count(row.err5xx);
    const routeRow = routes.get(route) ?? { requests: 0, err4xx: 0, err5xx: 0 };
    routeRow.requests += n;
    routeRow.err4xx += err4xx;
    routeRow.err5xx += err5xx;
    routes.set(route, routeRow);
    const hourRow = hours.get(hour) ?? { total: 0, routes: new Map() };
    hourRow.total += n;
    const hourlyRoute = hourRow.routes.get(route) ?? { requests: 0, err4xx: 0, err5xx: 0 };
    hourlyRoute.requests += n;
    hourlyRoute.err4xx += err4xx;
    hourlyRoute.err5xx += err5xx;
    hourRow.routes.set(route, hourlyRoute);
    hours.set(hour, hourRow);
  }
  const statusSuffix = (row) => `${row.err4xx ? ` err4xx=${row.err4xx}` : ""}${row.err5xx ? ` err5xx=${row.err5xx}` : ""}`;
  const lines = [`window=${since}/${until}`, `total_worker_requests=${total}`, "route_totals:"];
  for (const [route, row] of [...routes].sort((a, b) => b[1].requests - a[1].requests)) lines.push(`  ${route}: requests=${row.requests}${statusSuffix(row)}`);
  lines.push("hourly:");
  for (const [hour, row] of [...hours].sort(([a], [b]) => a.localeCompare(b))) {
    const parts = [...row.routes].sort((a, b) => b[1].requests - a[1].requests).slice(0, 15).map(([route, routeRow]) => `${route}=${routeRow.requests}${statusSuffix(routeRow).replaceAll(" ", "/")}`).join(" ");
    lines.push(`  ${hour} total=${row.total}${parts ? ` ${parts}` : ""}`);
  }
  return `${lines.join("\n")}\n`;
}

export function normalizeHttpPath(path) {
  if (!path || typeof path !== "string") return "(unknown)";
  const parts = path.split("/");
  return parts.map((segment, index) => {
    if (!segment) return segment;
    if (parts[1] === "t" && index === 2) return ":tenant";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu.test(segment)) return ":uuid";
    if (/^[0-9a-f]{24,}$/iu.test(segment)) return ":token";
    if (/^[A-Za-z0-9_-]{32,}$/u.test(segment)) return ":token";
    return segment;
  }).join("/");
}

function normalizeUserAgent(value) {
  const ua = (typeof value === "string" ? value : "").replace(/\s+/g, " ").trim();
  if (!ua) return "(none)";
  if (/^SckSynth\//u.test(ua)) return "SckSynth";
  if (/python-urllib/iu.test(ua)) return "python-urllib";
  if (/^Bun\//u.test(ua)) return "Bun";
  if (/^node(?:-fetch)?/iu.test(ua) || /undici/iu.test(ua)) return "node";
  if (/^curl\//u.test(ua)) return "curl";
  if (/Mozilla\/5\.0/u.test(ua)) return "browser";
  return ua.slice(0, 48);
}

function httpKey(dimensions) {
  const method = dimensions?.clientRequestHttpMethodName || "UNKNOWN";
  const host = dimensions?.clientRequestHttpHost || "(unknown-host)";
  const path = normalizeHttpPath(dimensions?.clientRequestPath);
  const status = count(dimensions?.edgeResponseStatus) || 0;
  const cache = dimensions?.cacheStatus || "(unknown-cache)";
  const source = dimensions?.requestSource || "(unknown-source)";
  const ua = normalizeUserAgent(dimensions?.userAgent);
  return `${method} ${host}${path} status=${status} cache=${cache} source=${source} ua=${ua}`;
}

function hourFromIsoPrefix(value) {
  return typeof value === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}$/u.test(value) ? `${value}:00:00Z` : "(unknown)";
}

function clientEventKey(row) {
  const client = row.client_id || "(unknown-client)";
  const resource = row.resource || "(default-resource)";
  const kind = row.grant_kind || row.event_kind || "event";
  return `${kind} client=${client} resource=${resource}`;
}

export function formatClientEventsReport(rows, since, until, { title, totalLabel, countLabel }) {
  const keys = new Map();
  const hours = new Map();
  let total = 0;
  for (const row of rows) {
    const hour = hourFromIsoPrefix(row.hour_key);
    const key = clientEventKey(row);
    const n = count(row.events);
    total += n;
    keys.set(key, (keys.get(key) ?? 0) + n);
    const hourRow = hours.get(hour) ?? { total: 0, keys: new Map() };
    hourRow.total += n;
    hourRow.keys.set(key, (hourRow.keys.get(key) ?? 0) + n);
    hours.set(hour, hourRow);
  }
  const lines = [`window=${since}/${until}`, `${totalLabel}=${total}`, `${title}:`];
  for (const [key, n] of [...keys].sort((a, b) => b[1] - a[1]).slice(0, 80)) lines.push(`  ${key}: ${countLabel}=${n}`);
  lines.push("hourly:");
  for (const [hour, row] of [...hours].sort(([a], [b]) => a.localeCompare(b))) {
    const parts = [...row.keys].sort((a, b) => b[1] - a[1]).slice(0, 20).map(([key, n]) => `${key}=${n}`).join(" ");
    lines.push(`  ${hour} total=${row.total}${parts ? ` ${parts}` : ""}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatClientRegistryReport(rows) {
  const lines = [`total_clients=${rows.length}`, "clients:"];
  for (const row of rows) {
    lines.push(`  client=${row.client_id} name=${row.client_name || "(unnamed)"} type=${row.application_type || "(unknown)"} auth=${row.token_endpoint_auth_method || "(unknown)"} audience=${row.access_token_audience || "(default-client-id)"} grants=${row.grant_types || "[]"}`);
  }
  return `${lines.join("\n")}\n`;
}

export function formatHttpRequestsReport(rows, since, until) {
  const keys = new Map();
  const hours = new Map();
  let total = 0;
  let crossZoneTotal = 0;
  for (const row of rows) {
    const dimensions = row?.dimensions ?? {};
    const hour = dimensions.datetimeHour || "(unknown)";
    const key = httpKey(dimensions);
    const n = count(row?.count);
    const crossZone = count(row?.sum?.crossZoneSubrequests);
    total += n;
    crossZoneTotal += crossZone;
    const keyRow = keys.get(key) ?? { requests: 0, crossZone: 0 };
    keyRow.requests += n;
    keyRow.crossZone += crossZone;
    keys.set(key, keyRow);
    const hourRow = hours.get(hour) ?? { total: 0, keys: new Map() };
    hourRow.total += n;
    hourRow.keys.set(key, (hourRow.keys.get(key) ?? 0) + n);
    hours.set(hour, hourRow);
  }
  const lines = [
    `window=${since}/${until}`,
    `total_edge_requests=${total}`,
    `cross_zone_subrequests=${crossZoneTotal}`,
    "edge_key_totals:",
  ];
  for (const [key, row] of [...keys].sort((a, b) => b[1].requests - a[1].requests).slice(0, 80)) {
    lines.push(`  ${key}: requests=${row.requests}${row.crossZone ? ` crossZone=${row.crossZone}` : ""}`);
  }
  lines.push("hourly:");
  for (const [hour, row] of [...hours].sort(([a], [b]) => a.localeCompare(b))) {
    const parts = [...row.keys].sort((a, b) => b[1] - a[1]).slice(0, 20).map(([key, n]) => `${key}=${n}`).join(" ");
    lines.push(`  ${hour} total=${row.total}${parts ? ` ${parts}` : ""}`);
  }
  return `${lines.join("\n")}\n`;
}

async function cloudflareJson(url, token, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { "content-type": "application/json", authorization: `Bearer ${token}`, ...(options.headers ?? {}) },
  });
  const payload = await response.json();
  if (!response.ok || payload.success === false || payload.errors?.length) {
    throw new Error(`Cloudflare API ${response.status}: ${JSON.stringify(payload.errors ?? payload).slice(0, 500)}`);
  }
  return payload;
}

async function cloudflareGraphql(token, query, variables) {
  const response = await fetch(GRAPHQL, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({ query, variables }),
  });
  const payload = await response.json();
  if (!response.ok || payload.errors?.length) {
    throw new Error(`Cloudflare GraphQL ${response.status}: ${JSON.stringify(payload.errors ?? payload).slice(0, 800)}`);
  }
  return payload.data;
}

export async function queryMaAuthEdgeRequests({ account, token, since, until, hosts = DEFAULT_MA_HOSTS }) {
  const query = `query ($since: Time!, $until: Time!, $hosts: [String!]!) {
    viewer {
      zones(limit: 20) {
          zoneTag
          httpRequestsAdaptiveGroups(
            limit: 10000
            filter: {
              datetimeHour_geq: $since
              datetimeHour_lt: $until
              clientRequestHttpHost_in: $hosts
            }
          ) {
            count
            sum { crossZoneSubrequests }
            dimensions {
              datetimeHour
              clientRequestHttpHost
              clientRequestHttpMethodName
              clientRequestPath
              edgeResponseStatus
              cacheStatus
              requestSource
              isCrossZoneSubrequest
              userAgent
            }
          }
        }
    }
  }`;
  void account;
  const data = await cloudflareGraphql(token, query, { since, until, hosts });
  const zones = data?.viewer?.zones;
  if (!Array.isArray(zones)) throw new Error("zone httpRequestsAdaptiveGroups 响应为空或 token 无 zone analytics 权限");
  if (zones.length === 0) throw new Error("viewer.zones 为空：token 无 zone analytics/zone read 权限");
  const rows = zones.flatMap((zone) => Array.isArray(zone?.httpRequestsAdaptiveGroups) ? zone.httpRequestsAdaptiveGroups : []);
  rows.zoneTags = zones.map((zone) => zone.zoneTag).filter(Boolean);
  return rows;
}

async function d1Query(account, token, databaseId, sql, params = []) {
  const payload = await cloudflareJson(`${API_BASE}/accounts/${account}/d1/database/${databaseId}/query`, token, {
    method: "POST",
    body: JSON.stringify({ sql, params }),
  });
  const rows = payload.result?.[0]?.results;
  if (!Array.isArray(rows)) throw new Error(`D1 查询响应为空：${sql.slice(0, 80)}`);
  return rows;
}

async function main() {
  const account = process.env.CLOUDFLARE_ACCOUNT_ID;
  const token = process.env.CLOUDFLARE_API_TOKEN;
  if (!account || !token) throw new Error("需要 CLOUDFLARE_API_TOKEN/CLOUDFLARE_ACCOUNT_ID");
  const databases = await cloudflareJson(`${API_BASE}/accounts/${account}/d1/database?per_page=100`, token);
  const database = databases.result?.find((row) => row.name === "ma-hono");
  if (!database?.uuid) throw new Error("找不到 D1 数据库 ma-hono");
  const end = new Date();
  end.setUTCMinutes(0, 0, 0);
  const start = new Date(end.getTime() - 48 * 3600_000);
  const since = start.toISOString().replace(".000Z", "Z");
  const until = end.toISOString().replace(".000Z", "Z");
  const rows = await d1Query(account, token, database.uuid, `SELECT minute_ts - (minute_ts % 3600000) AS hour_ts, route, method,
              SUM(count) AS requests, SUM(err4xx) AS err4xx, SUM(err5xx) AS err5xx
            FROM request_metrics_minute
            WHERE minute_ts >= ? AND minute_ts < ?
            GROUP BY hour_ts, route, method
            ORDER BY hour_ts ASC, requests DESC`, [start.getTime(), end.getTime()]);
  process.stdout.write("== ma-auth Worker executed routes (D1) ==\n");
  process.stdout.write(formatReport(rows, since, until));

  const isoSince = start.toISOString();
  const isoUntil = end.toISOString();
  const refreshRows = await d1Query(account, token, database.uuid, `SELECT strftime('%Y-%m-%dT%H', created_at) AS hour_key, client_id,
              COALESCE(resource, '') AS resource,
              CASE WHEN remote_grant_id IS NULL THEN 'refresh-token-issued' ELSE 'remote-refresh-token-issued' END AS grant_kind,
              COUNT(*) AS events
            FROM refresh_tokens
            WHERE created_at >= ? AND created_at < ?
            GROUP BY hour_key, client_id, resource, grant_kind
            ORDER BY hour_key ASC, events DESC`, [isoSince, isoUntil]);
  process.stdout.write("\n== refresh token issuance by client/resource (D1; includes rotations and first issuance) ==\n");
  process.stdout.write(formatClientEventsReport(refreshRows, since, until, {
    title: "refresh_token_issue_totals",
    totalLabel: "total_refresh_tokens_issued",
    countLabel: "issued",
  }));

  const codeRows = await d1Query(account, token, database.uuid, `SELECT strftime('%Y-%m-%dT%H', consumed_at) AS hour_key, client_id,
              COALESCE(resource, '') AS resource,
              'authorization-code-consumed' AS event_kind,
              COUNT(*) AS events
            FROM authorization_codes
            WHERE consumed_at IS NOT NULL AND consumed_at >= ? AND consumed_at < ?
            GROUP BY hour_key, client_id, resource
            ORDER BY hour_key ASC, events DESC`, [isoSince, isoUntil]);
  process.stdout.write("\n== authorization code consumption by client/resource (D1; browser login and silent renewal) ==\n");
  process.stdout.write(formatClientEventsReport(codeRows, since, until, {
    title: "authorization_code_consumption_totals",
    totalLabel: "total_authorization_codes_consumed",
    countLabel: "consumed",
  }));

  const remoteGrantRows = await d1Query(account, token, database.uuid, `SELECT strftime('%Y-%m-%dT%H', code_consumed_at) AS hour_key, client_id,
              '' AS resource,
              'remote-grant-code-consumed' AS event_kind,
              COUNT(*) AS events
            FROM remote_grants
            WHERE code_consumed_at IS NOT NULL AND code_consumed_at >= ? AND code_consumed_at < ?
            GROUP BY hour_key, client_id
            ORDER BY hour_key ASC, events DESC`, [isoSince, isoUntil]);
  process.stdout.write("\n== remote grant first redemption by client (D1) ==\n");
  process.stdout.write(formatClientEventsReport(remoteGrantRows, since, until, {
    title: "remote_grant_redemption_totals",
    totalLabel: "total_remote_grants_redeemed",
    countLabel: "redeemed",
  }));

  const auditRows = await d1Query(account, token, database.uuid, `SELECT strftime('%Y-%m-%dT%H', occurred_at) AS hour_key,
              event_type AS event_kind,
              COALESCE(actor_id, '(unknown-client)') AS client_id,
              '' AS resource,
              COUNT(*) AS events
            FROM audit_events
            WHERE occurred_at >= ? AND occurred_at < ?
              AND event_type IN (
                'oidc.token.exchange.succeeded', 'oidc.token.exchange.failed',
                'oidc.client_credentials.succeeded', 'oidc.client_credentials.failed',
                'oidc.agent_token.exchange.succeeded', 'oidc.agent_token.exchange.failed'
              )
            GROUP BY hour_key, event_kind, client_id
            ORDER BY hour_key ASC, events DESC`, [isoSince, isoUntil]);
  process.stdout.write("\n== token endpoint audit events by grant family/client (D1; success and failure) ==\n");
  process.stdout.write(formatClientEventsReport(auditRows, since, until, {
    title: "token_endpoint_audit_totals",
    totalLabel: "total_token_endpoint_audit_events",
    countLabel: "events",
  }));

  const clientRows = await d1Query(account, token, database.uuid, `SELECT client_id, client_name, application_type, token_endpoint_auth_method, grant_types, access_token_audience
            FROM oidc_clients
            ORDER BY client_id ASC`);
  process.stdout.write("\n== registered OAuth clients (metadata only; no secrets) ==\n");
  process.stdout.write(formatClientRegistryReport(clientRows));

  const hosts = (process.env.MA_AUTH_HTTP_HOSTS ?? DEFAULT_MA_HOSTS.join(",")).split(",").map((host) => host.trim()).filter(Boolean);
  process.stdout.write("\n== ma-auth edge requests by host/path/status/cache/UA (Cloudflare GraphQL) ==\n");
  try {
    const edgeRows = await queryMaAuthEdgeRequests({ account, token, since, until, hosts });
    process.stdout.write(`zones_seen=${Array.isArray(edgeRows.zoneTags) ? edgeRows.zoneTags.length : 0}\n`);
    process.stdout.write(formatHttpRequestsReport(edgeRows, since, until));
  } catch (error) {
    process.stdout.write(`zone_report_status=unavailable error=${error instanceof Error ? error.message : String(error)}\n`);
  }
}

if (process.argv[1]?.endsWith("request-metrics-report.mjs")) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
