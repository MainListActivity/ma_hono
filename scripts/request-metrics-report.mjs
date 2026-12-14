#!/usr/bin/env node
// ma-auth 入站请求 route×method×hour 只读报告。数据源 request_metrics_minute；
// 该表只含 Hono 路由模板/方法/状态档，不含 query、用户、IP。
const API_BASE = "https://api.cloudflare.com/client/v4";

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
    routes.set(route, (routes.get(route) ?? 0) + n);
    const hourRow = hours.get(hour) ?? { total: 0, routes: new Map() };
    hourRow.total += n;
    hourRow.routes.set(route, (hourRow.routes.get(route) ?? 0) + n);
    hours.set(hour, hourRow);
  }
  const lines = [`window=${since}/${until}`, `total_worker_requests=${total}`, "route_totals:"];
  for (const [route, n] of [...routes].sort((a, b) => b[1] - a[1])) lines.push(`  ${route}: requests=${n}`);
  lines.push("hourly:");
  for (const [hour, row] of [...hours].sort(([a], [b]) => a.localeCompare(b))) {
    const parts = [...row.routes].sort((a, b) => b[1] - a[1]).slice(0, 15).map(([route, n]) => `${route}=${n}`).join(" ");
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
  const payload = await cloudflareJson(`${API_BASE}/accounts/${account}/d1/database/${database.uuid}/query`, token, {
    method: "POST",
    body: JSON.stringify({
      sql: `SELECT minute_ts - (minute_ts % 3600000) AS hour_ts, route, method,
              SUM(count) AS requests, SUM(err4xx) AS err4xx, SUM(err5xx) AS err5xx
            FROM request_metrics_minute
            WHERE minute_ts >= ${start.getTime()} AND minute_ts < ${end.getTime()}
            GROUP BY hour_ts, route, method
            ORDER BY hour_ts ASC, requests DESC`
    }),
  });
  const rows = payload.result?.[0]?.results;
  if (!Array.isArray(rows)) throw new Error("D1 request_metrics_minute 响应为空");
  process.stdout.write(formatReport(rows, start.toISOString().replace(".000Z", "Z"), end.toISOString().replace(".000Z", "Z")));
}

if (process.argv[1]?.endsWith("request-metrics-report.mjs")) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
