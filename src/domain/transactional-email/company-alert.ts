import type { MailAlertCategory } from "./transport";

const titles: Record<MailAlertCategory, string> = {
  day_limit: "事务邮件达到日上限",
  month_limit: "事务邮件达到月上限",
  provider_throttle: "事务邮件供应商限流",
  complaint_rate: "事务邮件投诉率预警",
  bounce_rate: "事务邮件退信率预警",
  provider_auth: "事务邮件供应商拒绝授权"
};

type Alert = { category: MailAlertCategory; bucket: string };
type Config = { url: URL; ns: string; db: string; access: string; source: string; key: string };
type RpcResponse = { result?: unknown; error?: unknown };
const configured = (v: unknown): v is string => typeof v === "string" && v.length > 0;
export function readMailAlertConfig(env: Record<string, unknown>): Config | null {
  const {
    EMAIL_ALERT_URL, EMAIL_ALERT_NS, EMAIL_ALERT_DB, EMAIL_ALERT_ACCESS,
    EMAIL_ALERT_SOURCE, EMAIL_ALERT_KEY
  } = env;
  if (![EMAIL_ALERT_URL, EMAIL_ALERT_NS, EMAIL_ALERT_DB, EMAIL_ALERT_ACCESS, EMAIL_ALERT_SOURCE, EMAIL_ALERT_KEY]
    .every(configured)) return null;
  try {
    const url = new URL(EMAIL_ALERT_URL as string);
    if (url.protocol !== "https:" || url.username || url.password || url.pathname !== "/rpc" || url.search || url.hash) return null;
    return { url, ns: EMAIL_ALERT_NS as string, db: EMAIL_ALERT_DB as string,
      access: EMAIL_ALERT_ACCESS as string, source: EMAIL_ALERT_SOURCE as string, key: EMAIL_ALERT_KEY as string };
  } catch { return null; }
}

export async function drainMailAlerts(
  db: D1Database, config: Config | null, send: typeof fetch = fetch, now: () => Date = () => new Date(),
  smokeDay?: string
): Promise<void> {
  if (!config) return;
  async function rpc(method: string, params: unknown[], token?: string): Promise<RpcResponse | null> {
    try {
      const response = await send(config!.url, {
        method: "POST", redirect: "manual", signal: AbortSignal.timeout(4000),
        headers: { "Content-Type": "application/json", Accept: "application/json",
          "surreal-ns": config!.ns, "surreal-db": config!.db, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
        body: JSON.stringify({ id: 1, method, params })
      });
      if (!response.ok) return null;
      const body = await response.json() as RpcResponse | null;
      return body && !body.error ? body : null;
    } catch { return null; }
  }
  try {
    const due = Math.floor(now().getTime() / 1000);
    const pending = await db.prepare(`UPDATE transactional_email_alert SET next_attempt_at=?
      WHERE (category,bucket) IN (
        SELECT category,bucket FROM transactional_email_alert
        WHERE delivered=0 AND next_attempt_at<=? ORDER BY bucket,category LIMIT 4
      ) RETURNING category,bucket`).bind(due+300,due).all<Alert>();
    if (pending.results.length === 0) return;
    if (smokeDay !== undefined && (pending.results.length !== 1 ||
      pending.results[0]?.category !== "provider_auth" || pending.results[0]?.bucket !== smokeDay)) return;
    // Use a write-only incident-intake identity, never a database administrator's token.
    const auth = await rpc("signin", [{ NS: config.ns, DB: config.db, AC: config.access, key: config.key }]);
    const value = auth?.result;
    const token = typeof value === "string" ? value : (value as { access?: string; token?: string } | null)?.access
      ?? (value as { token?: string } | null)?.token;
    if (!token || typeof token !== "string") return;
    for (const { category, bucket } of pending.results) {
      if (!Object.hasOwn(titles, category) ||
        !(category === "month_limit" ? /^\d{4}-\d{2}$/u : /^\d{4}-\d{2}-\d{2}$/u).test(bucket)) continue;
      const reply = await rpc("query", [
        "fn::ops_alert_report($source, $key, $severity, $title, $detail, <datetime>$occurred_at);",
        { source: config.source, key: `transactional-email:${smokeDay ? "smoke:" : ""}${category}:${bucket}`, severity: "warning",
          title: (smokeDay ? "【演练】" : "") + titles[category], detail: {}, occurred_at: now().toISOString() }
      ], token);
      const result = reply?.result;
      if (!Array.isArray(result) || result.length !== 1 || result[0]?.status !== "OK") break;
      await db.prepare("UPDATE transactional_email_alert SET delivered=1 WHERE category=? AND bucket=? AND delivered=0")
        .bind(category, bucket).run();
    }
  } catch { /* Retain pending; do not log DB/provider/request details. */ }
}
