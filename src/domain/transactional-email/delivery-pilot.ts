import { sha256Base64Url } from "../../lib/hash";
import { drainMailAlerts, readMailAlertConfig } from "./company-alert";
import { deliveryPilotDate, deliveryPilotUrl, readDeliveryPilot } from "./delivery-pilot-config";
import { createTransactionalMailTransport } from "./transport";

/** Static, read-only landing. No login, token consumption, redirect, analytics or form. */
export function deliveryPilotLanding(request: Request, env: Record<string, unknown>, now = Date.now()) {
  const url = new URL(request.url);
  const headers = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
    "Content-Type": "text/html; charset=utf-8",
  };
  if (url.origin !== deliveryPilotUrl.origin || url.pathname !== deliveryPilotUrl.pathname
    || url.search || (request.method !== "GET" && request.method !== "HEAD") || !readDeliveryPilot(env, now)) {
    return new Response(null, { status: 404, headers });
  }
  return new Response(request.method === "HEAD" ? null : `<!doctype html><html lang="zh-CN"><meta charset="utf-8">
<title>吉吉账户邮件投递测试</title><h1>邮件投递测试</h1><p>这封测试邮件不关联任何账号，无需登录，无需输入密码。</p></html>`, { headers });
}

/** Only called from the owner-scheduled Worker, never from a request handler. */
export async function runDeliveryPilot(env: Record<string, unknown>, now = Date.now, send: typeof fetch = fetch) {
  const cfg = readDeliveryPilot(env, now());
  if (!cfg) return;
  const db = env.EMAIL_DELIVERY_PILOT_DB as D1Database, primary = env.DB as D1Database;
  if (!db || !primary || db === primary || env.EMAIL_FROM_DOMAIN !== "notify.maplayer.top") return;
  const alerts = readMailAlertConfig(env);
  if (!alerts) return;
  const str = (key: string) => typeof env[key] === "string" ? env[key] as string : undefined;
  if (env.EMAIL_WEBHOOK_ENABLED !== undefined && typeof env.EMAIL_WEBHOOK_ENABLED !== "string") return;

  const transport = createTransactionalMailTransport({
    DB: primary,
    RESEND_API_KEY: str("RESEND_API_KEY"),
    EMAIL_FROM_DOMAIN: str("EMAIL_FROM_DOMAIN"),
    EMAIL_FROM: str("EMAIL_FROM"),
    EMAIL_WEBHOOK_ENABLED: str("EMAIL_WEBHOOK_ENABLED"),
    EMAIL_SUPPRESSION_KEY: str("EMAIL_SUPPRESSION_KEY"),
    RESEND_WEBHOOK_SECRET: str("RESEND_WEBHOOK_SECRET"),
    deliveryProbeUntilMs: cfg.endMs,
  }, send, now);
  if (!transport) return;

  let claimed = false;
  const stamp = () => new Date(now()).toISOString();
  try {
    const digest = await sha256Base64Url(JSON.stringify([
      "d63-delivery-v1", cfg.start, cfg.nonce, cfg.addresses.map(({ email }) => email)
    ]));
    // A marker alone is insufficient if operators accidentally bind the IdP database.
    // Atomic claim first: loss of a claim or receipt must never re-enable the mail batch.
    if (now() >= cfg.endMs) return;
    const claim = await db.prepare(`UPDATE email_delivery_pilot_run SET state='claimed',claimed_at=?
      WHERE id=1 AND state='ready' AND start=? AND manifest_digest=?
      AND NOT EXISTS (SELECT 1 FROM sqlite_master WHERE lower(name) IN ('users','transactional_email_budget'))
      AND NOT EXISTS (SELECT 1 FROM email_delivery_pilot_receipt)`)
      .bind(stamp(), cfg.start, digest).run();
    if (claim.meta.changes !== 1) return;
    // Durable cross-version and cross-pilot-binding latch. Unlike the isolated
    // receipts this cannot be reset by replacing a forgotten pilot database.
    // Consume even if an ACK is lost or delivery later fails (never resend).
    const once = await primary.prepare(`INSERT INTO d63_delivery_pilot_once(id,claimed_at)
      VALUES (1,?) ON CONFLICT (id) DO NOTHING`).bind(stamp()).run();
    if (once.meta.changes !== 1) {
      await db.prepare(`UPDATE email_delivery_pilot_run SET state='stopped',finished_at=?
        WHERE id=1 AND state='claimed'`).bind(stamp()).run();
      return;
    }
    claimed = true;

    let accepted = 0;
    for (const { provider, email } of cfg.addresses) {
      if (now() >= cfg.endMs) break;
      // The operator can stop remaining sends via the private marker, even if a
      // Worker invocation that was started before the deployment rollback is still running.
      const receipt = await db.prepare(`INSERT INTO email_delivery_pilot_receipt (provider,state,attempted_at)
        SELECT ?,'attempting',? WHERE EXISTS (SELECT 1 FROM email_delivery_pilot_run WHERE id=1 AND state='claimed')`)
        .bind(provider, stamp()).run();
      if (receipt.meta.changes !== 1) break;
      let state: "provider_accepted" | "blocked_or_throttled" | "failed_or_unknown" = "failed_or_unknown";
      if (now() < cfg.endMs) {
        const admitted = await transport.checkRequest(email, "d63-delivery-pilot");
        if (admitted === "limited") state = "blocked_or_throttled";
        else if (admitted === "allowed") {
          const outcome = await transport.send({
            to: email, kind: "verify", url: deliveryPilotUrl.href,
            requestId: `d63-delivery-${deliveryPilotDate}-${provider}`
          });
          state = outcome === "sent" ? "provider_accepted"
            : outcome === "suppressed" ? "blocked_or_throttled" : "failed_or_unknown";
        }
      }
      const written = await db.prepare(`UPDATE email_delivery_pilot_receipt SET state=?,finished_at=?
        WHERE provider=? AND state='attempting'`).bind(state, stamp(), provider).run();
      if (written.meta.changes !== 1 || state !== "provider_accepted") break;
      accepted++;
    }
    const finished = await db.prepare(`UPDATE email_delivery_pilot_run SET
      state=CASE WHEN state='stopped' THEN state ELSE ? END,finished_at=COALESCE(finished_at,?)
      WHERE id=1 AND state IN ('claimed','stopped')`)
      .bind(accepted === cfg.addresses.length ? "completed" : "stopped", stamp()).run();
    if (finished.meta.changes !== 1) throw new Error("receipt_missing");
  } catch {
    throw new Error("email_delivery_pilot_failed");
  } finally {
    // Same company-only outbox as normal traffic, without logging vendor or recipient data.
    if (claimed) await drainMailAlerts(primary, alerts, send, () => new Date(now()));
  }
}
