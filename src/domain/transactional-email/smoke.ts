import { drainMailAlerts, readMailAlertConfig } from "./company-alert";
import { classifyMailResponse, mailOutcome } from "./transport";

// Operator-only cron. Never call the mail transport or accept an HTTP request.
export async function runMailSmoke(env: Record<string,unknown>, now = () => new Date(), rpc = fetch) {
  const phase = env.EMAIL_SMOKE_PHASE;
  if (env.EMAIL_MODE !== "off" || (phase !== "first" && phase !== "repeat")) return;
  const day = now().toISOString().slice(0,10);
  const start = env.EMAIL_SMOKE_START;
  if (typeof start !== "string" || !start.startsWith(day+"T") ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(start)) return;
  const elapsed = now().getTime() - Date.parse(start);
  if (!(elapsed >= 0 && elapsed < 3600000)) return;
  const db = env.EMAIL_SMOKE_DB as D1Database, primary = env.DB as D1Database;
  const cfg = readMailAlertConfig(env);
  if (!cfg || !db || !primary || db === primary) return;
  try {
    // A second binding name alone does not guarantee a second database.
    const probe = "SELECT count(*) AS n FROM sqlite_master WHERE lower(name)='mail_drill'";
    if ((await primary.prepare(probe).all<{n:number}>()).results[0]?.n !== 0) return;
    const first = phase === "first";
    // Commit the claim before external I/O. Lost ACKs require manual inspection, never replay.
    const claim = await db.prepare(`UPDATE mail_drill SET step=step+1
      WHERE id=1 AND start=? AND step=? AND
        (SELECT COUNT(*) FROM transactional_email_alert)=? AND
        (SELECT COUNT(*) FROM transactional_email_outcome)=? AND
        (SELECT COUNT(*) FROM transactional_email_alert
          WHERE category='provider_auth' AND bucket=? AND delivered=1)=?`)
      .bind(start,first?0:1,first?0:1,first?0:1,day,first?0:1).run();
    if (claim.meta.changes !== 1) return;
    await db.batch((first ? [401] : [403,401]).map(status =>
      mailOutcome(db, day, classifyMailResponse(new Response(null,{status})))));
    await drainMailAlerts(db,cfg,rpc,now,day);
  } catch { throw new Error("mail_drill_failed"); }
}
