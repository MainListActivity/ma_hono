import type { UiLocale } from "../../lib/ui-locale";
import { accountMailCopy } from "./copy";
import { deliveryReady, mailMac, type DeliverySettings } from "./delivery";
// Authentication mail only. Do not install this transport as the global magic-link sender.
export type TransactionalEmailKind = "verify" | "reset" | "invite";
export type MailAlertCategory = "day_limit" | "month_limit" | "provider_throttle" | "provider_auth" | "bounce_rate" | "complaint_rate";
export interface MailTransportEnv extends DeliverySettings {
  DB: D1Database;
  RESEND_API_KEY?: string;
  EMAIL_FROM_DOMAIN?: string;
  EMAIL_FROM?: string;
  inviteProof?: { email: string; proofKey: string; origin: string };
  pilot?: { email: string; proofKey: string; verifyPrefix: string };
}
type MailInput = {to: string; kind: TransactionalEmailKind; url: string; requestId: string; locale?: UiLocale};
const address = /^[^@\s<>(),;:\\"\[\]\x00-\x1f\x7f]+@([a-z\d-]+(?:\.[a-z\d-]+)+)$/i;
const enc = new TextEncoder();
export function createTransactionalMailTransport(
  env: MailTransportEnv, fetcher: typeof fetch = fetch, now: () => number = Date.now,
) {
  const key = env.RESEND_API_KEY, from = env.EMAIL_FROM, domain = env.EMAIL_FROM_DOMAIN;
  if (!deliveryReady(env) || !key || !from || !domain || !address.test(from) ||
      address.exec(from)?.[1]?.toLowerCase() !== domain.toLowerCase()) return null;
  // Purpose-separated fingerprints, not reversible addresses or raw IPs. Rate keys may reset
  // at API-key rotation; the independent D1 global budget does not.
  const hmac = crypto.subtle.importKey("raw",enc.encode(key),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  async function digest(str: string) {
    const bytes = await crypto.subtle.sign("HMAC",await hmac,enc.encode(str));
    return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,"0")).join("");
  }
  async function countOutcome(day: string, outcome: string) {
    try { await mailOutcome(env.DB, day, outcome).run(); }
    catch { /* Accounting is best-effort; do not alter delivery, retry, or log. */ }
  }
  async function checkRequest(email: string, ip: string, account?: { tenantId: string; userId: string }):
    Promise<"allowed" | "limited" | "unavailable"> {
    if (!email || email.length>254 || !ip || ip.length>80) return "limited";
    try {
      const t = Math.floor(now()/1000), since=t-3600;
      const rateKey = account ? "account:" + JSON.stringify([account.tenantId, account.userId]) : "recipient:" + email.trim().toLowerCase();
      const [recipient,origin] = await Promise.all([digest(rateKey),digest("origin:"+ip)]);
      const [,res] = await env.DB.batch([
        env.DB.prepare("DELETE FROM transactional_email_attempt WHERE ts<=?").bind(since),
        env.DB.prepare(`INSERT INTO transactional_email_attempt(ts,recipient,origin)
          SELECT ?,?,? WHERE
            (SELECT COUNT(*) FROM transactional_email_attempt WHERE recipient=? AND ts>?)<3 AND
            (SELECT COUNT(*) FROM transactional_email_attempt WHERE origin=? AND ts>?)<15`)
          .bind(t,recipient,origin,recipient,since,origin,since),
      ]);
      return res.meta.changes===1 ? "allowed" : "limited";
    } catch { return "unavailable"; }
  }
  return {
    checkRequest,
    // Keep the boolean privacy-preserving admission contract for other/background mail paths.
    async allowRequest(email: string, ip: string, account?: { tenantId: string; userId: string }) {
      return await checkRequest(email, ip, account) === "allowed";
    },
    async send({to,kind,url,requestId,locale}: MailInput): Promise<"sent"|"suppressed"|"failed"> {
      try {
        if (!address.test(to) || to.length>254 || !/^[a-z0-9_-]{8,128}$/i.test(requestId) ||
            (kind !== "verify" && kind !== "reset" && kind !== "invite")) return "failed";
        const target = new URL(url);
        if (target.protocol!=="https:" || target.username || target.password || /[\s\x00-\x1f\x7f]/u.test(url)) return "failed";
        const t = Math.floor(now()/1000), day=new Date(t*1000).toISOString().slice(0,10), month=day.slice(0,7);
        let headers: { "X-QA-Proof": string } | undefined;
        const proof = env.inviteProof ?? env.pilot;
        if (proof) {
          if (to !== proof.email) return "failed";
          if (env.inviteProof) {
            if (kind !== "invite" || target.origin !== env.inviteProof.origin ||
                target.pathname !== "/api/t/ck/email/action/invite" ||
                !/^(?:\?ui_locales=(?:zh|en))?$/.test(target.search) ||
                !/^#token=[a-f0-9]{32}&user=[a-f0-9-]{36}$/.test(target.hash)) return "failed";
          } else if (!env.pilot || kind !== "verify" || !url.startsWith(env.pilot.verifyPrefix)
            || !/^[A-Za-z0-9_-]{43}$/u.test(url.slice(env.pilot.verifyPrefix.length))) return "failed";
          // Dedicated inbox proof, not the provider credential or a caller-supplied header.
          const signingKey = await crypto.subtle.importKey("raw", enc.encode(proof.proofKey),
            { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
          const data = enc.encode(JSON.stringify([env.inviteProof ? "invite-v1" : "verify-v1", t, to, url]));
          const mac = await crypto.subtle.sign("HMAC", signingKey, data);
          headers = { "X-QA-Proof": t + "." + Array.from(new Uint8Array(mac), b => b.toString(16).padStart(2,"0")).join("") };
        }
        // Serialize suppression and budget admission. A missing/changed key after enrollment
        // blocks all admissions rather than silently creating an empty address namespace.
        const salt = env.EMAIL_SUPPRESSION_KEY;
        const recipient = salt ? await mailMac(salt, "recipient:" + to.trim().toLowerCase()) : "";
        const fingerprint = salt ? await mailMac(salt, "key-check") : "";
        const [, blocked,res] = await env.DB.batch([
          env.DB.prepare("INSERT OR IGNORE INTO mail_guard(id,fingerprint) SELECT 1,? WHERE ?<>''")
            .bind(fingerprint,fingerprint),
          env.DB.prepare("UPDATE mail_suppression SET skips=skips+1 WHERE recipient=?").bind(recipient),
          env.DB.prepare(`UPDATE transactional_email_budget SET
          daily=CASE WHEN day=? THEN daily+1 ELSE 1 END,
          monthly=CASE WHEN month=? THEN monthly+1 ELSE 1 END,day=?,month=?
          WHERE id=1 AND blocked_until<=? AND (day<>? OR daily<90) AND (month<>? OR monthly<2700)
          AND NOT EXISTS(SELECT 1 FROM mail_guard WHERE fingerprint<>?)
          AND NOT EXISTS(SELECT 1 FROM mail_suppression WHERE recipient=?)`)
          .bind(day,month,day,month,t,day,month,fingerprint,recipient)
        ]);
        if (blocked.meta.changes===1) await countOutcome(day,"suppressed");
        if (res.meta.changes!==1) return "suppressed";
        const { sender, ...content } = accountMailCopy(kind, url, locale);
        const payload: Record<string, unknown> = {
          from: `${sender} <${from}>`, to: [to], headers, ...content,
        };
        if (env.EMAIL_WEBHOOK_ENABLED === "true" && salt) {
          const ref = await mailMac(salt, "ref:" + requestId);
          payload.tags = [{ name: "auth_ref", value: ref }, { name: "auth_day", value: day },
            { name: "auth_mac", value: await mailMac(salt, ref + ":" + recipient + ":" + day) }];
        }
        const signal = AbortSignal.timeout(8000);
        let response: Response;
        try {
          response = await fetcher("https://api.resend.com/emails", {
            method:"POST", redirect:"manual", signal,
            headers: {Authorization:"Bearer "+key,"Content-Type":"application/json","Idempotency-Key":requestId},
            body:JSON.stringify(payload),
          });
        } catch (err) {
          await countOutcome(day,signal.aborted || (err instanceof Error && err.name==="TimeoutError") ? "timeout" : "network_error");
          return "failed";
        }
        // Neither successful nor failed vendor bodies are inspected, persisted or logged.
        const status=response.status;
        const outcome = classifyMailResponse(response);
        try {
          if(status===429) {
            const header=response.headers.get("Retry-After") ?? "";
            const seconds=/^\d+$/.test(header) ? Number(header) : (Date.parse(header)/1000-t);
            const wait=Number.isFinite(seconds)?Math.max(300,Math.ceil(seconds)):300;
            await env.DB.batch([
              env.DB.prepare("UPDATE transactional_email_budget SET blocked_until=max(blocked_until,?) WHERE id=1")
                .bind(Math.min(253402300799,t+wait)),
              env.DB.prepare("INSERT OR IGNORE INTO transactional_email_alert(category,bucket) VALUES('provider_throttle',?)").bind(day),
            ]);
            return "suppressed";
          }
          return response.ok?"sent":"failed";
        } finally {
          await countOutcome(day,outcome);
        }
      } catch { return "failed"; }
    },
  };
}

export function classifyMailResponse({ok,status}: Response) {
  return ok ? "accepted_2xx" :
    Number.isInteger(status) && status>=300 && status<=599 ? `http_${status}` : "unexpected_http";
}

export function mailOutcome(db: D1Database, day: string, outcome: string) {
  return db.prepare(`INSERT INTO transactional_email_outcome(day,outcome,count) VALUES(?,?,1)
    ON CONFLICT(day,outcome) DO UPDATE SET count=count+1`).bind(day,outcome);
}
