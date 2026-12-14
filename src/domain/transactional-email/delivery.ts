import { drainMailAlerts, readMailAlertConfig } from "./company-alert";

export interface DeliverySettings {
  EMAIL_WEBHOOK_ENABLED?: string;
  RESEND_WEBHOOK_SECRET?: string;
  EMAIL_SUPPRESSION_KEY?: string;
}
const hex = /^[0-9a-f]{64}$/;
const encoder = new TextEncoder();
const hmac = { name: "HMAC", hash: "SHA-256" };
function secret(v: unknown) {
  if (typeof v !== "string" || !/^whsec_[A-Za-z0-9+/]{32,128}={0,2}$/.test(v)) return;
  try { return Uint8Array.from(atob(v.slice(6)), c => c.charCodeAt(0)); } catch { return; }
}
export function deliveryReady(env: DeliverySettings) {
  if (env.EMAIL_SUPPRESSION_KEY !== undefined && !hex.test(env.EMAIL_SUPPRESSION_KEY)) return false;
  return env.EMAIL_WEBHOOK_ENABLED === undefined || env.EMAIL_WEBHOOK_ENABLED === "false"
    || (env.EMAIL_WEBHOOK_ENABLED === "true" && !!env.EMAIL_SUPPRESSION_KEY && !!secret(env.RESEND_WEBHOOK_SECRET));
}
export async function mailMac(key: string, value: string) {
  const k = await crypto.subtle.importKey("raw", encoder.encode(key), hmac, false, ["sign"]);
  const bytes = await crypto.subtle.sign("HMAC", k, encoder.encode(value));
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, "0")).join("");
}

// Verify the untouched bytes, not reserialized JSON. Cap chunked requests too.
async function authenticated(req: Request, key: Uint8Array, now: number) {
  const id = req.headers.get("svix-id") ?? "";
  const ts = req.headers.get("svix-timestamp") ?? "";
  const signatures = req.headers.get("svix-signature") ?? "";
  if (!/^[\w-]{1,128}$/.test(id) || !/^\d{10}$/.test(ts) || Math.abs(+ts-now)>300 ||
      signatures.length>512 || !req.body || Number(req.headers.get("content-length"))>65536) return;
  const prefix = encoder.encode(id+"."+ts+".");
  const data = new Uint8Array(prefix.length+65536);
  data.set(prefix);
  let n = prefix.length;
  const reader = req.body.getReader();
  while (true) {
    const chunk = await reader.read();
    if (chunk.done) break;
    if (n+chunk.value.length>data.length) { await reader.cancel(); return; }
    data.set(chunk.value,n);
    n += chunk.value.length;
  }
  const k = await crypto.subtle.importKey("raw",new Uint8Array(key),hmac,false,["verify"]);
  for (const sig of signatures.split(" ")) {
    if (!/^v1,[A-Za-z0-9+/]{43}=$/.test(sig)) continue;
    const mac = Uint8Array.from(atob(sig.slice(3)), c => c.charCodeAt(0));
    if (await crypto.subtle.verify("HMAC", k, mac, data.subarray(0,n))) {
      return { id, raw:new TextDecoder("utf-8",{fatal:true}).decode(data.subarray(prefix.length,n)) };
    }
  }
}

function outcome(type: string, bounce?: {type?: string; subType?: string}) {
  switch (type) {
    case "email.complained": return "complained";
    case "email.delivered": return "delivered";
    case "email.delivery_delayed": return "delayed";
    case "email.bounced":
      if (bounce?.subType === "Suppressed" || bounce?.subType === "OnAccountSuppressionList")
        return "provider_suppressed";
      return bounce?.type === "Permanent" ? "hard_bounce" : "other_bounce";
  }
}

export async function receiveDelivery(req: Request, env: Record<string,unknown>, db: D1Database,
  ctx: ExecutionContext, now = Math.floor(Date.now()/1000)) {
  const reply = (status: number) => new Response(null,{status, headers:{"Cache-Control":"no-store"}});
  if (req.method !== "POST" || env.EMAIL_WEBHOOK_ENABLED !== "true") return reply(404);
  const key = secret(env.RESEND_WEBHOOK_SECRET), salt = env.EMAIL_SUPPRESSION_KEY;
  const alerts = readMailAlertConfig(env);
  if (!key || typeof salt !== "string" || !hex.test(salt) || !alerts ||
      typeof env.EMAIL_FROM !== "string" || !env.EMAIL_FROM) return reply(503);
  try {
    const signed = await authenticated(req,key,now);
    if (!signed) return reply(401);
    let parsed;
    try { parsed = JSON.parse(signed.raw); } catch { return reply(400); }
    if (!parsed || typeof parsed.type !== "string") return reply(400);
    const {type,data} = parsed;
    const result = outcome(type,data?.bounce);
    if (!result) return reply(200);
    // Team-wide webhook: only single-address messages tagged by this transport.
    const ref = data?.tags?.auth_ref;
    if (!ref) return reply(200);
    if (typeof ref !== "string" || !hex.test(ref) || !Array.isArray(data.to) ||
        data.to.length!==1 || typeof data.to[0]!=="string" || data.to[0].length>254 ||
        typeof data.from!=="string" || (data.from.match(/<([^<>]+)>$/)?.[1] ?? data.from)
          .toLowerCase()!==env.EMAIL_FROM.toLowerCase()) return reply(400);
    const recipient = await mailMac(salt,"recipient:"+data.to[0].trim().toLowerCase());
    const day = data.tags.auth_day;
    if (typeof day!=="string" || !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
        data.tags.auth_mac!==await mailMac(salt,ref+":"+recipient+":"+day)) return reply(400);
    if (!Number.isFinite(Date.parse(day)) || new Date(day).toISOString().slice(0,10)!==day || Date.parse(day)>now*1000) return reply(400);
    if (Date.parse(day)<now*1000-90*86400000) return reply(200);
    const fingerprint = await mailMac(salt,"key-check");
    const guard = await db.prepare("SELECT fingerprint FROM mail_guard WHERE id=1").first<string>("fingerprint");
    if (guard!==fingerprint) return reply(503);
    await db.batch([
      db.prepare(`INSERT INTO mail_delivery(event,message,kind,day,outcome,recipient) VALUES(?,?,?,?,?,?)
        ON CONFLICT DO NOTHING`).bind(await mailMac(salt,"event:"+signed.id),ref,type,day,result,recipient),
      db.prepare("DELETE FROM mail_delivery WHERE day < date(?,'unixepoch','-91 days')").bind(now)
    ]);
    ctx.waitUntil(drainMailAlerts(db,alerts));
    return reply(200);
  } catch { return reply(503); }
}
