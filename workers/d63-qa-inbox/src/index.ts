import PostalMime from "postal-mime";

interface Env {
  INBOX_DB: D1Database;
  INBOX_MODE?: string;
  INBOX_RECIPIENT?: string;
  INBOX_AUTH_ORIGIN?: string;
  INBOX_PUBLIC_SPKI?: string;
  INBOX_READ_SHA256?: string;
  EMAIL_QA_PROOF_KEY?: string;
}

const ttl = 1800;
const maxSize = 64 * 1024;
const encoder = new TextEncoder();
const hex = /^[0-9a-f]{64}$/;
const now = () => Math.floor(Date.now() / 1000);
const digest = async (s:string) => Array.from(
  new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(s))),
  b => b.toString(16).padStart(2, "0")
).join("");

async function authorized(request: Request, expected?: string) {
  const token = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get("Authorization") ?? "")?.[1];
  if (!token || !expected || !hex.test(expected)) return false;
  const actual = await digest(token);
  let diff = 0;
  for (let i = 0; i < 64; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

async function settings(env: Env) {
  const { INBOX_DB: db, INBOX_RECIPIENT: to, INBOX_AUTH_ORIGIN: origin,
    INBOX_PUBLIC_SPKI: spki, INBOX_READ_SHA256: readHash, EMAIL_QA_PROOF_KEY: proof } = env;
  if (env.INBOX_MODE !== "qa" || !db || !to || to.length > 254 ||
      !/^[a-z0-9][a-z0-9._-]{0,63}@(?:[a-z0-9-]+\.)+[a-z]{2,63}$/.test(to) ||
      !origin || !/^https:\/\/(?:[a-z0-9-]+\.)+[a-z]{2,63}$/.test(origin) || origin.length > 180 ||
      !spki || !/^[A-Za-z0-9+/]{500,600}={0,2}$/.test(spki) ||
      !readHash || !hex.test(readHash) || !proof || !hex.test(proof)) return null;
  const key = await crypto.subtle.importKey("spki", Uint8Array.from(atob(spki), c => c.charCodeAt(0)),
    { name:"RSA-OAEP", hash:"SHA-256" }, false, ["encrypt"]);
  if ((key.algorithm as RsaHashedKeyAlgorithm).modulusLength !== 3072) return null;
  const scope = await digest(JSON.stringify([origin, to, spki, readHash, await digest(proof)]));
  return { db, to, origin, key, proof, readHash, scope };
}

async function boundedMessage(m: ForwardableEmailMessage) {
  if (!Number.isSafeInteger(m.rawSize) || m.rawSize <= 0 || m.rawSize > maxSize) return null;
  const reader = m.raw.getReader();
  const bytes = new Uint8Array(m.rawSize);
  let n = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      if (n + value.byteLength > bytes.length) {
        await reader.cancel();
        return null;
      }
      bytes.set(value, n);
      n += value.byteLength;
    }
  } finally { reader.releaseLock(); }
  if (n !== m.rawSize) return null;
  return PostalMime.parse(bytes, { maxHeadersSize: 16384, maxNestingDepth: 3,
    maxPartCount: 4, forceRfc822Attachments: true });
}

function htmlDecode(value: string) {
  return value.replace(/&(?:amp|quot|#39);/g, entity =>
    entity === "&amp;" ? "&" : entity === "&quot;" ? '"' : "'");
}

function allowedLink(link: string, prefix: string) {
  if (!link.startsWith(prefix) || link.length > 318) return false;
  const suffix = link.slice(prefix.length);
  return /^verify#token=[\w-]{43}$/.test(suffix) ||
    /^invite(?:\?ui_locales=(?:zh|en))?#token=[a-f0-9]{32}&user=[a-f0-9-]{36}$/.test(suffix);
}

function singleTextVerificationLink(text: string, prefix: string) {
  const lines = text.split(/\r?\n/).map(line => line.trim()).filter(line => line.length > 0);
  const links = lines.filter(line => /https?:/i.test(line));
  if (links.length !== 1 || links.some(line => line !== links[0])) return null;
  const link = links[0];
  return allowedLink(link, prefix) ? link : null;
}

function singleHtmlVerificationLink(html: string, prefix: string) {
  const decoded = htmlDecode(html);
  const hrefs = [...decoded.matchAll(/<a\s[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)]
    .map(match => match[1] ?? match[2] ?? "");
  if (hrefs.length !== 1) return null;
  const link = hrefs[0];
  const urls = decoded.match(/https?:\/\/[^\s"'<>]+/gi) ?? [];
  if (urls.length !== 1 || urls[0] !== link) return null;
  return allowedLink(link, prefix) ? link : null;
}

function acceptedVerificationLink(mail: { text?: string; html?: string }, prefix: string) {
  if (!mail.text) return null;
  const textLink = singleTextVerificationLink(mail.text, prefix);
  if (!textLink) return null;
  if (mail.html === undefined) return textLink;
  const htmlLink = singleHtmlVerificationLink(mail.html, prefix);
  return htmlLink === textLink ? textLink : null;
}

async function accept(m: ForwardableEmailMessage, env: Env) {
  if (m.to !== env.INBOX_RECIPIENT) return false;
  const cfg = await settings(env);
  if (!cfg) return false;
  const mail = await boundedMessage(m);
  if (!mail?.text || mail.attachments.length) return false;
  const prefix = cfg.origin + "/api/t/ck/email/action/";
  const link = acceptedVerificationLink(mail, prefix);
  if (!link) return false;

  // From, Authentication-Results, and the envelope alone are not proof of issuance.
  const proofs = mail.headers.filter(h => h.key === "x-qa-proof");
  const match = proofs.length === 1 && /^(\d{10})\.([0-9a-f]{64})$/.exec(proofs[0].value.trim());
  if (!match) return false;
  const sent = Number(match[1]), received = now();
  const expires = Math.min(sent, received) + ttl;
  if (sent > received + 30 || expires <= received) return false;
  const proofKey = await crypto.subtle.importKey("raw", encoder.encode(cfg.proof),
    { name:"HMAC", hash:"SHA-256" }, false, ["verify"]);
  const sig = Uint8Array.from(match[2].match(/../g)!, pair => parseInt(pair, 16));
  const payload = JSON.stringify([link.startsWith(prefix + "invite") ? "invite-v1" : "verify-v1", sent, cfg.to, link]);
  if (!await crypto.subtle.verify("HMAC", proofKey, sig, encoder.encode(payload))) return false;

  // Only bounded ASCII links are accepted; RSA-3072 OAEP/SHA-256 fits 318.
  const encrypted = await crypto.subtle.encrypt({name:"RSA-OAEP"}, cfg.key, encoder.encode(link));
  const ciphertext = btoa(String.fromCharCode(...new Uint8Array(encrypted)));
  // A late or replayed email cannot replace a newer one or extend its TTL.
  const result = await cfg.db.prepare(`INSERT INTO qa_verification(scope,sent,received,expires,ciphertext)
    VALUES(?,?,?,?,?) ON CONFLICT(scope) DO UPDATE SET sent=excluded.sent,
    received=excluded.received, expires=excluded.expires, ciphertext=excluded.ciphertext
    WHERE excluded.sent > qa_verification.sent`)
    .bind(cfg.scope, sent, received, expires, ciphertext).run();
  return result.success;
}

const reply = (status:number, body:unknown=null) => new Response(body ? JSON.stringify(body) : null, {
  status, headers: { "Content-Type":"application/json", "Cache-Control":"private, no-store",
    "Referrer-Policy":"no-referrer", "X-Content-Type-Options":"nosniff" }
});

export default {
  async email(message: ForwardableEmailMessage, env: Env) {
    try { if (await accept(message, env)) return; }
    catch { /* Do not surface parser, crypto or database exceptions. */ }
    message.setReject("Message not accepted");
  },

  // Private service binding only. Never redirect, follow the link or return plaintext.
  async fetch(request: Request, env: Env) {
    try {
      const url = new URL(request.url);
      if (request.method !== "GET" || url.pathname !== "/v1/latest" || url.search ||
          !await authorized(request, env.INBOX_READ_SHA256)) return reply(404);
      const cfg = await settings(env);
      if (!cfg) return reply(404);
      const row = await cfg.db.prepare(`SELECT sent,received,expires,ciphertext FROM qa_verification
        WHERE scope=? AND expires>?`).bind(cfg.scope, now())
        .first<{sent:number;received:number;expires:number;ciphertext:string}>();
      if (!row || row.expires <= now()) return reply(404);
      return reply(200, {sent: row.sent, received: row.received, expires: row.expires, ciphertext: row.ciphertext});
    } catch { return reply(503); }
  },

  // Purge even while disabled. Expiry is enforced on reads, independently of the cron.
  async scheduled(_controller: ScheduledController, env: Env) {
    try {
      const result = await env.INBOX_DB.prepare("DELETE FROM qa_verification WHERE expires<=?").bind(now()).run();
      if (result.success) return;
    } catch { /* no storage exception details */ }
    throw new Error("inbox_cleanup_failed");
  }
};
