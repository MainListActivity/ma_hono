import { mailFixture as env } from "./mail-policy-fixture";
import { createHmac } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { Hono } from "hono";
import { expect, it, vi } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { resolveMailOptions } from "../../src/app/mail-policy";
import { mountTransactionalEmailRoutes } from "../../src/app/transactional-email";
import { createAccountEmailSignup, issueAccountEmailAction } from "../../src/domain/messaging/account-email";

const root = "example.test", host = "auth." + root, origin = "https://" + host;
const tenant = { id: "fixture", slug: "ck" };
const email = env.EMAIL_QA_RECIPIENT;
const now = () => Date.parse("2026-01-01T00:30:00Z");

it("requires explicit mode, all alert settings and a single exact QA mailbox and subject", () => {
  const options = (patch: Record<string, unknown>) => resolveMailOptions(
    { ...env, ...patch }, {} as D1Database, root, undefined, fetch, now
  );
  expect(options({})?.mode).toBe("qa");
  expect(options({ EMAIL_LIVE_TENANTS: "" })?.mode).toBe("qa");
  for (const value of ["", " ", "*", "ck,", null]) {
    expect(options({ EMAIL_MODE: "live", EMAIL_LIVE_TENANTS: value })).toBeUndefined();
  }
  const custom = options({ EMAIL_MODE: "live", EMAIL_LIVE_TENANTS: "alpha, beta" });
  expect(custom?.mode === "live" && [...custom.tenants]).toEqual(["alpha", "beta"]);
  for (const key of Object.keys(env)) {
    expect(options({ [key]: undefined })).toBeUndefined();
    expect(options({ [key]: "" })).toBeUndefined();
  }
  for (const mode of ["off", "ON", true, " live", "pilot", "Live", "LIVE"]) {
    expect(options({ EMAIL_MODE: mode })).toBeUndefined();
  }
  for (const value of ["other@qa.example.test", "d63-verify+more@qa.example.test", email + ".invalid"]) {
    expect(options({ EMAIL_QA_RECIPIENT: value })).toBeUndefined();
  }
  expect(options({ EMAIL_QA_USER_ID: "*" })).toBeUndefined();
  expect(options({ EMAIL_QA_PROOF_KEY: "too-short" })).toBeUndefined();
  expect(options({ EMAIL_MODE: "live", EMAIL_QA_PROOF_KEY: undefined })?.mode).toBe("live");
  expect(options({ EMAIL_MODE: "live", EMAIL_ALERT_KEY: "" })).toBeUndefined();
  expect(options({ EMAIL_MODE: "off", EMAIL_LIVE_STOPPED_AT: "2026-01-01T00:00:00Z" })).toBeUndefined();
  expect(options({ EMAIL_MODE: "off", EMAIL_LIVE_STOPPED_AT: "2026-01-01T00:31:00Z" })).toBeUndefined();
});

it("explicit live shutdown leaves only a bounded redemption window, without sending bindings", async () => {
  const options = resolveMailOptions({ EMAIL_MODE: "off", EMAIL_LIVE_STOPPED_AT: "2026-01-01T00:29:59Z" },
    {} as D1Database, root, undefined, fetch, now)!;
  expect(options.mode).toBe("off");
  expect(options).not.toHaveProperty("transport");
  const app = new Hono();
  mountTransactionalEmailRoutes(app, options, host, new MemoryUserRepository(), async () => tenant);
  for (const kind of ["verify", "reset", "invite"]) {
    expect((await app.request(origin + "/t/ck/email/action/" + kind)).status).toBe(200);
  }
  for (const endpoint of ["verification/resend", "password/request"]) {
    expect((await app.request(origin + "/t/ck/email/" + endpoint, { method: "POST" })).status).toBe(404);
  }
});

it("real D1: QA issues only for a pinned active subject and verifies once; signs the direct link", async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  const db = platform.env.DB;
  try {
    for (const name of (await readdir("drizzle/migrations")).filter(n => n.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(s => db.prepare(s)));
    }
    const tenantId = tenant.id, userId = env.EMAIL_QA_USER_ID;
    await db.prepare("INSERT INTO tenants VALUES (?,?,?,'active','0','0')").bind(tenantId, tenant.slug, "Fixture").run();
    await db.prepare(`INSERT INTO users(id,tenant_id,email,email_verified,display_name,status,created_at,updated_at,kind)
      VALUES(?,?,?,0,'QA','active','0','0','human')`).bind(userId, tenantId, email).run();
    await db.prepare(`INSERT INTO user_password_credentials(id,tenant_id,user_id,password_hash,created_at,updated_at)
      VALUES('p',?,?,'fixture','0','0')`).bind(tenantId, userId).run();
    const fetcher = vi.fn<typeof fetch>(async () => new Response(null, { status: 200 }));
    const options = resolveMailOptions(env, db, root, undefined, fetcher, now)!;
    if (options.mode !== "qa") throw new Error("fixture misconfigured");
    const app = new Hono();
    let session: { userId: string; tenantId: string } | null = null;
    mountTransactionalEmailRoutes(app, options, host, new MemoryUserRepository(),
      async slug => slug === tenant.slug ? tenant : null, () => session);
    const post = (path: string, data: object, slug = "ck") => app.request(origin + "/t/" + slug + "/email/" + path, {
      method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(data)
    });
    const resend = (address = email) => post("verification/resend", { email: address });
    for (const forbidden of [null, { tenantId: "other", userId }, { tenantId, userId: "other" }]) {
      session = forbidden;
      expect(await (await resend()).json()).toEqual({ accepted: true });
    }
    session = { tenantId, userId };
    for (const address of ["other@example.test", email.toUpperCase(), email + " ", "d63-verify+more@qa.example.test"]) {
      expect((await resend(address)).status).toBe(202);
    }
    expect((await post("verification/resend", { email }, "other")).status).toBe(404);
    for (const path of ["password/request", "action/reset", "action/invite"]) {
      expect((await post(path, { email })).status).toBe(404);
    }
    expect((await app.request(origin + "/t/other/email/action/verify")).status).toBe(404);
    expect((await app.request(origin + "/t/ck/email/action/verify")).status).toBe(200);
    expect(await db.prepare("SELECT COUNT(*) n FROM transactional_email_attempt").first("n")).toBe(0);
    expect(await db.prepare("SELECT COUNT(*) n FROM account_email_actions").first("n")).toBe(0);
    expect(fetcher).not.toHaveBeenCalled();
    const wrongSubject = { email, userId: crypto.randomUUID() };
    expect(await issueAccountEmailAction(db, { tenantId, email, purpose: "verify", pilot: wrongSubject })).toBeNull();
    expect((await resend()).status).toBe(202);
    expect(fetcher).toHaveBeenCalledTimes(1);
    const body = JSON.parse(String(fetcher.mock.calls[0]![1]?.body));
    expect(body.to).toEqual([email]);
    expect(body.from).toBe("吉吉账户 <mail@example.test>");
    expect(body.subject).toBe("验证你的吉吉账户邮箱");
    expect(body.html).toContain(">验证邮箱</a>");
    expect(body.html).not.toContain("<img");
    expect(JSON.stringify(body)).not.toContain("List-Unsubscribe");
    const url = body.text.split("\n")[2];
    const token = new URLSearchParams(new URL(url).hash.slice(1)).get("token");
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    expect(url).toBe(origin + "/api/t/ck/email/action/verify#token=" + token);
    expect(body.html).toContain(`href="${url}"`);
    const seconds = now() / 1000;
    const proof = createHmac("sha256", env.EMAIL_QA_PROOF_KEY)
      .update(JSON.stringify(["verify-v1", seconds, email, url])).digest("hex");
    expect(body.headers).toEqual({ "X-QA-Proof": seconds + "." + proof });
    expect(JSON.stringify(body)).not.toContain(env.EMAIL_QA_PROOF_KEY);
    for (const patch of [{ kind: "reset" as const }, { to: "other@example.test" }, { url: url + "x" }]) {
      expect(await options.transport.send({ kind: "verify", to: email, url, requestId: "synthetic", ...patch })).toBe("failed");
    }
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(await db.prepare("SELECT daily FROM transactional_email_budget").first("daily")).toBe(1);
    // An outstanding ordinary user's verification capability cannot be consumed by QA mode.
    await createAccountEmailSignup(db, { tenantId, email: "other@example.test" });
    const other = await issueAccountEmailAction(db, { tenantId, email: "other@example.test", purpose: "verify" });
    const verify = (value: unknown) => post("action/verify", { token: value, password: "fixture-password" });
    expect((await verify(other!.token)).status).toBe(400);
    expect((await verify(token)).status).toBe(200);
    expect((await verify(token)).status).toBe(400);
    expect(await db.prepare("SELECT email_verified FROM users WHERE id=?").bind(userId).first("email_verified")).toBe(1);
    expect(await db.prepare("SELECT email_verified FROM users WHERE id<>?").bind(userId).first("email_verified")).toBe(0);
  } finally { await platform.dispose(); }
}, 60_000);

it("local D1: rate is per distinct settled send; duplicate events and real budget guard",async()=>{
  const platform = await getPlatformProxy<{ DB: D1Database }>({persist:false});
  try {
    const db = platform.env.DB;
    for (const name of (await readdir("drizzle/migrations")).filter(n=>/^002[245].*sql$/.test(n)).sort()) {
      const sql = await readFile("drizzle/migrations/"+name,"utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(s=>db.prepare(s)));
    }
    const send = vi.fn(async()=>new Response(null,{status:200}));
    const opts=resolveMailOptions({...env,EMAIL_MODE:"live",EMAIL_WEBHOOK_ENABLED:"true",
      RESEND_WEBHOOK_SECRET:"whsec_"+Buffer.alloc(32,3).toString("base64"),
      EMAIL_SUPPRESSION_KEY:"ab".repeat(32)},db,root,undefined,send,now);
    if(opts?.mode!=="live") throw Error("live fixture");
    const message = {kind:"invite" as const,to:email,url:"https://example.test/action",requestId:"fixture-request"};
    expect(await opts.transport.send(message)).toBe("sent");
    const address = createHmac("sha256","ab".repeat(32)).update("recipient:"+email).digest("hex");
    function event(id:string, ref:string, outcome:string) {
      return db.prepare(`INSERT INTO mail_delivery(event,message,kind,day,outcome,recipient)
        VALUES(?,?,?,'2026-01-01',?,?) ON CONFLICT DO NOTHING`).bind(id,ref,"event",outcome,address);
    }
    await db.batch(Array.from({length:50},(_,i)=>event(String(i),String(i),"delivered")));
    await event("b","b","other_bounce").run();
    const count = ()=>db.prepare("SELECT COUNT(*) AS n FROM transactional_email_alert WHERE category='bounce_rate'").first("n");
    expect(await count()).toBe(0);
    await event("c","b","hard_bounce").run();
    expect(await count()).toBe(0);
    await db.batch([event("d","c","hard_bounce"),event("d","c","hard_bounce")]);
    expect(await count()).toBe(1);
    expect(await opts.transport.send(message)).toBe("suppressed");
    expect(send).toHaveBeenCalledTimes(1);
    expect(await db.prepare("SELECT daily FROM transactional_email_budget").first("daily")).toBe(1);
  } finally { await platform.dispose(); }
}, 60_000);
