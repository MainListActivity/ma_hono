import { mailFixture as env } from "./mail-policy-fixture";
import { createHmac } from "node:crypto";
import { drizzle } from "drizzle-orm/d1";
import { readdir, readFile } from "node:fs/promises";
import { Hono } from "hono";
import { expect, it, vi } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { D1UserRepository } from "../../src/adapters/db/drizzle/runtime";
import { resolveMailOptions, unavailableMailSetupTenants } from "../../src/app/mail-policy";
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

it("missing configuration is temporary only for a tenant explicitly intended to be open", async () => {
  for (const input of [{}, {EMAIL_MODE:"off"}, {EMAIL_MODE:"live", EMAIL_LIVE_TENANTS:""}]) {
    expect(unavailableMailSetupTenants(input)).toBeUndefined();
  }
  const warn = vi.spyOn(console,"warn").mockImplementation(() => undefined);
  try {
    const app = new Hono();
    const configured = { EMAIL_MODE: "live", EMAIL_LIVE_TENANTS: "ck" };
    expect(resolveMailOptions(configured, {} as D1Database, root)).toBeUndefined();
    const tenantLookup = vi.fn(async () => null);
    const sessionLookup = vi.fn(async () => null);
    mountTransactionalEmailRoutes(app, undefined, host, new MemoryUserRepository(), tenantLookup, sessionLookup,
      unavailableMailSetupTenants(configured));
    const opted = await app.request(origin + "/t/ck/email/verification/resend");
    const other = await app.request(origin + "/t/other/email/verification/resend");
    expect(opted.status).toBe(503);
    expect(await opted.json()).toEqual({error:"temporarily_unavailable"});
    expect(other.status).toBe(403);
    expect(await other.json()).toEqual({error:"email_service_unavailable"});
    expect(tenantLookup).not.toHaveBeenCalled();
    expect(sessionLookup).not.toHaveBeenCalled();
    expect(warn).toHaveBeenCalledWith("[idp-auth-availability]", {
      operation: "verification_resend", stage: "initialize_mail", reason: "configuration_unavailable"
    });
  } finally { warn.mockRestore(); }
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
  expect((await app.request(origin + "/t/ck/email/password/request", { method: "POST" })).status).toBe(404);
  const unavailable = await app.request(origin + "/t/ck/email/verification/resend");
  expect(unavailable.status).toBe(403);
  expect(await unavailable.json()).toEqual({ error: "email_service_unavailable" });
});

it.each(["zh", "en"] as const)("real D1: QA %s issues only for a pinned active subject and verifies once; signs the direct link", async locale => {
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
    mountTransactionalEmailRoutes(app, options, host, new D1UserRepository(drizzle(db)),
      async slug => slug === tenant.slug ? tenant : null, () => session);
    const post = (path: string, data: object, slug = "ck") => app.request(origin + "/t/" + slug + "/email/" + path, {
      method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(data)
    });
    const resend = (data = {}) => post("verification/resend?ui_locales=" + locale, data);
    for (const forbidden of [null, { tenantId: "other", userId }]) {
      session = forbidden;
      expect((await resend()).status).toBe(401);
    }
    const otherUserId = crypto.randomUUID();
    await db.prepare(`INSERT INTO users(id,tenant_id,email,email_verified,display_name,status,created_at,updated_at,kind)
      VALUES(?,?,?,0,'Not pilot','active','0','0','human')`).bind(otherUserId, tenantId, "outside@example.test").run();
    session = { tenantId, userId: otherUserId };
    expect((await resend()).status).toBe(403);
    session = { tenantId, userId };
    for (const address of ["other@example.test", email.toUpperCase(), email + " ", "d63-verify+more@qa.example.test"]) {
      expect((await resend({ email: address })).status).toBe(400);
    }
    expect((await post("verification/resend", {}, "other")).status).toBe(403);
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
    expect(body.from).toBe(locale === "zh" ? "吉吉账户 <mail@example.test>" : "Jiji Accounts <mail@example.test>");
    expect(body.subject).toBe(locale === "zh" ? "验证你的吉吉账户邮箱" : "Verify your Jiji email address");
    expect(body.html).toContain(locale === "zh" ? ">验证邮箱</a>" : ">Verify email</a>");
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
    expect(await db.prepare("SELECT email_verified FROM users WHERE email='other@example.test'").first("email_verified")).toBe(0);
  } finally { await platform.dispose(); }
}, 60_000);

it("real D1: live resends bind recipient to the session and enforce account and IP limits", async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  const db = platform.env.DB;
  try {
    for (const name of (await readdir("drizzle/migrations")).filter(n => n.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(s => db.prepare(s)));
    }
    const app = new Hono();
    const off = new Hono();
    const users = new D1UserRepository(drizzle(db));
    const fetcher = vi.fn<typeof fetch>(async () => new Response(null, { status: 200 }));
    const options = resolveMailOptions({ ...env, EMAIL_MODE: "live" }, db, root, undefined, fetcher, now);
    const findTenant = async () => tenant;
    await db.prepare("INSERT INTO tenants VALUES (?,?,?,'active','0','0')").bind(tenant.id, tenant.slug, "Fixture").run();
    let session: { tenantId: string; userId: string } | null = null;
    mountTransactionalEmailRoutes(app, options, host, users, findTenant, () => session);
    mountTransactionalEmailRoutes(off, undefined, host, users, findTenant, () => session);
    const url = origin + "/t/ck/email/verification/resend";
    const post = (data: object, ip = "192.0.2.1", caller = origin, target = app) => target.request(url, {
      method: "POST", headers: { Origin: caller, "Content-Type": "application/json", "CF-Connecting-IP": ip },
      body: JSON.stringify(data)
    });
    expect(await (await off.request(url)).json()).toEqual({ error: "email_service_unavailable" });
    expect((await post({}, undefined, undefined, off)).status).toBe(403);
    expect((await app.request(url)).status).toBe(401);
    expect((await post({})).status).toBe(401);
    expect((await post({}, undefined, "https://other.example.test")).status).toBe(400);
    const account = async (index: number) => {
      const userId = "user-" + index;
      await db.batch([
        db.prepare(`INSERT INTO users(id,tenant_id,email,email_verified,display_name,status,created_at,updated_at,kind)
          VALUES(?,?,?,0,'Fixture','active','0','0','human')`).bind(userId, tenant.id, userId + "@example.test"),
        db.prepare(`INSERT INTO user_password_credentials(id,tenant_id,user_id,password_hash,created_at,updated_at)
          VALUES(?,?,?,'fixture','0','0')`).bind("password-" + index, tenant.id, userId)
      ]);
      return { tenantId: tenant.id, userId };
    };
    session = await account(0);
    expect((await app.request(url)).status).toBe(200);
    expect((await post({ email: "other@example.test" })).status).toBe(400);
    expect(fetcher).not.toHaveBeenCalled();
    for (let index = 0; index < 3; index++) expect((await post({})).status).toBe(202);
    expect(JSON.parse(String(fetcher.mock.calls[0]![1]?.body)).to).toEqual(["user-0@example.test"]);
    await db.prepare("UPDATE users SET email='updated@example.test' WHERE id='user-0'").run();
    expect((await post({}, "192.0.2.2")).status).toBe(429);
    expect(fetcher).toHaveBeenCalledTimes(3);
    for (let index = 1; index <= 12; index++) {
      session = await account(index);
      expect((await post({})).status).toBe(202);
    }
    session = await account(13);
    expect((await post({})).status).toBe(429);
    expect(fetcher).toHaveBeenCalledTimes(15);
    expect((await post({}, "192.0.2.2")).status).toBe(202);
    const priorProviderCalls = fetcher.mock.calls.length;
    const priorAlerts = await db.prepare("SELECT COUNT(*) AS n FROM transactional_email_alert").first("n");
    // Isolated D1 only: remove the rate-attempt store, not a user, to model an unavailable dependency.
    await db.prepare("DROP TABLE transactional_email_attempt").run();
    const temporary = await post({}, "192.0.2.3");
    expect(temporary.status).toBe(503);
    expect(await temporary.json()).toEqual({ error: "temporarily_unavailable" });
    expect(fetcher).toHaveBeenCalledTimes(priorProviderCalls);
    expect(await db.prepare("SELECT COUNT(*) AS n FROM transactional_email_alert").first("n")).toBe(priorAlerts);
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

it("restricts invite_qa to the exact private mailbox and ck", async () => {
  const options = (patch: Record<string, unknown>) => resolveMailOptions(
    { ...env, EMAIL_MODE:"invite_qa", ...patch }, {} as D1Database, root, undefined, fetch, now
  );
  expect(options({EMAIL_MODE:"invite_only"})?.mode).toBe("invite_only");
  for (const patch of [{EMAIL_QA_PROOF_KEY:""},{EMAIL_QA_RECIPIENT:"elsewhere@example.test"},{EMAIL_LIVE_TENANTS:"ck,other"}])
    expect(options(patch)).toBeUndefined();
  const qa = options({});
  if (qa?.mode !== "invite_only") throw new Error("expected invite only");
  expect(await qa.transport.send({kind:"invite",to:"other@example.test",requestId:"test-request",url:origin+"/api/t/ck/email/action/invite#token="+"a".repeat(32)+"&user="+crypto.randomUUID()})).toBe("failed");
});
