import { resolveMailOptions } from "../../src/app/mail-policy";
import { mailFixture } from "./mail-policy-fixture";
import { Hono } from "hono";
import { readFile, readdir } from "node:fs/promises";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { expect, it, vi } from "vitest";
import { deliverAccountEmail, emailActionUrl, mountTransactionalEmailRoutes } from "../../src/app/transactional-email";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { createAccountEmailSignup } from "../../src/domain/messaging/account-email";
import { provisionUser } from "../../src/domain/users/provision-user";
import { readMailAlertConfig, drainMailAlerts } from "../../src/domain/transactional-email/company-alert";

it("resend requires a same-tenant session and rate-limits its own account and IP", async () => {
  const tenant = { id: "tenant", slug: "ck" };
  const account = { tenantId: tenant.id, userId: "user" };
  const email = "owner@example.test";
  const users = new MemoryUserRepository({ users: [{
    id: account.userId, tenantId: account.tenantId, email, emailVerified: false, username: null,
    displayName: "Owner", status: "active", createdAt: "0", updatedAt: "0"
  }] });
  const allowRequest = vi.fn(async () => false);
  const checkRequest = vi.fn(async () => "limited" as const);
  const send = vi.fn(async () => "sent" as const);
  const host = "auth.example.test", origin = "https://" + host;
  const ip = "192.0.2.1";
  const app = new Hono();
  let session: typeof account | null = null;
  mountTransactionalEmailRoutes(app, {
    mode: "live", tenants: new Set([tenant.slug]), db: {} as D1Database, transport: { send, allowRequest, checkRequest }
  }, host, users, async () => tenant, () => session);
  const post = (body: object) => app.request(origin + "/t/ck/email/verification/resend", {
    method: "POST", headers: { Origin: origin, "Content-Type": "application/json", "CF-Connecting-IP": ip },
    body: JSON.stringify(body)
  });
  expect((await post({})).status).toBe(401);
  session = { ...account, tenantId: "other" };
  expect((await post({})).status).toBe(401);
  session = account;
  expect((await post({ email: "different@example.test" })).status).toBe(400);
  expect(checkRequest).not.toHaveBeenCalled();
  const limited = await post({});
  expect(limited.status).toBe(429);
  expect(await limited.json()).toEqual({ error: "rate_limited" });
  expect(checkRequest).toHaveBeenCalledExactlyOnceWith(email, ip, account);
  expect(allowRequest).not.toHaveBeenCalled();
  expect(send).not.toHaveBeenCalled();
});

it("D63 routes stay neutral, bind POST to origin, and GET does not consume", async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  try {
    const db = platform.env.DB;
    for (const name of (await readdir("drizzle/migrations")).filter(n=>n.endsWith(".sql")).sort()) {
      await db.batch(unstable_splitSqlQuery(await readFile("drizzle/migrations/"+name,"utf8")).map(s=>db.prepare(s)));
    }
    const tenant = { id: "t", slug: "ck" };
    await db.prepare("INSERT INTO tenants VALUES (?,?,?,'active','0','0')").bind(tenant.id, tenant.slug, "Fixture").run();
    const app = new Hono();
    const users = new MemoryUserRepository();
    const host = "auth.example.test", origin = "https://"+host;
    const base = origin + "/t/ck/email/";
    const sent: Array<{ url: string; kind: string }> = [];
    const send = vi.fn(async (input: { url: string; kind: string }) => { sent.push(input); return "sent" as const; });
    const allowRequest = vi.fn(async () => true);
    const checkRequest = vi.fn(async () => "allowed" as const);
    const live = resolveMailOptions({ ...mailFixture, EMAIL_MODE: "live" }, db, "example.test");
    if (live?.mode !== "live") throw new Error("expected live");
    mountTransactionalEmailRoutes(app, { ...live, transport: { send, allowRequest, checkRequest } }, host, users,
      async slug => ({ ...tenant, slug }));
    for (const path of ["verification/resend", "password/request", "action/verify", "action/reset", "action/invite"]) {
      const url = origin + "/t/company/email/" + path;
      expect((await app.request(url, { method: "POST", headers: { Origin: origin, "Content-Type": "application/json" },
        body: JSON.stringify({ email: "known@example.test" }) })).status).toBe(path === "verification/resend" ? 403 : 404);
      if (path.startsWith("action/")) expect((await app.request(url)).status).toBe(404);
    }
    expect(allowRequest).not.toHaveBeenCalled();
    expect(send).not.toHaveBeenCalled();
    expect(await createAccountEmailSignup(db, {tenantId: tenant.id, email: "known@example.test"})).toBe(true);
    expect(await createAccountEmailSignup(db, {tenantId: tenant.id, email: "known@example.test"})).toBe(false);
    const post = (route: string, body: unknown, caller = origin) => app.request(base + route, {
      method: "POST", headers: { Origin: caller, "Content-Type": "application/json" }, body: JSON.stringify(body)
    });
    const known = await post("verification/resend", { email: "known@example.test" });
    const unknown = await post("verification/resend", { email: "unknown@example.test" });
    expect([known.status, unknown.status]).toEqual([401,401]);
    expect(await known.text()).toBe(await unknown.text());
    expect(allowRequest).not.toHaveBeenCalled();
    await deliverAccountEmail({ ...live, transport: { send, allowRequest, checkRequest } }, host, tenant, "known@example.test", "verify", true);
    expect(sent).toHaveLength(1);
    const verifyUrl = new URL(sent[0]!.url);
    const token = new URLSearchParams(verifyUrl.hash.slice(1)).get("token")!;
    expect(verifyUrl.search).toBe("");
    const landing = await app.request(base + "action/verify");
    expect(landing.headers.get("referrer-policy")).toBe("no-referrer");
    expect(landing.headers.get("cache-control")).toContain("no-store");
    expect(landing.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(await landing.text()).not.toContain(token);
    expect((await post("action/verify", { token, password: "fixture-only" }, "https://sibling.example.test")).status).toBe(400);
    expect((await post("action/verify", { token, password: "fixture-only" })).status).toBe(200);
    expect((await post("action/verify", { token, password: "fixture-only" })).status).toBe(400);
    expect(await db.prepare("SELECT email_verified FROM users WHERE email='known@example.test'").first("email_verified")).toBe(1);
    const reset = await post("password/request", { email: "known@example.test" });
    expect(reset.status).toBe(202);
    expect(sent.map(x=>x.kind)).toEqual(["verify","reset"]);

    const invite = await provisionUser({ userRepository: users, tenantId: tenant.id,
      email: "invite@example.test", displayName: "Fixture", invitationTtlMs: 30*60*1000 });
    const invitationUrl = new URL(emailActionUrl(host, tenant.slug, "invite", invite.invitationToken, invite.user.id));
    expect(invitationUrl.search).toBe("");
    const payload = { token: invite.invitationToken, user: invite.user.id, email: "invite@example.test", password: "fixture-new" };
    expect((await post("action/invite", {...payload, user: crypto.randomUUID()})).status).toBe(400);
    expect((await post("action/invite", payload)).status).toBe(200);
    expect((await post("action/invite", payload)).status).toBe(400);

    await db.prepare("INSERT INTO transactional_email_alert(category,bucket) VALUES('day_limit','2026-01-02')").run();
    const cfg = readMailAlertConfig({
      EMAIL_ALERT_URL: "https://ops.example.test/rpc", EMAIL_ALERT_NS: "example",
      EMAIL_ALERT_DB: "incidents", EMAIL_ALERT_ACCESS: "write_only",
      EMAIL_ALERT_SOURCE: "example-service", EMAIL_ALERT_KEY: "fixture-only"
    });
    let accepted = false;
    const mock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const method = JSON.parse(String(init?.body)).method;
      return method === "signin" ? Response.json({result:"fixture-signed"})
        : Response.json({result:[{status:accepted ? "OK" : "ERR"}]});
    });
    const now = () => new Date("2026-01-02T00:00:00Z");
    await Promise.all([drainMailAlerts(db, cfg, mock, now), drainMailAlerts(db, cfg, mock, now)]);
    expect(mock).toHaveBeenCalledTimes(2);
    expect(await db.prepare("SELECT delivered FROM transactional_email_alert").first("delivered")).toBe(0);
    accepted = true;
    await drainMailAlerts(db, cfg, mock, () => new Date("2026-01-02T00:05:00Z"));
    expect(await db.prepare("SELECT delivered FROM transactional_email_alert").first("delivered")).toBe(1);
  } finally {
    await platform.dispose();
  }
}, 60000);

it("applies company-alert ACK semantics and ships only bounded category metadata", async () => {
  const env = {
    EMAIL_ALERT_URL: "https://ops.example.test/rpc", EMAIL_ALERT_NS: "example",
    EMAIL_ALERT_DB: "incidents", EMAIL_ALERT_ACCESS: "write_only",
    EMAIL_ALERT_SOURCE: "example-service", EMAIL_ALERT_KEY: "fixture-only"
  };
  const config = readMailAlertConfig(env);
  expect(readMailAlertConfig({ ...env, EMAIL_ALERT_URL: "http://ops.example.test/rpc" })).toBe(null);
  expect(readMailAlertConfig({ ...env, EMAIL_ALERT_KEY: "" })).toBe(null);
  const run = vi.fn(async () => ({}));
  const db = { prepare: () => ({
    all: async () => ({ results: [{ category: "day_limit", bucket: "2026-01-02" }] }),
    bind: () => ({ run, all: async () => ({ results: [{ category: "day_limit", bucket: "2026-01-02" }] }) })
  }) } as unknown as D1Database;
  const calls: unknown[] = [];
  let accepted = false;
  const mock = (async (_url: RequestInfo | URL, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body));
    calls.push(body);
    if (body.method === "signin") return Response.json({ result: "case-fixture" });
    return Response.json({ result: [{ status: accepted ? "OK" : "ERR" }] });
  }) as typeof fetch;
  await drainMailAlerts(db, config, mock);
  expect(run).not.toHaveBeenCalled();
  accepted = true;
  await drainMailAlerts(db, config, mock);
  expect(run).toHaveBeenCalledTimes(1);
  expect(calls[3]).toMatchObject({ params: [expect.any(String), {
    key: "transactional-email:day_limit:2026-01-02", severity: "warning", detail: {}
  }]});
  expect(JSON.stringify(calls[3])).not.toContain("fixture-only");
});
