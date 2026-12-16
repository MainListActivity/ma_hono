import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../../src/index";
import { resolveMailOptions } from "../../src/app/mail-policy";
import { sha256Base64Url } from "../../src/lib/hash";
import { deliveryPilotLanding, runDeliveryPilot } from "../../src/domain/transactional-email/delivery-pilot";
import { deliveryPilotCron, deliveryPilotUrl, readDeliveryPilot } from "../../src/domain/transactional-email/delivery-pilot-config";
import { mailMac } from "../../src/domain/transactional-email/delivery";
import { mailFixture } from "./mail-policy-fixture";

const start = "2026-12-16T10:00:00Z";
const startMs = Date.parse(start);
const nonce = "f".repeat(32);
// Provider calls are all fetched by the mock below; do not put real pilot addresses in tests.
const recipients = ["fixture_qq@qq.com", "fixture_ms@outlook.com", "fixture_g@gmail.com"];
const settings = { mode: "send-three", start, nonce, recipients };
const databases: DatabaseSync[] = [];
afterEach(() => { for (const sql of databases.splice(0)) sql.close(); });

function database() {
  const sql = new DatabaseSync(":memory:");
  databases.push(sql);
  function statement(query: string, values: (string | number)[] = []) {
    return {
      bind: (...binds: (string | number)[]) => statement(query, binds),
      run: () => ({ meta: { changes: Number(sql.prepare(query).run(...values).changes) } }),
      all: () => ({ results: sql.prepare(query).all(...values) })
    };
  }
  const binding = {
    prepare: statement,
    batch: (steps: ReturnType<typeof statement>[]) => {
      sql.exec("BEGIN");
      try {
        const results = steps.map(step => step.run());
        sql.exec("COMMIT");
        return results;
      } catch (error) { sql.exec("ROLLBACK"); throw error; }
    }
  } as unknown as D1Database;
  return { sql, binding };
}
const migration = (name: string) =>
  readFileSync(new URL("../../drizzle/migrations/" + name, import.meta.url), "utf8");
const schema = readFileSync(new URL("../../scripts/email-delivery-pilot/schema.sql", import.meta.url), "utf8");
async function fixture() {
  const prod = database(), isolated = database();
  prod.sql.exec("CREATE TABLE users (id TEXT PRIMARY KEY, email_verified INTEGER); INSERT INTO users VALUES ('fixture',0)");
  for (const migrationName of [
    "0022_transactional_email_limits.sql", "0023_request_metrics_minute.sql",
    "0024_transactional_email_outcomes.sql", "0025_delivery.sql", "0027_d63_delivery_pilot_once.sql"
  ]) prod.sql.exec(migration(migrationName));
  isolated.sql.exec(schema);
  const digest = await sha256Base64Url(JSON.stringify(["d63-delivery-v1", start, nonce, recipients]));
  isolated.sql.prepare("INSERT INTO email_delivery_pilot_run(id,start,manifest_digest) VALUES(1,?,?)").run(start, digest);
  const env: Record<string, unknown> = {
    ...mailFixture, DB: prod.binding, EMAIL_MODE: "off", EMAIL_FROM_DOMAIN: "notify.maplayer.top",
    EMAIL_FROM: "account-test@notify.maplayer.top",
    EMAIL_DELIVERY_PILOT_DB: isolated.binding, EMAIL_DELIVERY_PILOT: JSON.stringify(settings)
  };
  let t = startMs + 1_000;
  const network = vi.fn<typeof fetch>(async (url, init) => {
    if (url === "https://api.resend.com/emails") return new Response("do not inspect", { status: 200 });
    const { method } = JSON.parse(String(init?.body));
    return Response.json({ result: method === "signin" ? "fixture-rpc-session" : [{ status: "OK" }] });
  });
  const emails = () => network.mock.calls.filter(([url]) => url === "https://api.resend.com/emails");
  const now = () => t;
  const fire = (envs = env) => runDeliveryPilot(envs, now, network);
  const rollups = () => prod.sql.prepare("SELECT outcome,count FROM transactional_email_outcome ORDER BY outcome").all();
  const run = () => isolated.sql.prepare("SELECT state FROM email_delivery_pilot_run").get()?.state;
  const receipt = () =>
    isolated.sql.prepare("SELECT provider,state FROM email_delivery_pilot_receipt ORDER BY rowid").all();
  return { prod, isolated, env, now, move: (ms: number) => { t += ms; }, fire, network, emails, receipt, run, rollups };
}

describe("operator-only D63 delivery pilot", () => {
  it("uses the current sender and multipart verification template, exactly once per approved provider even concurrently", async () => {
    const f = await fixture();
    await Promise.all(Array.from({ length: 5 }, () => f.fire()));
    await f.fire();
    expect(f.run()).toBe("completed");
    expect(f.receipt()).toEqual(["qq", "outlook", "gmail"].map(provider => ({ provider, state: "provider_accepted" })));
    const calls = f.emails().map(([, init]) => ({
      data: JSON.parse(String(init?.body)), requestId: (init?.headers as Record<string, string>)["Idempotency-Key"]
    }));
    expect(calls.map(c => c.data.to)).toEqual(recipients.map(address => [address]));
    expect(new Set(calls.map(c => c.requestId)).size).toBe(3);
    for (const { data } of calls) {
      expect(data.from).toBe("吉吉账户 <account-test@notify.maplayer.top>");
      expect(data.subject).toContain("投递测试");
      expect(data.text).toContain(deliveryPilotUrl.href);
      expect(data.html).toContain(`href="${deliveryPilotUrl.href}"`);
      expect(JSON.stringify(data)).not.toMatch(/#token|X-QA-Proof/i);
    }
    expect(f.rollups()).toEqual([{ outcome: "accepted_2xx", count: 3 }]);
    expect(f.prod.sql.prepare("SELECT daily,monthly FROM transactional_email_budget").get()).toEqual({ daily: 3, monthly: 3 });
    expect(f.prod.sql.prepare("SELECT email_verified FROM users").get()?.email_verified).toBe(0);
    expect(f.prod.sql.prepare("SELECT name FROM sqlite_master WHERE name LIKE 'email_delivery_pilot_%'").all()).toHaveLength(0);
    expect(JSON.stringify(f.receipt())).not.toContain("@");
  });

  it("permanently refuses a new window and replacement pilot D1 after the first claim", async () => {
    const first = await fixture(), second = await fixture();
    await first.fire();
    const newStart = "2026-12-16T10:01:00Z";
    const otherNonce = "b".repeat(32);
    const digest = await sha256Base64Url(JSON.stringify(["d63-delivery-v1", newStart, otherNonce, recipients]));
    second.isolated.sql.prepare("UPDATE email_delivery_pilot_run SET start=?,manifest_digest=? WHERE id=1")
      .run(newStart, digest);
    second.move(60_000);
    await second.fire({
      ...second.env, DB: first.prod.binding,
      EMAIL_DELIVERY_PILOT: JSON.stringify({ ...settings, start: newStart, nonce: otherNonce })
    });
    expect(first.emails()).toHaveLength(3);
    expect(second.network).not.toHaveBeenCalled();
    expect(second.run()).toBe("stopped");
    expect(second.receipt()).toHaveLength(0);
    expect(first.prod.sql.prepare("SELECT count(*) AS n FROM d63_delivery_pilot_once").get()?.n).toBe(1);
  });

  it("uses the hard UTC cutoff even with a new, otherwise-valid window", async () => {
    const f = await fixture();
    const config = (when: string) => ({
      ...f.env, EMAIL_DELIVERY_PILOT: JSON.stringify({ ...settings, start: when })
    });
    const after = "2026-12-17T00:00:00Z";
    const latest = "2026-12-16T23:50:00Z";
    const crosses = "2026-12-16T23:50:01Z";
    expect(readDeliveryPilot(config(after), Date.parse(after)+1)).toBeUndefined();
    expect(readDeliveryPilot(config(crosses), Date.parse(crosses)+1)).toBeUndefined();
    expect(readDeliveryPilot(config(latest), Date.parse(after))).toBeUndefined();
    expect(readDeliveryPilot(config(latest), Date.parse(after)-1)?.endMs).toBe(Date.parse(after));
  });

  it("never reads or writes a user, credential, entitlement, or session", async () => {
    const f = await fixture();
    const statements: string[] = [];
    const primary = {
      ...f.prod.binding,
      prepare(query: string) { statements.push(query); return f.prod.binding.prepare(query); }
    };
    await f.fire({ ...f.env, DB: primary });
    expect(f.emails()).toHaveLength(3);
    expect(statements.some(sql => /\b(?:users|user_password_credentials|account_email_actions|email_verified|authorization_codes|refresh_tokens|sessions|entitlements)\b/i.test(sql))).toBe(false);
    expect(statements.some(sql => /INSERT INTO d63_delivery_pilot_once/.test(sql))).toBe(true);
  });

  it.each([
    { EMAIL_MODE: "live" }, { EMAIL_MODE: "qa" }, { EMAIL_MODE: "verify_only" },
    { EMAIL_MODE: undefined }, { EMAIL_LIVE_STOPPED_AT: start },
    { EMAIL_DELIVERY_PILOT: undefined }, { EMAIL_DELIVERY_PILOT: "{" },
    { EMAIL_DELIVERY_PILOT_DB: undefined }, { RESEND_API_KEY: undefined },
    { EMAIL_FROM_DOMAIN: "elsewhere.test" }, { EMAIL_FROM: "elsewhere@other.test" },
    { EMAIL_WEBHOOK_ENABLED: "true", RESEND_WEBHOOK_SECRET: undefined },
    ...[
      { mode: "unknown" }, { start: "2026-12-16T09:30:00Z" }, { start: "2026-12-16T10:30:00Z" },
      { start: "2026-12-16T10:00:00.000Z" }, { nonce: "bad" }, { extra: true },
      { recipients: [...recipients, "extra@qq.com"] }, { recipients: [recipients[0], recipients[0], recipients[2]] },
      { recipients: [recipients[0], "different@outlook.com", recipients[2]] },
      { recipients: ["wrong@unauthorized.test", recipients[1], recipients[2]] }
    ].map(extra => ({ EMAIL_DELIVERY_PILOT: JSON.stringify({ ...settings, ...extra }) }))
  ])("fails closed on disabled, bad or unapproved pilot/normal policy settings %#", async (extra) => {
    const f = await fixture(), env = { ...f.env, ...extra };
    await f.fire(env);
    expect(f.network).not.toHaveBeenCalled();
    expect(f.run()).toBe("ready");
    expect(f.receipt()).toHaveLength(0);
  });

  it("requires cron, not HTTP; the only anonymous surface is a static GET or HEAD while enabled", async () => {
    const f = await fixture();
    const identicalEnv = { ...f.env, EMAIL_DELIVERY_PILOT: undefined };
    await worker.scheduled({ cron: deliveryPilotCron }, identicalEnv, undefined);
    expect(f.run()).toBe("ready");
    const filteredRequest = new Request(deliveryPilotUrl, {
      method: "POST", headers: { "x-cron-expression": deliveryPilotCron, "cf-worker": "forged" },
      body: JSON.stringify({ recipients, start })
    });
    const noContext = {} as ExecutionContext;
    expect((await worker.fetch(filteredRequest, f.env, noContext)).status).toBe(404);
    const r = deliveryPilotLanding(new Request(deliveryPilotUrl), f.env, f.now());
    expect(r.status).toBe(200);
    expect(r.headers.get("Cache-Control")).toBe("no-store");
    expect(r.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect(r.headers.get("Content-Security-Policy")).toContain("form-action 'none'");
    expect(await r.text()).not.toMatch(/<form|<script|fixture_|#token|<input/);
    for (const request of [
      new Request(deliveryPilotUrl, { method: "POST", body: "{}" }),
      new Request("https://o.maplayer.top" + deliveryPilotUrl.pathname),
      new Request(deliveryPilotUrl.origin + deliveryPilotUrl.pathname + "?token=pollution"),
    ]) expect(deliveryPilotLanding(request, f.env, f.now()).status).toBe(404);
    expect(deliveryPilotLanding(new Request(deliveryPilotUrl), identicalEnv, f.now()).status).toBe(404);
    expect(deliveryPilotLanding(new Request(deliveryPilotUrl), f.env, f.now()+600_000).status).toBe(404);
    expect(f.network).not.toHaveBeenCalled();
    expect(f.receipt()).toHaveLength(0);
  });

  it("does not change default, QA, signed-in or live routes and does not enable another tenant", async () => {
    const f = await fixture();
    for (const EMAIL_MODE of [undefined, "off", "qa", "verify_only", "live", "unknown"]) {
      const common = { ...mailFixture, EMAIL_MODE };
      const baseline = resolveMailOptions(common, f.prod.binding, "example.test");
      const result = resolveMailOptions({ ...common, EMAIL_DELIVERY_PILOT: f.env.EMAIL_DELIVERY_PILOT },
        f.prod.binding, "example.test");
      expect(result?.mode).toBe(baseline?.mode);
      expect(result?.mode === "live" ? [...result.tenants] : undefined)
        .toEqual(baseline?.mode === "live" ? [...baseline.tenants] : undefined);
      if (result?.mode === "live") expect([...result.tenants]).toEqual(["ck"]);
    }
  });

  it("cannot use a second binding to the production database even if a pilot marker was accidentally put there", async () => {
    const f = await fixture();
    f.prod.sql.exec(schema);
    f.prod.sql.prepare("INSERT INTO email_delivery_pilot_run(id,start,manifest_digest) VALUES(1,?,?)")
      .run(start, await sha256Base64Url(JSON.stringify(["d63-delivery-v1", start, nonce, recipients])));
    await f.fire({ ...f.env, EMAIL_DELIVERY_PILOT_DB: { ...f.prod.binding } });
    expect(f.network).not.toHaveBeenCalled();
    expect(f.prod.sql.prepare("SELECT state FROM email_delivery_pilot_run").get()?.state).toBe("ready");
  });

  it.each([401, 429, 503, "network"] as const)("stops at first non-acceptance, never repeats a consumed batch (%s)", async status => {
    const f = await fixture();
    if (status === "network") f.network.mockRejectedValueOnce(new Error("untrusted provider text"));
    else f.network.mockResolvedValueOnce(new Response(null, { status }));
    await f.fire();
    await f.fire();
    expect(f.emails()).toHaveLength(1);
    expect(f.run()).toBe("stopped");
    expect(f.receipt()).toEqual([{ provider: "qq", state: status === 429 ? "blocked_or_throttled" : "failed_or_unknown" }]);
    expect(f.rollups()).toEqual([{ outcome: status === "network" ? "network_error" : "http_" + status, count: 1 }]);
    expect(f.prod.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(1);
  });

  it("retains an ambiguous receipt without sending again if its attempt row cannot be finalized", async () => {
    const f = await fixture();
    f.isolated.sql.exec("CREATE TRIGGER fail_receipt BEFORE UPDATE ON email_delivery_pilot_receipt BEGIN SELECT RAISE(ABORT,'never log this'); END");
    await expect(f.fire()).rejects.toThrow(/^email_delivery_pilot_failed$/);
    await f.fire();
    expect(f.emails()).toHaveLength(1);
    expect(f.run()).toBe("claimed");
    expect(f.receipt()).toEqual([{ provider: "qq", state: "attempting" }]);
  });

  it("does not send when the claim's ACK is lost, even if another tick subsequently runs", async () => {
    const f = await fixture();
    const brokenAck = { prepare: (q: string) => {
      const stmt = f.isolated.binding.prepare(q);
      return { bind: (...args: unknown[]) => ({ run: async () => {
        await stmt.bind(...args).run();
        throw new Error("untrusted D1 failure");
      } }) };
    } };
    await expect(f.fire({ ...f.env, EMAIL_DELIVERY_PILOT_DB: brokenAck })).rejects.toThrow(/^email_delivery_pilot_failed$/);
    expect(f.run()).toBe("claimed");
    await f.fire();
    expect(f.network).not.toHaveBeenCalled();
    expect(f.receipt()).toHaveLength(0);
  });

  it("cannot reattempt after the shared permanent claim was written but its ACK was lost", async () => {
    const first = await fixture(), second = await fixture();
    const brokenPrimary = {
      ...first.prod.binding,
      prepare(query: string) {
        const stmt = first.prod.binding.prepare(query);
        if (!query.includes("INSERT INTO d63_delivery_pilot_once")) return stmt;
        return { bind: (...args: unknown[]) => ({ run: async () => {
          await stmt.bind(...args).run();
          throw new Error("untrusted D1 failure");
        } }) };
      }
    };
    await expect(first.fire({ ...first.env, DB: brokenPrimary })).rejects.toThrow(/^email_delivery_pilot_failed$/);
    // Same production D1, even under a different Worker/pilot D1.
    await second.fire({ ...second.env, DB: first.prod.binding });
    expect(first.network).not.toHaveBeenCalled();
    expect(second.network).not.toHaveBeenCalled();
    expect(first.run()).toBe("claimed");
    expect(second.run()).toBe("stopped");
  });

  it("honors an operator cancellation of a claimed window and does not admit the next address", async () => {
    const f = await fixture();
    f.network.mockImplementationOnce(async () => {
      f.isolated.sql.exec("UPDATE email_delivery_pilot_run SET state='stopped' WHERE id=1 AND state='claimed'");
      return new Response(null, { status: 200 });
    });
    await f.fire();
    await f.fire();
    expect(f.emails()).toHaveLength(1);
    expect(f.receipt()).toEqual([{ provider: "qq", state: "provider_accepted" }]);
    expect(f.run()).toBe("stopped");
  });

  it("rechecks the real window before each recipient", async () => {
    const f = await fixture();
    f.network.mockImplementationOnce(async () => {
      f.move(600_000);
      return new Response(null, { status: 200 });
    });
    await f.fire();
    expect(f.emails()).toHaveLength(1);
    expect(f.run()).toBe("stopped");
  });

  it.each(["daily", "monthly", "cooldown", "suppression"] as const)("shares the real caps and suppression (%s)", async guard => {
    const f = await fixture();
    if (guard === "suppression") {
      const key = "a".repeat(64);
      f.env.EMAIL_SUPPRESSION_KEY = key;
      f.prod.sql.prepare("INSERT INTO mail_suppression(recipient,reason,day) VALUES (?, 'hard_bounce',?)")
        .run(await mailMac(key, "recipient:" + recipients[0]), "2026-12-15");
    } else {
      f.prod.sql.prepare("UPDATE transactional_email_budget SET day='2026-12-16',month='2026-12',daily=?,monthly=?,blocked_until=?")
        .run(guard === "daily" ? 90 : 0, guard === "monthly" ? 2700 : 0,
          guard === "cooldown" ? Math.floor(f.now()/1_000)+300 : 0);
    }
    await f.fire();
    await f.fire();
    expect(f.run()).toBe("stopped");
    expect(f.emails()).toHaveLength(0);
    expect(f.receipt()).toEqual([{ provider: "qq", state: "blocked_or_throttled" }]);
  });
});
