import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createTransactionalMailTransport } from "../../src/domain/transactional-email/transport";
import { drainMailAlerts } from "../../src/domain/transactional-email/company-alert";

const mail = { to: "recipient@example.test", url: "https://example.test/#fixture-link",
  kind: "verify" as const, requestId: "fixture-request" };
const sensitive = /recipient@example|fixture-(?:key|request|link|body|error)|example\.test/i;
const databases: DatabaseSync[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const sql of databases.splice(0)) sql.close();
});

function fixture(beforeMigration?: (sql: DatabaseSync) => void) {
  const sql = new DatabaseSync(":memory:");
  databases.push(sql);
  const dir = new URL("../../drizzle/migrations/", import.meta.url);
  const migrate = (name: string) => sql.exec(readFileSync(new URL(name, dir), "utf8"));
  migrate("0022_transactional_email_limits.sql");
  beforeMigration?.(sql);
  migrate("0023_request_metrics_minute.sql");
  migrate("0024_transactional_email_outcomes.sql");

  migrate("0025_delivery.sql");
  function prepare(q: string, values: (string | number)[] = []) {
    return {
      bind: (...args: (string | number)[]) => prepare(q, args),
      run: () => ({ meta: { changes: Number(sql.prepare(q).run(...values).changes) } }),
      first: (key: string) => sql.prepare(q).get(...values)?.[key],
      all: () => ({ results: sql.prepare(q).all(...values) })
    };
  }
  const db = { prepare, batch: (steps: ReturnType<typeof prepare>[]) => {
    sql.exec("BEGIN");
    try {
      const results = steps.map(s => s.run());
      sql.exec("COMMIT");
      return results;
    } catch (error) {
      sql.exec("ROLLBACK");
      throw error;
    }
  }} as unknown as D1Database;
  let t = Date.UTC(2026, 0, 31, 23, 59, 59);
  const provider = vi.fn<typeof fetch>(async () => { throw new Error("fixture-error"); });
  const transport = createTransactionalMailTransport({
    DB: db, RESEND_API_KEY: "fixture-key", EMAIL_FROM: "mail@example.test", EMAIL_FROM_DOMAIN: "example.test"
  }, provider, () => t)!;
  const http = (status: number) => {
    const response = new Response(status === 204 ? null : "fixture-body", { status, headers: {"Retry-After": "600"} });
    provider.mockResolvedValueOnce(response);
    return response;
  };
  const outcomes = () => sql.prepare("SELECT * FROM transactional_email_outcome ORDER BY day,outcome").all();
  const alerts = () => sql.prepare("SELECT * FROM transactional_email_alert ORDER BY bucket,category").all();
  return { sql, db, provider, http, outcomes, alerts, send: () => transport.send(mail),
    now: () => new Date(t), advance: (seconds: number) => { t += seconds * 1000; } };
}

describe("D63 mail outcome accounting (real migrations, simulated provider)", () => {
  it("upgrades populated outbox without losing claims or quota triggers", async () => {
    const f = fixture(sql => sql.exec(`
      INSERT INTO transactional_email_alert VALUES ('day_limit','2026-01-30',1,81),('provider_throttle','2026-01-30',0,152);
      UPDATE transactional_email_budget SET day='2026-01-31',month='2026-01',daily=89,monthly=2699;
    `));
    expect(f.alerts()).toEqual([
      { category: "day_limit", bucket: "2026-01-30", delivered: 1, next_attempt_at: 81 },
      { category: "provider_throttle", bucket: "2026-01-30", delivered: 0, next_attempt_at: 152 }
    ]);
    f.http(200);
    expect(await f.send()).toBe("sent");
    expect(await f.send()).toBe("suppressed");
    expect(f.alerts().filter(row => row.bucket !== "2026-01-30").map(row => row.category).sort()).toEqual(["day_limit", "month_limit"]);
    expect(f.outcomes()).toEqual([{ day: "2026-01-31", outcome: "accepted_2xx", count: 1 }]);
    expect(f.provider).toHaveBeenCalledTimes(1);
  });

  it("records only bounded status classes, never vendor bodies, user data or exception text", async () => {
    const f = fixture();
    const logs = (["log", "warn", "error", "info", "debug"] as const)
      .map(method => vi.spyOn(console, method).mockImplementation(() => {}));
    for (const status of [200, 202, 204, 302, 400, 422, 500, 503]) {
      const response = f.http(status);
      expect(await f.send()).toBe(status < 300 ? "sent" : "failed");
      expect(response.bodyUsed).toBe(false);
    }
    f.provider.mockRejectedValueOnce(new DOMException("fixture-error", "TimeoutError"));
    expect(await f.send()).toBe("failed");
    expect(await f.send()).toBe("failed");
    expect(f.outcomes()).toEqual(Object.entries({
      accepted_2xx: 3, http_302: 1, http_400: 1, http_422: 1, http_500: 1, http_503: 1,
      network_error: 1, timeout: 1
    }).map(([outcome, count]) => ({day: "2026-01-31", outcome, count})));
    expect(f.alerts()).toEqual([]);
    expect(f.provider).toHaveBeenCalledTimes(10);
    expect(f.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(10);
    expect(logs.flatMap(spy => spy.mock.calls).flat().map(String).join(" ")).not.toMatch(sensitive);
  });

  it("shares a daily 401/403 incident, preserves both counts, and drains once per UTC day", async () => {
    const f = fixture();
    const rpc = vi.fn<typeof fetch>(async (_url, init) => {
      const { method } = JSON.parse(String(init?.body));
      return Response.json({result: method === "signin" ? "session" : [{status:"OK"}]});
    });
    const flush = () => drainMailAlerts(f.db, {
      url: new URL("https://alerts.invalid/rpc"), ns: "test", db: "test", access: "writer",
      source: "source", key: "synthetic"
    }, rpc, f.now);
    for (const status of [401, 403, 401]) {
      f.http(status);
      expect(await f.send()).toBe("failed");
      await flush();
    }
    expect(f.alerts()).toHaveLength(1);
    expect(rpc).toHaveBeenCalledTimes(2);
    f.advance(1);
    f.http(403);
    expect(await f.send()).toBe("failed");
    await flush();
    expect(f.outcomes()).toEqual([
      {day:"2026-01-31", outcome:"http_401", count:2},
      {day:"2026-01-31", outcome:"http_403", count:1},
      {day:"2026-02-01", outcome:"http_403", count:1}
    ]);
    expect(f.alerts().map(({ category, bucket, delivered }) => ({ category, bucket, delivered }))).toEqual([
      {category:"provider_auth", bucket:"2026-01-31", delivered:1},
      {category:"provider_auth", bucket:"2026-02-01", delivered:1}
    ]);
    const reports = rpc.mock.calls.map(([, init]) => JSON.parse(String(init?.body)))
      .filter(({method}) => method === "query").map(({params}) => params[1]);
    expect(reports.map(r => r.key)).toEqual(["transactional-email:provider_auth:2026-01-31",
      "transactional-email:provider_auth:2026-02-01"]);
    expect(JSON.stringify([reports, f.alerts(), f.outcomes()])).not.toMatch(sensitive);
  });

  it("counts actual 429 once, not admissions suppressed by its cooldown", async () => {
    const f = fixture();
    f.http(429);
    expect(await f.send()).toBe("suppressed");
    f.advance(599);
    expect(await f.send()).toBe("suppressed");
    expect(f.provider).toHaveBeenCalledTimes(1);
    expect(f.outcomes()).toEqual([{day:"2026-01-31", outcome:"http_429", count:1}]);
    expect(f.alerts().map(r => r.category)).toEqual(["provider_throttle"]);
    f.advance(1);
    f.http(202);
    expect(await f.send()).toBe("sent");
  });

  it("a broken counter cannot undo provider acceptance, retry delivery or disable 429 cooldown", async () => {
    const f = fixture();
    f.sql.exec("DROP TABLE transactional_email_outcome");
    f.http(202);
    expect(await f.send()).toBe("sent");
    f.http(503);
    expect(await f.send()).toBe("failed");
    f.http(429);
    expect(await f.send()).toBe("suppressed");
    f.advance(599);
    expect(await f.send()).toBe("suppressed");
    expect(f.alerts().map(r => r.category)).toEqual(["provider_throttle"]);
    expect(f.provider).toHaveBeenCalledTimes(3);
    expect(f.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(3);
  });
});

import { runMailSmoke } from "../../src/domain/transactional-email/smoke";
import { mailFixture } from "./mail-policy-fixture";

it.each([true,false])("D63 drill isolates production and never repeats a lost ACK (ack=%s)", async ack => {
  const prod = fixture(), trial = fixture();
  const start = "2026-01-31T10:00:00Z";
  const env = { ...mailFixture, DB: prod.db, EMAIL_SMOKE_DB: trial.db,
    EMAIL_MODE:"off", EMAIL_SMOKE_START:start, EMAIL_SMOKE_PHASE:"first" };
  Object.defineProperty(env,"RESEND_API_KEY",{get(){ throw Error("unexpected secret access"); }});
  const rpc = vi.fn<typeof fetch>(async (_,init) => {
    const method = JSON.parse(String(init?.body)).method;
    if (method === "signin") return Response.json({result:"fixture"});
    if (!ack) throw Error("lost");
    return Response.json({result:[{status:"OK"}]});
  });
  const run = (patch = {}) => runMailSmoke(Object.assign(Object.create(env),patch),
    () => new Date(start),rpc);
  await expect(run()).rejects.toThrow("mail_drill_failed"); // no marker
  trial.sql.exec(`CREATE TABLE mail_drill(id INTEGER PRIMARY KEY,start TEXT,step INTEGER);
    INSERT INTO mail_drill VALUES(1,'${start}',0)`);
  for (const patch of [{EMAIL_SMOKE_PHASE:undefined},{EMAIL_MODE:"live"},{EMAIL_MODE:"qa"},
    {EMAIL_SMOKE_START:"2026-01-30T10:00:00Z"},{EMAIL_SMOKE_START:"2026-01-31T09:00:00Z"},
    {EMAIL_SMOKE_DB:undefined},{DB:{...trial.db}},{EMAIL_SMOKE_PHASE:"repeat"}]) await run(patch);
  expect(trial.outcomes()).toEqual([]);
  expect(rpc).not.toHaveBeenCalled();
  await Promise.all([run(),run()]);
  await run({EMAIL_SMOKE_PHASE:"repeat"});
  await run({EMAIL_SMOKE_PHASE:"repeat"});
  expect(trial.outcomes().map(x=>[x.outcome,x.count])).toEqual(ack?
    [["http_401",2],["http_403",1]]:[["http_401",1]]);
  expect(trial.alerts()).toMatchObject([{category:"provider_auth",delivered:Number(ack)}]);
  expect(rpc.mock.calls.map(([url])=>String(url))).toEqual(Array(2).fill(mailFixture.EMAIL_ALERT_URL));
  expect(JSON.parse(String(rpc.mock.calls[1]![1]?.body)).params[1]).toMatchObject({
    key:"transactional-email:smoke:provider_auth:2026-01-31",title:expect.stringMatching(/^【演练】/)
  });
  expect(prod.outcomes()).toEqual([]);
  expect(prod.alerts()).toEqual([]);
  for (const f of [trial,prod]) expect(f.sql.prepare("SELECT daily,monthly FROM transactional_email_budget").get())
    .toEqual({daily:0,monthly:0});
});

it("does not fall through to maintenance when the drill is disarmed", async () => {
  const { default: worker } = await import("../../src/index");
  await worker.scheduled({cron:"*/5 * * * *"}, {}, {});
});

import { createHmac } from "node:crypto";
import { receiveDelivery } from "../../src/domain/transactional-email/delivery";

async function deliveryFixture() {
  const f = fixture();
  const raw = Buffer.alloc(32,1);
  const config = {...mailFixture, EMAIL_WEBHOOK_ENABLED:"true", EMAIL_SUPPRESSION_KEY:"aa".repeat(32),
    RESEND_WEBHOOK_SECRET:"whsec_"+raw.toString("base64")};
  const sender = (override = {}) => createTransactionalMailTransport({...config, DB:f.db,...override},
    f.provider,()=>f.now().getTime());
  f.http(200);
  expect(await sender()!.send(mail)).toBe("sent");
  const payload = JSON.parse(f.provider.mock.calls[0]![1]!.body as string);
  const tags = Object.fromEntries(payload.tags.map((t:{name:string;value:string})=>[t.name,t.value]));
  const ctx = { waitUntil: (p:Promise<void>)=>void p } as ExecutionContext;
  vi.stubGlobal("fetch",vi.fn(async()=>new Response(null,{status:503})));
  async function post(type:string, data={}, id=crypto.randomUUID() as string, override={}, drift=0, suffix="") {
    const body = JSON.stringify({type,data:{tags,to:payload.to,from:payload.from,subject:"fixture-body",...data}});
    const now = f.now().getTime()/1000;
    const sig = createHmac("sha256",raw).update(id+"."+(now+drift)+"."+body).digest("base64");
    const req = new Request("https://example.test/api/webhooks/resend",{method:"POST",body:body+suffix,
      headers:{"svix-id":id,"svix-timestamp":String(now+drift),"svix-signature":"v1,bad v1,"+sig}});
    return (await receiveDelivery(req,{...config,...override},f.db,ctx,now)).status;
  }
  return {...f,post,sender};
}
describe("authenticated delivery events",()=>{
  afterEach(()=>vi.unstubAllGlobals());
  it("rejects missing config, stale, tampered and incorrectly attributed events",async()=>{
    const f=await deliveryFixture(), t="email.complained";
    expect(await f.post(t,{},undefined,{EMAIL_WEBHOOK_ENABLED:undefined})).toBe(404);
    expect(await f.post(t,{},undefined,{RESEND_WEBHOOK_SECRET:undefined})).toBe(503);
    expect(f.sender({RESEND_WEBHOOK_SECRET:undefined})).toBeNull();
    expect(await f.post(t,{},undefined,{},-301)).toBe(401);
    expect(await f.post(t,{},undefined,{},0," ")).toBe(401);
    expect(await f.post(t,{to:["other@example.test"]})).toBe(400);
    expect(await f.post(t,{from:"other@example.test"})).toBe(400);
    expect(await f.post(t,{tags:{}})).toBe(200);
    expect(f.sql.prepare("SELECT * FROM mail_delivery").all()).toEqual([]);
  });
  it("deduplicates retries and out-of-order events; suppression survives intake shutdown and key loss", async()=>{
    const f=await deliveryFixture();
    f.advance(3600);
    for(const type of ["delivery_delayed","complained","delivered"]) {
      for(const id of ["a"+type,"a"+type,"b"+type])
        expect(await f.post("email."+type,{},id)).toBe(200);
    }
    const off={EMAIL_WEBHOOK_ENABLED:"false"};
    for(const opts of [off,{...off,EMAIL_SUPPRESSION_KEY:undefined},{...off,EMAIL_SUPPRESSION_KEY:"bb".repeat(32)}])
      expect(await f.sender(opts)!.send({...mail,to:mail.to.toUpperCase()})).toBe("suppressed");
    expect(f.provider).toHaveBeenCalledTimes(1);
    expect(f.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(1);
    expect(f.outcomes().map(x=>[x.day,x.outcome,x.count])).toEqual(
      ["accepted_2xx","complained","delayed","delivered","suppressed"].map(k=>[k==="suppressed"?"2026-02-01":"2026-01-31",k,1]));
    expect(f.alerts().map(x=>x.category)).toEqual(["complaint_rate"]);
    expect(JSON.stringify(f.sql.prepare("SELECT * FROM mail_delivery").all())).not.toMatch(sensitive);
  });
  it("later permanent bounce upgrades ambiguous feedback on the same send",async()=>{
    const f=await deliveryFixture();
    for (const type of ["Undetermined","Permanent","Permanent"])
      expect(await f.post("email.bounced",{bounce:{type}})).toBe(200);
    expect(f.alerts().map(x=>x.category)).toEqual(["bounce_rate"]);
    expect(await f.sender()!.send(mail)).toBe("suppressed");
    expect(f.provider).toHaveBeenCalledTimes(1);
  });
  it.each([["Permanent","General",1,1],["Permanent","Suppressed",1,0],["Transient","General",0,1]])
    ("bounce %s/%s",async(type,subType,blocked,alerts)=>{
      const f=await deliveryFixture();
      const data={bounce:{type,subType,message:"fixture-body"}};
      expect(await f.post("email.bounced",data)).toBe(200);
      expect(await f.post("email.bounced",data)).toBe(200);
      expect(f.alerts()).toHaveLength(Number(alerts));
      f.http(200);
      expect(await f.sender()!.send(mail)).toBe(blocked?"suppressed":"sent");
    });
});
