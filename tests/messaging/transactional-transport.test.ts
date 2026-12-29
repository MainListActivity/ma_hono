import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { createTransactionalMailTransport } from "../../src/domain/transactional-email/transport";

function fixture() {
  const sql=new DatabaseSync(":memory:");
  sql.exec(readFileSync(new URL("../../drizzle/migrations/0022_transactional_email_limits.sql",import.meta.url),"utf8"));
  for (const name of ["0024_transactional_email_outcomes", "0025_delivery"])
    sql.exec(readFileSync(new URL("../../drizzle/migrations/"+name+".sql",import.meta.url),"utf8"));
  function stmt(q:string, values: (string|number)[] = []) {
    return { bind: (...args:(string|number)[])=>stmt(q,args),
      run:()=>({meta:{changes:Number(sql.prepare(q).run(...values).changes)}}) };
  }
  const db={prepare:stmt,batch:(statements: ReturnType<typeof stmt>[])=>{
    sql.exec("BEGIN"); try {const results=statements.map(s=>s.run());sql.exec("COMMIT");return results;}
    catch(error){sql.exec("ROLLBACK");throw error;}
  }} as unknown as D1Database;
  const fetcher=vi.fn<typeof fetch>(async ()=>new Response(null,{status:200}));
  let t=Date.UTC(2026,0,1,12);
  const env={DB:db,RESEND_API_KEY:"synthetic-testing-value",EMAIL_FROM_DOMAIN:"example.test",EMAIL_FROM:"mail@example.test"};
  const service=createTransactionalMailTransport(env,fetcher,()=>t)!;
  const mail={to:"a@example.test",kind:"verify" as const,url:"https://example.test/verify#synthetic",requestId:"test-request-id"};
  return {sql,db,fetcher,env,service,mail,advance:(seconds:number)=>{t+=seconds*1000;}};
}
describe("transactional mail transport (SQLite, mock HTTPS)",()=>{
  it("incomplete configuration leaves sending fully disabled",()=>{
    const f=fixture();
    for(const opt of [{RESEND_API_KEY:""},{EMAIL_FROM:"mail@other.test"},{EMAIL_FROM_DOMAIN:""}])
      expect(createTransactionalMailTransport({...f.env,...opt},f.fetcher)).toBeNull();
    expect(f.fetcher).not.toHaveBeenCalled();
  });
  it("atomic UTC daily and monthly caps with point-of-cap, deduplicated alerts",async()=>{
    const f=fixture();
    f.sql.prepare("UPDATE transactional_email_budget SET day=?,month=?,daily=89,monthly=2699").run("2026-01-01","2026-01");
    expect((await Promise.all(Array.from({length:12},()=>f.service.send(f.mail)))).filter(x=>x==="sent")).toHaveLength(1);
    f.advance(86400);
    expect(await f.service.send(f.mail)).toBe("suppressed");
    expect(f.fetcher).toHaveBeenCalledTimes(1);
    expect(f.sql.prepare("SELECT category,bucket,delivered FROM transactional_email_alert ORDER BY category").all()).toEqual([
      {category:"day_limit",bucket:"2026-01-01",delivered:0},{category:"month_limit",bucket:"2026-01",delivered:0}]);
    f.advance(31*86400);
    expect(await f.service.send(f.mail)).toBe("sent");
  });
  it("does not refund unknown outcomes; sends direct multipart verification mail without tracking fields",async()=>{
    const f=fixture();
    f.fetcher.mockRejectedValueOnce(new Error("synthetic sensitive detail"));
    expect(await f.service.send(f.mail)).toBe("failed");
    for(const kind of ["verify","invite","reset"] as const) expect(await f.service.send({...f.mail,kind})).toBe("sent");
    expect(f.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(4);
    const bodies=f.fetcher.mock.calls.map(([,init])=>JSON.parse(String(init?.body)));
    for(const [index,[url,init]] of f.fetcher.mock.calls.entries()){
      expect(url).toBe("https://api.resend.com/emails");
      const body=bodies[index];
      expect(body.from).toBe("吉吉账户 <mail@example.test>");
      expect(body).not.toHaveProperty("headers");
      expect(body).not.toHaveProperty("click_tracking");
      expect(body).not.toHaveProperty("clickTracking");
      expect(body).not.toHaveProperty("tracking");
      expect(JSON.stringify(body)).not.toContain("List-Unsubscribe");
      // Workers 兼容日期 2026-03-21 不支持 redirect:"error"（会同步抛错被吞），manual 同样不跟随跳转
      expect(init?.redirect).toBe("manual");
    }
    const verifyPayload=bodies[1];
    const intro="你刚刚在吉吉请求验证此邮箱。请在 30 分钟内完成验证，链接仅可使用一次。如果不是你发起的请求，可以忽略这封邮件。";
    expect(verifyPayload.subject).toBe("验证你的吉吉账户邮箱");
    expect(verifyPayload.text).toBe(`${intro}\n\n${f.mail.url}\n`);
    expect(verifyPayload.html).toContain(`<a href="${f.mail.url}"`);
    expect(verifyPayload.html).toContain(">验证邮箱</a>");
    expect((verifyPayload.html.match(/https?:\/\//g) ?? [])).toHaveLength(1);
    expect(verifyPayload.html).not.toContain("<img");
    for (const body of bodies.slice(2)) {
      expect(body).not.toHaveProperty("html");
      expect(body.text).toContain("\n\n链接仅可使用一次，请勿转发。如非本人操作，请忽略本邮件。");
    }
  });
  it.each([
    ["zh", "verify", "验证你的吉吉账户邮箱", "30 分钟", "验证邮箱"],
    ["en", "verify", "Verify your Jiji email address", "within 30 minutes", "Verify email"],
    ["zh", "reset", "重设密码", "请打开以下链接以重设你的密码。", ""],
    ["en", "reset", "Reset your Jiji password", "reset your password", ""],
    ["zh", "invite", "接受邀请", "查看并接受邀请", ""],
    ["en", "invite", "Accept your Jiji invitation", "review and accept your invitation", ""]
  ] as const)("localizes %s %s without changing the address or adding links", async (locale, kind, title, body, button) => {
    const f = fixture();
    expect(await f.service.send({ ...f.mail, kind, locale })).toBe("sent");
    const message = JSON.parse(String(f.fetcher.mock.calls[0]![1]?.body));
    expect(message.from).toBe((locale === "en" ? "Jiji Accounts" : "吉吉账户") + " <mail@example.test>");
    expect(message.to).toEqual([f.mail.to]);
    expect(message.subject).toBe(title);
    expect(message.text).toContain(body);
    expect(message.text.match(/https?:\/\/\S+/g)).toEqual([f.mail.url]);
    if (locale === "en") expect(JSON.stringify(message)).not.toMatch(/\p{Script=Han}/u);
    if (kind === "verify") {
      expect(message.html).toContain(`<html lang="${locale === "en" ? "en" : "zh-CN"}">`);
      expect(message.html).toContain(`<title>${title}</title>`);
      expect(message.html).toContain(`>${button}</a>`);
      expect(message.html).toContain(body);
      expect(message.html.match(/https?:\/\/[^"]+/g)).toEqual([f.mail.url]);
    } else {
      expect(message).not.toHaveProperty("html");
      expect(message.text).toContain(locale === "en" ? "Don’t forward it" : "请勿转发");
    }
  });
  it("sends one bilingual invitation when the recipient language is unknown", async () => {
    const f = fixture();
    expect(await f.service.send({ ...f.mail, kind: "invite" })).toBe("sent");
    expect(f.fetcher).toHaveBeenCalledTimes(1);
    const message = JSON.parse(String(f.fetcher.mock.calls[0]![1]?.body));
    expect(message.subject).toBe("接受邀请 / Accept your Jiji invitation");
    expect(message.text).toContain("请打开以下链接查看并接受邀请");
    expect(message.text).toContain("review and accept your invitation");
    expect(message.text.match(/https?:\/\/\S+/g)).toEqual([f.mail.url]);
  });
  it("treats a provider redirect as failed without following it",async()=>{
    const f=fixture();
    f.fetcher.mockResolvedValueOnce(new Response(null,{status:302,headers:{Location:"https://example.invalid/"}}));
    expect(await f.service.send(f.mail)).toBe("failed");
    expect(f.fetcher).toHaveBeenCalledTimes(1);
  });
  it("suppresses 429 retries across instances, honoring Retry-After",async()=>{
    const f=fixture();
    f.fetcher.mockResolvedValueOnce(new Response(null,{status:429,headers:{"Retry-After":"600"}}));
    expect(await f.service.send(f.mail)).toBe("suppressed"); f.advance(599);
    expect(await f.service.send(f.mail)).toBe("suppressed");expect(f.fetcher).toHaveBeenCalledTimes(1);
    expect(f.sql.prepare("SELECT category FROM transactional_email_alert").get()?.category).toBe("provider_throttle");
    f.advance(1);expect(await f.service.send(f.mail)).toBe("sent");
  });
  it("rolling email and IP limits; no plaintext identities in limiter",async()=>{
    const f=fixture();
    for(let i=0;i<3;i++)expect(await f.service.allowRequest("a@example.test","192.0.2.1")).toBe(true);
    expect(await f.service.allowRequest("A@example.test","192.0.2.2")).toBe(false);
    for(let i=0;i<12;i++) expect(await f.service.allowRequest(i+"@example.test","192.0.2.1")).toBe(true);
    expect(await f.service.allowRequest("unknown@example.test","192.0.2.1")).toBe(false);
    const stored=JSON.stringify(f.sql.prepare("SELECT * FROM transactional_email_attempt").all());
    expect(stored).not.toMatch(/example\.test|192\.0\.2/);
    f.advance(3600); expect(await f.service.allowRequest("a@example.test","192.0.2.1")).toBe(true);
  });
  it("rolling account limit survives an email change and a different IP",async()=>{
    const f=fixture();
    const account={tenantId:"tenant",userId:"user"};
    for(let i=0;i<3;i++)expect(await f.service.allowRequest("a@example.test","192.0.2.1",account)).toBe(true);
    expect(await f.service.allowRequest("b@example.test","192.0.2.2",account)).toBe(false);
    expect(await f.service.allowRequest("b@example.test","192.0.2.2",{...account,tenantId:"other"})).toBe(true);
    f.advance(3600);
    expect(await f.service.allowRequest("b@example.test","192.0.2.2",account)).toBe(true);
  });
});

it("invite proof restricts the envelope and the link to one private ck inbox", async () => {
  const f = fixture(), origin = "https://auth.example.test", email = "qa-fixture@qa.example.test";
  const service = createTransactionalMailTransport({...f.env, inviteProof:{origin,email,proofKey:"a".repeat(64)}},f.fetcher)!;
  const url = origin+"/api/t/ck/email/action/invite#token="+"a".repeat(32)+"&user="+crypto.randomUUID();
  const mail = {...f.mail, kind:"invite" as const, to:email, url};
  expect(await service.send({...mail,to:"other@example.test"})).toBe("failed");
  expect(await service.send({...mail,url:url.replace("/ck/","/other/")})).toBe("failed");
  expect(await service.send(mail)).toBe("sent");
  expect(f.fetcher).toHaveBeenCalledTimes(1);
  expect(JSON.parse(String(f.fetcher.mock.calls[0]![1]?.body)).headers["X-QA-Proof"]).toMatch(/^\d{10}\.[a-f0-9]{64}$/);
});
