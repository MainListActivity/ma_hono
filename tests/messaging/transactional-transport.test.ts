import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { createTransactionalMailTransport } from "../../src/domain/transactional-email/transport";

function fixture() {
  const sql=new DatabaseSync(":memory:");
  sql.exec(readFileSync(new URL("../../drizzle/migrations/0022_transactional_email_limits.sql",import.meta.url),"utf8"));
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
  it("does not refund unknown outcomes; uses plain Chinese bodies and a fixed origin",async()=>{
    const f=fixture();
    f.fetcher.mockRejectedValueOnce(new Error("synthetic sensitive detail"));
    expect(await f.service.send(f.mail)).toBe("failed");
    for(const kind of ["verify","invite","reset"] as const) expect(await f.service.send({...f.mail,kind})).toBe("sent");
    expect(f.sql.prepare("SELECT daily FROM transactional_email_budget").get()?.daily).toBe(4);
    for(const [url,init] of f.fetcher.mock.calls){
      expect(url).toBe("https://api.resend.com/emails");
      const body=JSON.parse(String(init?.body));expect(body).not.toHaveProperty("html");expect(body).not.toHaveProperty("headers");expect(body.text).toContain("请勿转发");
      // Workers 兼容日期 2026-03-21 不支持 redirect:"error"（会同步抛错被吞），manual 同样不跟随跳转
      expect(init?.redirect).toBe("manual");
    }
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
});
