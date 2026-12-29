import { accountMailCopy } from "../../src/domain/transactional-email/copy";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { getPlatformProxy } from "wrangler";
import inbox from "../../workers/d63-qa-inbox/src/index";

const origin = "https://auth.example.test";
const recipient = "pilot@example.test";
const proofKey = randomBytes(32).toString("hex"), readToken = randomBytes(32).toString("hex");
const url = origin + "/api/t/ck/email/action/verify#token=" + randomBytes(32).toString("base64url");
const second = Math.floor(Date.now()/1000);
const proof = (link=url, sent=second, to=recipient) => sent + "." +
  createHmac("sha256",proofKey).update(JSON.stringify(["verify-v1",sent,to,link])).digest("hex");
const raw = (link=url, marker=proof(link), extras="") =>
  "From: fixture@example.test\r\nX-QA-Proof: " + marker + "\r\n" + extras +
  "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
  "Please verify:\r\n\r\n" + link.replace("token=", "token=3D=\r\n") + "\r\n";
const htmlPart = (link=url, suffix="") =>
  "<!doctype html><html><body><p>你刚刚在吉吉请求验证此邮箱。</p><p><a href=\"" + link + "\">验证邮箱</a></p>" + suffix + "</body></html>";
const multipartRaw = (link=url, htmlLink=link, marker=proof(link), extras="", htmlSuffix="",
  localized?: { text: string; html?: string }) =>
  "From: fixture@example.test\r\nX-QA-Proof: " + marker + "\r\n" + extras +
  "MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=qa-boundary\r\n\r\n" +
  "--qa-boundary\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
  (localized?.text.replaceAll("\n", "\r\n") ??
    "你刚刚在吉吉请求验证此邮箱。请在 30 分钟内完成验证，链接仅可使用一次。如果不是你发起的请求，可以忽略这封邮件。\r\n\r\n" + link) + "\r\n" +
  "--qa-boundary\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
  (localized?.html ?? htmlPart(htmlLink, htmlSuffix)) + "\r\n--qa-boundary--\r\n";
type Env = Parameters<typeof inbox.fetch>[1];
let env: Env;
let privateKey: CryptoKey;
let dispose: () => Promise<void>;

beforeAll(async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({persist:false});
  dispose = platform.dispose;
  const db = platform.env.DB;
  const sql = await readFile("workers/d63-qa-inbox/migrations/0001_inbox.sql","utf8");
  await db.prepare(sql).run();
  const pair = await crypto.subtle.generateKey({name:"RSA-OAEP",hash:"SHA-256",
    modulusLength:3072,publicExponent:new Uint8Array([1,0,1])},false,["encrypt","decrypt"]);
  privateKey = pair.privateKey;
  env = {INBOX_MODE:"qa", INBOX_DB:db, INBOX_AUTH_ORIGIN:origin, INBOX_RECIPIENT:recipient,
    INBOX_PUBLIC_SPKI:Buffer.from(await crypto.subtle.exportKey("spki",pair.publicKey)).toString("base64"),
    INBOX_READ_SHA256:createHash("sha256").update(readToken).digest("hex"), EMAIL_QA_PROOF_KEY:proofKey};
},30000);
afterAll(async () => { await dispose?.(); });

async function receive(body=raw(), to=recipient, settings=env, size?:number) {
  const reject = vi.fn(), bytes=new TextEncoder().encode(body);
  await inbox.email({to, rawSize:size ?? bytes.length, setReject:reject,
    raw:new ReadableStream({start(controller) {
      controller.enqueue(bytes.slice(0,5)); controller.enqueue(bytes.slice(5)); controller.close();
    }})} as unknown as ForwardableEmailMessage, settings);
  return reject.mock.calls;
}
const get = (key=readToken,path="/v1/latest",method="GET",settings=env) =>
  inbox.fetch(new Request("https://service.invalid"+path,{headers:{Authorization:"Bearer "+key},method}),settings);
const stored = async () => (await env.INBOX_DB.prepare("SELECT * FROM qa_verification").all()).results;

it("rejects off/unconfigured, envelope aliases, oversized, spoofed, wrapped or non-verify messages",async () => {
  const denied = [["INBOX_MODE","off"],["INBOX_MODE","live"],["INBOX_RECIPIENT",undefined],
    ["INBOX_PUBLIC_SPKI","invalid"],["EMAIL_QA_PROOF_KEY",undefined],["INBOX_READ_SHA256",undefined]];
  for (const [field,value] of denied) {
    const settings={...env,[field!]:value};
    expect(await receive(raw(),recipient,settings)).toHaveLength(1);
    expect((await get(readToken,"/v1/latest","GET",settings)).status).toBe(404);
  }
  for (const to of ["pilot+tag@example.test","other@example.test"]) expect(await receive(raw(),to)).toHaveLength(1);
  for (const size of [0,7,65537]) expect(await receive(raw(),recipient,env,size)).toHaveLength(1);
  for (const body of [raw(url,""),raw(url,proof(), "X-QA-Proof: "+proof()+"\r\n"),
    raw(url,proof(url,second,"other@example.test")),raw(url,proof(url,second-1800)),
    raw(url,proof(url,second+1000)),raw(url,proof(url+"x")),
    raw(url.replace("/ck/","/other/")), raw(url.replace("verify","reset")),
    raw(url.replace("https:","http:")),raw(url.replace("auth.","tracker.")),raw(url+"&extra=1"),
    raw(url.replace("#token","?token")),raw(url+"\r\n"+url),
    raw().replace("text/plain","text/html"),raw(url,proof(),"Content-Disposition: attachment\r\n"),
    multipartRaw(url,url+"x"),multipartRaw(url,origin+"/api/t/ck/email/action/verify#token="+"A".repeat(43)),
    multipartRaw(url,url,proof(url), "", "<p><a href=\""+url+"\">again</a></p>"),
    multipartRaw(url,url,proof(url), "", "<p>"+url+"</p>"),
    multipartRaw(url,url,proof(url), "", "<img src=\"https://tracker.example/pixel\">"),
    multipartRaw().replace("--qa-boundary--\r\n", "--qa-boundary\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=x.txt\r\n\r\nx\r\n--qa-boundary--\r\n"),
    raw(url,proof(),"X-Large: "+"a".repeat(18000)+"\r\n")]) expect(await receive(body)).toHaveLength(1);
  expect(await stored()).toHaveLength(0);
});

it("stores only a sealed link; bearer service reads only; replay cannot renew; purge runs even off",async () => {
  const clock = vi.spyOn(Date,"now").mockReturnValue((second+3)*1000);
  try {
    expect(await receive(multipartRaw())).toEqual([]);
    // Exercise the actual localized bodies and the same signed link, not just
    // the legacy hard-coded Chinese MIME fixture.
    for (const locale of ["zh", "en"] as const) {
      const mail = accountMailCopy("verify", url, locale);
      expect(await receive(multipartRaw(url, url, proof(), "", "", mail))).toEqual([]);
    }
    const rows=await stored();
    expect(rows).toHaveLength(1);
    for (const input of [origin,recipient,url.split("#")[1],proof(),proofKey,readToken]) {
      expect(JSON.stringify(rows).includes(input)).toBe(false);
    }
    expect(await receive()).toEqual([]);
    expect(await receive(raw(url,proof(url,second-1)))).toEqual([]);
    expect(await stored()).toEqual(rows);
    for (const response of [await get(""),await get("f".repeat(64)),await get(readToken,"/v1/latest?all"),
      await get(readToken,"/v1/latest","POST"), await get(readToken,"/v1/latest","GET",{...env,INBOX_MODE:"off"}),
      await get(readToken,"/v1/latest","GET",{...env,INBOX_RECIPIENT:"new@example.test"})])
      expect(response.status).toBe(404);
    const r=await get();
    expect(r.status).toBe(200);
    expect(r.headers.get("cache-control")).toContain("no-store");
    const result=await r.json() as {ciphertext:string;expires:number};
    expect(Object.keys(result).sort()).toEqual(["ciphertext","expires","received","sent"]);
    expect(result.expires).toBe(second+1800);
    const opened=await crypto.subtle.decrypt({name:"RSA-OAEP"},privateKey,Buffer.from(result.ciphertext,"base64"));
    expect(new TextDecoder().decode(opened)===url).toBe(true);
    clock.mockReturnValue((second+1800)*1000);
    expect((await get()).status).toBe(404);
    expect(await stored()).toEqual(rows); // reading does not write
    await inbox.scheduled({} as ScheduledController,{...env,INBOX_MODE:"off"});
    expect(await stored()).toEqual([]);
    expect(await receive()).toHaveLength(1);
  } finally { clock.mockRestore(); }
});

it("no sensitive error surfaces on storage failure",async () => {
  const settings = {...env, INBOX_DB:{prepare:()=>{throw new Error(url);}} as unknown as D1Database};
  expect(await receive(raw(),recipient,settings)).toEqual([["Message not accepted"]]);
  const r = await get(readToken,"/v1/latest","GET",settings);
  expect([r.status,await r.text()]).toEqual([503,""]);
  await expect(inbox.scheduled({} as ScheduledController,settings)).rejects.toThrow(/^inbox_cleanup_failed$/);
});

it("accepts one signed invitation in the private inbox, rejecting a verification proof and extra URLs", async () => {
  const invite = origin+"/api/t/ck/email/action/invite?ui_locales=zh#token="+"a".repeat(32)+"&user="+crypto.randomUUID();
  const sign = (link:string) => second+"."+createHmac("sha256",proofKey).update(JSON.stringify(["invite-v1",second,recipient,link])).digest("hex");
  const body = accountMailCopy("invite",invite,"zh");
  expect(await receive(multipartRaw(invite,invite,proof(invite),"","",body))).toHaveLength(1);
  const extra = invite+"&other=1";
  expect(await receive(multipartRaw(extra,extra,sign(extra)))).toHaveLength(1);
  expect(await receive(multipartRaw(invite,invite,sign(invite),"","",body))).toEqual([]);
  const result = await (await get()).json() as { ciphertext:string };
  const opened = await crypto.subtle.decrypt({name:"RSA-OAEP"},privateKey,Buffer.from(result.ciphertext,"base64"));
  expect(new TextDecoder().decode(opened)===invite).toBe(true);
});
