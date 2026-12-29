import { beforeAll, afterAll, describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import worker from "../../src/index";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { readRuntimeConfig } from "../../src/config/env";
import { createKvBrowserSessionRepository } from "../../src/domain/authentication/browser-session-lifecycle";
import { createBrowserSession } from "../../src/domain/authentication/session-service";
import type { Client } from "../../src/domain/clients/types";
import { sha256Base64Url } from "../../src/lib/hash";
import { createLoginFixture, tenantFixture, ctx, authOrigin, issuerOrigin } from "../support/login-cold-fixture";

const tenant=tenantFixture("company","cloud-consent");
const companyResource="https://company.fixture.test/api/mcp";
const callback="https://thirdparty.fixture.test/oauth/callback";
const scopes="openid company.work company.self_upgrade product.iterate product.ops";
const verifier="synthetic-pkce-verifier-which-has-forty-three-plus-chars";
const state="synthetic-opaque-state";
const adminCredential=crypto.randomUUID();
const now=()=>new Date().toISOString();
let fixture:Awaited<ReturnType<typeof createLoginFixture>>;
let db:D1Database;
let repos:Awaited<ReturnType<typeof createRuntimeRepositories>>;
let clientId:string,agentId:string,identityKey="consent-fixture-executor",agentCookie:string;
let sessionId:string;
const fetch=(url:string,init?:RequestInit,envOverride?:Record<string,unknown>)=>worker.fetch(new Request(url,init),envOverride??fixture.env,ctx);
const adminHeaders={authorization:"Bearer "+adminCredential,"content-type":"application/json"};
const tenantAdmin=issuerOrigin+"/admin/tenants/"+encodeURIComponent(tenant.id);
const redirectOf=(res:Response)=>new URL(res.headers.get("location")!);
const cookieValue=(res:Response,name:string)=>{
  const value=res.headers.getSetCookie().find(header=>header.startsWith(name+"="));
  expect(value).toBeDefined();
  return value!.split(";")[0]!;
};
const count=async(table:"consent_challenges"|"authorization_codes",userId:string)=>{
  const result=await db.prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE tenant_id=? AND user_id=?`).bind(tenant.id,userId).first<{count:number}>();
  return result!.count;
};
const params=async(overrides:Record<string,string|undefined>={})=>{
  const p=new URLSearchParams({client_id:clientId,redirect_uri:callback,response_type:"code",resource:companyResource,scope:scopes,
    state,code_challenge:await sha256Base64Url(verifier),code_challenge_method:"S256"});
  for(const [key,value] of Object.entries(overrides)) value===undefined?p.delete(key):p.set(key,value);
  return p;
};
const authorize=async(cookie=agentCookie,overrides:Record<string,string|undefined>={},slug="company",envOverride?:Record<string,unknown>)=>
  fetch(authOrigin+"/api/t/"+slug+"/authorize?"+await params(overrides),{headers:{cookie,accept:"text/html"}},envOverride);
const tokenExchange=(code:string)=>fetch(issuerOrigin+"/t/company/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},
  body:new URLSearchParams({grant_type:"authorization_code",client_id:clientId,code,code_verifier:verifier,redirect_uri:callback,resource:companyResource})});
const browserCookie=async(userId:string,tenantId=tenant.id)=>{
  const cfg=readRuntimeConfig(fixture.env);
  const sessionRepo=createKvBrowserSessionRepository(cfg.userSessionsKv,cfg.db);
  const issued=await createBrowserSession({tenantId,userId,sessionRepository:sessionRepo});
  return "user_session="+issued.sessionToken;
};
const issueAgentCookie=async()=>{
  const issued=await fetch(tenantAdmin+"/agent-identities/"+identityKey+"/login-links",{
    method:"POST",headers:adminHeaders,body:JSON.stringify({destination:authOrigin+"/"})});
  expect(issued.status).toBe(201);
  const loginUrl=(await issued.json() as {login_url:string}).login_url;
  const page=await fetch(loginUrl);
  expect(page.status).toBe(200);
  const csrfCookie=cookieValue(page,"agent_login_csrf");
  const markup=await page.text();
  const csrf=markup.match(/name="csrf" value="([^"]+)"/)?.[1];
  expect(typeof csrf).toBe("string");
  const consumed=await fetch(authOrigin+"/api/agent-login/consume",{method:"POST",headers:{
    "content-type":"application/x-www-form-urlencoded",cookie:csrfCookie,origin:authOrigin},
    body:new URLSearchParams({code:new URL(loginUrl).searchParams.get("code")!,csrf:csrf!,tenant:tenant.id})});
  expect(consumed.status).toBe(303);
  const cookie=cookieValue(consumed,"user_session");
  const sessions=await repos.cloudAgentRepository.listActiveSessionsByUser(tenant.id,agentId,now());
  const digest=await sha256Base64Url(cookie.slice("user_session=".length));
  const registered=sessions.find(row=>row.sessionTokenHash===digest);
  expect(registered).toBeDefined();
  return {cookie,id:registered!.id};
};

beforeAll(async()=>{
  fixture=await createLoginFixture("cloud-consent");
  db=fixture.db;
  repos=await createRuntimeRepositories(readRuntimeConfig(fixture.env));
  await repos.tenantRepository.create(tenant);
  await repos.adminRepository.createServicePrincipal({
    id:"synthetic-consent-provisioner",label:"isolated fixture",tokenHash:await sha256Base64Url(adminCredential),
    scopes:["user.provision","user.write","user.read"],status:"active",createdAt:now(),revokedAt:null,createdBy:"synthetic-owner"
  });
  // The actual RFC7591 entry point, omitted scope => currently advertised full set.
  const registration=await fetch(issuerOrigin+"/t/company/connect/mcp/register",{method:"POST",headers:{"content-type":"application/json"},
    body:JSON.stringify({client_name:"synthetic third-party MCP",redirect_uris:[callback],token_endpoint_auth_method:"none"})});
  expect(registration.status).toBe(201);
  const metadata=await registration.json() as {client_id:string,scope:string,resource:string};
  expect(metadata.scope).toBe(scopes);expect(metadata.resource).toBe(companyResource);
  clientId=metadata.client_id;
  const enrolled=await fetch(tenantAdmin+"/agent-identities",{method:"POST",headers:adminHeaders,body:JSON.stringify({
    identity_key:identityKey,display_name:"synthetic cloud executor"
  })});
  expect(enrolled.status).toBe(201);
  agentId=(await enrolled.json() as {user:{id:string}}).user.id;
  const issued=await issueAgentCookie();
  agentCookie=issued.cookie;sessionId=issued.id;
  const insertUser=async(id:string,tenantId:string,kind:string)=>db.prepare(`INSERT INTO users
    (id,tenant_id,email,email_verified,display_name,status,kind,created_at,updated_at) VALUES(?,?,?,1,?,'active',?,?,?)`)
    .bind(id,tenantId,id+"@example.test","synthetic fixture",kind,now(),now()).run();
  await insertUser("consent-human",tenant.id,"human");
  await insertUser("consent-other-user",tenant.id,"agent");
  await insertUser("consent-wrong-tenant",tenantFixture("alpha","cloud-consent").id,"human");
  const nonMcp:Client={id:"ordinary-client-row",tenantId:tenant.id,clientId:"ordinary-client",clientName:"Ordinary",
    applicationType:"web",grantTypes:["authorization_code"],redirectUris:[callback],responseTypes:["code"],
    tokenEndpointAuthMethod:"none",clientSecretHash:null,trustLevel:"third_party",consentPolicy:"require",clientProfile:"spa",
    accessTokenAudience:null};
  await repos.clientRepository.create(nonMcp);
},60000);
afterAll(async()=>{await fixture?.dispose()});

describe("real migrated D1/KV/R2 owner-enrolled agent /authorize contract",()=>{
  it("actual issuer browser redirect then default agent authorization creates a single code, no consent, and five-scope token",async()=>{
    const beforeCodes=await count("authorization_codes",agentId), beforeConsents=await count("consent_challenges",agentId);
    const bridge=await fetch(issuerOrigin+"/t/company/authorize?"+await params());
    expect(bridge.status).toBe(302);
    const bridged=redirectOf(bridge);
    expect(bridged.origin).toBe(authOrigin);
    const decision=await fetch(bridged.toString(),{headers:{cookie:agentCookie,accept:"text/html"}});
    expect(decision.status).toBe(302);
    const destination=redirectOf(decision);
    expect(destination.origin+destination.pathname).toBe(callback);
    expect(destination.searchParams.get("state")).toBe(state);
    expect(destination.searchParams.has("code")).toBe(true);
    expect(await count("authorization_codes",agentId)).toBe(beforeCodes+1);
    expect(await count("consent_challenges",agentId)).toBe(beforeConsents);
    const event=await db.prepare(`SELECT json_extract(payload,'$.approval_mode') AS mode FROM audit_events
      WHERE tenant_id=? AND actor_id=? AND event_type='oidc.authorization.succeeded' ORDER BY occurred_at DESC LIMIT 1`)
      .bind(tenant.id,agentId).first<{mode:string}>();
    expect(event?.mode).toBe("owner_enrolled_cloud_agent_mcp");
    const redeemed=await tokenExchange(destination.searchParams.get("code")!);
    expect(redeemed.status).toBe(200);
    const response=await redeemed.json() as {scope:string,access_token:string};
    expect(new Set(response.scope.split(" "))).toEqual(new Set(scopes.split(" ")));
    const claims=decodeJwt(response.access_token);
    expect(claims.aud).toBe(companyResource);
    expect(claims.sub).toBe(agentId);
    expect(new Set(String(claims.scope).split(" "))).toEqual(new Set(scopes.split(" ")));
    const consumed=await db.prepare("SELECT COUNT(*) AS n FROM authorization_codes WHERE tenant_id=? AND user_id=? AND consumed_at IS NOT NULL").bind(tenant.id,agentId).first<{n:number}>();
    expect(consumed?.n).toBeGreaterThanOrEqual(1);
  });
  it("prompt=none can silently authorize enrolled agent; explicit consent/login and humans are unchanged",async()=>{
    const before=await count("consent_challenges",agentId);
    const silent=await authorize(agentCookie,{prompt:"none"});
    expect(redirectOf(silent).searchParams.has("code")).toBe(true);
    expect(await count("consent_challenges",agentId)).toBe(before);
    const explicit=await authorize(agentCookie,{prompt:"consent"});
    expect(redirectOf(explicit).pathname).toBe("/api/consent/company");
    expect(await count("consent_challenges",agentId)).toBe(before+1);
    const humanCookie=await browserCookie("consent-human");
    const human=await authorize(humanCookie);
    expect(redirectOf(human).pathname).toBe("/api/consent/company");
    expect(await count("authorization_codes","consent-human")).toBe(0);
    expect(await count("consent_challenges","consent-human")).toBe(1);
    const humanSilent=await authorize(humanCookie,{prompt:"none"});
    expect(redirectOf(humanSilent).searchParams.get("error")).toBe("consent_required");
    const forceLogin=await authorize(agentCookie,{prompt:"login"});
    expect(redirectOf(forceLogin).pathname).toContain("/login/");
  });
  it("an ordinary cookie on the same agent, wrong tenant, invalid PKCE/redirect/resource/scope and non-MCP client never auto-grant",async()=>{
    const before=await count("authorization_codes",agentId);
    const ordinary=await authorize(await browserCookie(agentId));
    expect(redirectOf(ordinary).pathname).toContain("/login/");
    const wrongTenant=await authorize(await browserCookie("consent-wrong-tenant",tenantFixture("alpha","cloud-consent").id));
    expect(redirectOf(wrongTenant).pathname).toContain("/login/");
    for(const override of [
      {code_challenge_method:"plain"},{code_challenge:undefined},
      {resource:companyResource+"/"},{resource:undefined},{resource:"https://elsewhere.fixture.test/api/mcp"},
      {scope:scopes+" forbidden.scope"}
    ]){
      const refused=await authorize(agentCookie,override);
      expect(refused.status).toBe(302);
      expect(redirectOf(refused).searchParams.has("code")).toBe(false);
      expect(redirectOf(refused).searchParams.has("error")).toBe(true);
    }
    const badCallback=await authorize(agentCookie,{redirect_uri:"https://unregistered.fixture.test/callback"});
    expect(badCallback.status).toBe(400);expect(badCallback.headers.get("location")).toBeNull();
    const nonMcp=await authorize(agentCookie,{client_id:"ordinary-client",resource:undefined,scope:"openid"});
    expect(redirectOf(nonMcp).pathname).toBe("/api/consent/company");
    expect(await count("authorization_codes",agentId)).toBe(before);
  });
  it("actual D1 enrollment must match cookie hash, user, binding and current expiry; revoked/unregistered sessions refuse",async()=>{
    const before=await count("authorization_codes",agentId);
    const saved=(await repos.cloudAgentRepository.findSession(tenant.id,sessionId))!;
    expect(saved).not.toBeNull();
    const change=async(sql:string,...args:unknown[])=>db.prepare(sql).bind(...args).run();
    try{
      for(const [sql,value] of [
        ["UPDATE cloud_agent_sessions SET session_token_hash=? WHERE id=?","synthetic mismatched hash"],
        ["UPDATE cloud_agent_sessions SET user_id=? WHERE id=?","consent-other-user"],
        ["UPDATE cloud_agent_sessions SET expires_at=? WHERE id=?","2000-01-01T00:00:00.000Z"],
        ["UPDATE cloud_agent_sessions SET revoked_at=? WHERE id=?",now()]
      ] as const){
        await change(sql,value,sessionId);
        const result=await authorize();
        expect(redirectOf(result).pathname).toContain("/login/");
        await change("UPDATE cloud_agent_sessions SET session_token_hash=?,user_id=?,expires_at=?,revoked_at=NULL WHERE id=?",
          saved.sessionTokenHash,saved.userId,saved.expiresAt,sessionId);
      }
      const binding=(await repos.cloudAgentRepository.findBindingByUserId(tenant.id,agentId))!;
      await change("DELETE FROM cloud_agent_identities WHERE tenant_id=? AND user_id=?",tenant.id,agentId);
      expect(redirectOf(await authorize()).pathname).toContain("/login/");
      await repos.cloudAgentRepository.createBinding(binding);
    }finally{
      await change("UPDATE cloud_agent_sessions SET session_token_hash=?,user_id=?,expires_at=?,revoked_at=NULL WHERE id=?",
        saved.sessionTokenHash,saved.userId,saved.expiresAt,sessionId);
    }
    expect(await count("authorization_codes",agentId)).toBe(before);
  });
  it("revocation between authenticated browser lookup and code issuance is observed by the enrollment recheck",async()=>{
    let sessionReads=0;
    const before=await count("authorization_codes",agentId), beforeConsent=await count("consent_challenges",agentId);
    const wrap=(stmt:D1PreparedStatement):D1PreparedStatement=>new Proxy(stmt,{
      get(_target,property){
        if(property==="bind")return(...args:unknown[])=>wrap(stmt.bind(...args));
        const value=Reflect.get(stmt,property,stmt);
        if(typeof value!=="function")return value;
        if(property==="all"||property==="first"||property==="raw")return async(...args:unknown[])=>{
          sessionReads++;
          if(sessionReads===2)await db.prepare("UPDATE cloud_agent_sessions SET revoked_at=? WHERE id=?").bind(now(),sessionId).run();
          return value.apply(stmt,args);
        };
        return value.bind(stmt);
      }
    });
    const intercepted=new Proxy(db,{
      get(target,property){
        if(property==="prepare")return(sql:string)=>{
          const stmt=target.prepare(sql);
          return /^\s*select/i.test(sql)&&sql.toLowerCase().includes("cloud_agent_sessions")?wrap(stmt):stmt;
        };
        const value=Reflect.get(target,property,target);
        return typeof value==="function"?value.bind(target):value;
      }
    });
    try{
      const response=await authorize(agentCookie,{},"company",{...fixture.env,DB:intercepted});
      expect(sessionReads).toBe(2);
      expect(response.status).toBe(302);
      expect(redirectOf(response).searchParams.get("error")).toBe("access_denied");
      expect(redirectOf(response).searchParams.has("code")).toBe(false);
      expect(await count("authorization_codes",agentId)).toBe(before);
      expect(await count("consent_challenges",agentId)).toBe(beforeConsent);
    }finally{
      await db.prepare("UPDATE cloud_agent_sessions SET revoked_at=NULL WHERE id=?").bind(sessionId).run();
    }
  });
  it("failed code persistence gives safe 503 without redirect; a code revoked before token exchange cannot mint credentials",async()=>{
    const before=await count("authorization_codes",agentId);
    await db.prepare(`CREATE TRIGGER fixture_code_failure BEFORE INSERT ON authorization_codes
      BEGIN SELECT RAISE(ABORT,'synthetic-write-failure'); END`).run();
    try {
      const response=await authorize();
      expect(response.status).toBe(503);
      expect(response.headers.get("location")).toBeNull();
      expect(await response.json()).toEqual({error:"temporarily_unavailable"});
      expect(await count("authorization_codes",agentId)).toBe(before);
    }finally{await db.prepare("DROP TRIGGER fixture_code_failure").run();}
    const decision=await authorize();
    expect(decision.status).toBe(302);
    const code=redirectOf(decision).searchParams.get("code")!;
    expect(code).toBeTruthy();
    await repos.cloudAgentRepository.revokeSession(tenant.id,sessionId,now(),"synthetic-owner","test-revoke");
    const result=await tokenExchange(code);
    expect(result.status).toBe(400);
    const payload=await result.json() as {error:string};
    expect(payload.error).toBe("invalid_grant");
    expect(payload).not.toHaveProperty("access_token");
  });
});
