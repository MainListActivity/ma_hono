import { beforeAll, afterAll, describe, expect, it } from "vitest";
import { readFile, readdir } from "node:fs/promises";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createD1OAuthIncidentStore } from "../../src/adapters/db/drizzle/oauth-incident-store";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { createApp } from "../../src/app/app";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { sha256Base64Url } from "../../src/lib/hash";
import type { ServicePrincipalScope } from "../../src/domain/admin-auth/types";
import type { AuditRepository } from "../../src/domain/audit/repository";
import { OAUTH_INCIDENT_PERMIT_KEY, OAUTH_INCIDENT_SCOPE } from "../../src/domain/audit/oauth-incident";

const tenant = "synthetic-company", otherTenant = "synthetic-other";
const target = "agent_synthetic_target", other = "agent_synthetic_other", human = "agent_synthetic_human";
const companyResource = "https://company.example.test/api/mcp";
const knownClient = "synthetic-opaque-client", unknownClient = "unrelated-opaque-client";
const secretMarker = "FIXTURE_MUST_NOT_DISCLOSE";
const now = Date.now();
const at = (offset: number) => new Date(now + offset*60_000).toISOString();
const from = at(-20), to = at(-5);
const body = { project:"sck_company",subject:target,from,to };
const token = { owner:crypto.randomUUID(),reviewer:"tmp15."+crypto.randomUUID(),other:"tmp15."+crypto.randomUUID(),broad:crypto.randomUUID(),mixed:crypto.randomUUID() };
const principalId = "principal-approved-reviewer";
const permit = {principal_id:principalId,tenant_id:tenant,project:"sck_company",subject:target,from,to,issued_at:at(-1),expires_at:at(15)};
let db: D1Database, platform: Awaited<ReturnType<typeof getPlatformProxy<{DB:D1Database}>>>;
let store: ReturnType<typeof createD1OAuthIncidentStore>;
let admins: MemoryAdminRepository, audit: AuditRepository;
const projectApp = (auditRepository:AuditRepository = audit, incidentStore = store) =>
  createApp({adminBootstrapPasswordHash:"",adminWhitelist:[],managementApiToken:"",
    adminRepository:admins,auditRepository,oauthIncidentStore:incidentStore,oidcHost:"idp.example.test",authDomain:"auth.example.test",
    totpRepository:new MemoryTotpRepository(),mfaPasskeyChallengeRepository:new MemoryMfaPasskeyChallengeRepository(),totpEncryptionKey:new Uint8Array(32)});
const post = (app:ReturnType<typeof projectApp>, key:string|undefined, input:unknown=body, tenantId=tenant, host="idp.example.test") =>
  app.request(`https://${host}/admin/tenants/${tenantId}/oauth-incident`,{
    method:"POST",headers:{"content-type":"application/json",...(key?{authorization:"Bearer "+key}:{})},body:JSON.stringify(input)
  });
const writePermit = async (value:unknown) => {
  await db.prepare("INSERT INTO platform_config(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at")
    .bind(OAUTH_INCIDENT_PERMIT_KEY,JSON.stringify(value),at(0)).run();
};
const insertEvent = async (id:string,tid:string,actorType:string,actorId:string|null,eventType:string,targetId:string|null,payload:unknown,time=at(-12)) =>
  db.prepare("INSERT INTO audit_events(id,actor_type,actor_id,tenant_id,event_type,target_type,target_id,payload,occurred_at) VALUES(?,?,?,?,?,'oidc_client',?,?,?)")
    .bind(id,actorType,actorId,tid,eventType,targetId,JSON.stringify(payload),time).run();

beforeAll(async()=>{
  platform=await getPlatformProxy<{DB:D1Database}>({persist:false});
  db=platform.env.DB;
  // Actual D1 schema, not a separately invented mock table shape.
  for(const file of (await readdir("drizzle/migrations")).filter(name=>name.endsWith(".sql")).sort()) {
    const statements=unstable_splitSqlQuery(await readFile("drizzle/migrations/"+file,"utf8"));
    await db.batch(statements.map(statement=>db.prepare(statement)));
  }
  for(const [tid,slug] of [[tenant,"company"],[otherTenant,"other"]] as const) {
    await db.prepare("INSERT INTO tenants(id,slug,display_name,status,created_at,updated_at) VALUES(?,?,?,'active',?,?)")
      .bind(tid,slug,slug,at(-40),at(-40)).run();
  }
  for(const [tid,uid,kind] of [[tenant,target,"agent"],[tenant,other,"agent"],[otherTenant,"agent_other_tenant","agent"],[tenant,human,"human"]] as const) {
    await db.prepare("INSERT INTO users(id,tenant_id,email,email_verified,display_name,status,kind,created_at,updated_at) VALUES(?,?,?,1,?,'active',?,?,?)")
      .bind(uid,tid,uid+"@example.test",secretMarker,kind,at(-40),at(-40)).run();
    if (kind==="agent") await db.prepare("INSERT INTO cloud_agent_identities(tenant_id,identity_key,user_id,created_at) VALUES(?,?,?,?)")
      .bind(tid,"identity_"+uid,uid,at(-40)).run();
  }
  for(const [id,cid] of [["c1",knownClient],["c2",unknownClient]] as const) {
    await db.prepare(`INSERT INTO oidc_clients (id,tenant_id,client_id,client_secret_hash,client_name,application_type,token_endpoint_auth_method,
      redirect_uris,grant_types,response_types,access_token_audience,created_at,updated_at) VALUES(?,?,?,?,?,'native','none',?,?,?,?, ?,?)`)
      .bind(id,tenant,cid,secretMarker,secretMarker,JSON.stringify(["https://callback.example.test/"+secretMarker]),'["authorization_code"]','["code"]',cid===knownClient?companyResource:"https://unrelated.example.test/api",at(-40),at(-40)).run();
  }
  const consentInsert=`INSERT INTO consent_challenges(id,tenant_id,issuer,client_id,user_id,redirect_uri,scope,resource,state,nonce,
    code_challenge,code_challenge_method,token_hash,expires_at,consumed_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'S256',?,?,?,?)`;
  await db.prepare(consentInsert).bind("fixture-consent",tenant,"https://idp.example.test/t/company",knownClient,target,
    "https://callback.example.test/"+secretMarker,"openid",companyResource,secretMarker,secretMarker,secretMarker,secretMarker+"consent",at(1),at(-11),at(-12)).run();
  await db.prepare(consentInsert).bind("fixture-other-consent",tenant,"https://idp.example.test/t/company",knownClient,other,
    "http://127.0.0.1:3456/callback","openid",null,secretMarker,secretMarker,secretMarker,secretMarker+"other",at(1),null,at(-10)).run();
  const codeInsert=`INSERT INTO authorization_codes(id,tenant_id,issuer,client_id,user_id,redirect_uri,scope,resource,nonce,
    code_challenge,code_challenge_method,token_hash,expires_at,consumed_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,'S256',?,?,?,?)`;
  for(const [id,uid,created,consumed,redirect] of [
    ["fixture-code-1",target,at(-11),null,"http://127.0.0.1:8080/callback"],
    ["fixture-code-2",target,at(-10),at(-9),"https://callback.example.test/"+secretMarker],
    ["fixture-code-outside",target,at(-30),null,"https://callback.example.test/outside"],
    ["fixture-code-other",other,at(-10),null,"https://callback.example.test/other"]
  ] as const) {
    await db.prepare(codeInsert).bind(id,tenant,"https://idp.example.test/t/company",knownClient,uid,redirect,
      "openid",null,secretMarker,secretMarker,secretMarker+id,at(2),consumed,created).run();
  }
  // Same subject and window are not enough: explicit unrelated resources and
  // missing-resource records from unrelated clients must be suppressed.
  await db.prepare(consentInsert).bind("unrelated-consent",tenant,"https://idp.example.test/t/company",unknownClient,target,
    "https://unrelated.example.test/callback","openid",null,secretMarker,secretMarker,secretMarker,secretMarker+"unrelated-consent",at(1),null,at(-10)).run();
  await db.prepare(codeInsert).bind("unrelated-code",tenant,"https://idp.example.test/t/company",knownClient,target,
    "https://unrelated.example.test/callback","openid","https://unrelated.example.test/api",secretMarker,secretMarker,secretMarker+"unrelated-code",at(1),null,at(-10)).run();
  await insertEvent("unrelated-client-event",tenant,"end_user",target,"oidc.authorization.failed",unknownClient,{reason:"server_error"});
  await insertEvent("unrelated-resource-event",tenant,"end_user",target,"oidc.authorization.failed",knownClient,{reason:"server_error",resource:"https://unrelated.example.test/api"});
  await insertEvent("auth-ok",tenant,"end_user",target,"oidc.authorization.consent.granted",knownClient,{reason:"consent_required",unsafe:secretMarker});
  await insertEvent("auth-bad-reason",tenant,"end_user",target,"oidc.authorization.failed",knownClient,{reason:secretMarker});
  await insertEvent("success-token",tenant,"oidc_client",knownClient,"oidc.token.exchange.succeeded",knownClient,{user_id:target});
  await insertEvent("other-success",tenant,"oidc_client",knownClient,"oidc.token.exchange.succeeded",knownClient,{user_id:other});
  await insertEvent("other-event",tenant,"end_user",other,"oidc.authorization.succeeded",knownClient,{reason:"server_error"});
  await insertEvent("other-tenant-event",otherTenant,"end_user",target,"oidc.authorization.failed",knownClient,{reason:"server_error"});
  await insertEvent("outside-window-event",tenant,"end_user",target,"oidc.authorization.failed",knownClient,{reason:"server_error"},at(-30));
  await insertEvent("failure-relevant-client",tenant,"oidc_client",knownClient,"oidc.token.exchange.failed",knownClient,{reason:"invalid_grant"});
  await insertEvent("failure-unsafe-reason",tenant,"oidc_client",knownClient,"oidc.token.exchange.failed",knownClient,{reason:secretMarker});
  await insertEvent("failure-unrelated-client",tenant,"oidc_client",unknownClient,"oidc.token.exchange.failed",unknownClient,{reason:"invalid_client"});
  await insertEvent("failure-anonymous",tenant,"oidc_client",null,"oidc.token.exchange.failed",null,{reason:"invalid_request"});
  await insertEvent("failure-unrelated-tenant",otherTenant,"oidc_client",knownClient,"oidc.token.exchange.failed",knownClient,{reason:"invalid_client"});
  admins=new MemoryAdminRepository({sessions:[{
    id:"owner-session",adminUserId:"owner-fixture",sessionTokenHash:await sha256Base64Url(token.owner),expiresAt:at(15)
  }],servicePrincipals:await Promise.all(([
    [principalId,token.reviewer,[OAUTH_INCIDENT_SCOPE]],
    ["principal-other",token.other,[OAUTH_INCIDENT_SCOPE]],
    ["principal-broad",token.broad,["user.read","client.read","tenant.read"]],
    ["principal-mixed",token.mixed,[OAUTH_INCIDENT_SCOPE,"user.read"]]
  ] as [string,string,ServicePrincipalScope[]][]).map(async([id,key,scopes])=>({
    id,label:id,tokenHash:(key.startsWith("tmp15.")?"tmp15:":"")+await sha256Base64Url(key),scopes,status:"active" as const,
    createdAt:at(-1),revokedAt:null,createdBy:"owner-fixture"})))});
  audit={record:async event=>{
    await db.prepare("INSERT INTO audit_events(id,actor_type,actor_id,tenant_id,event_type,target_type,target_id,payload,occurred_at) VALUES(?,?,?,?,?,?,?,?,?)")
      .bind(event.id,event.actorType,event.actorId,event.tenantId,event.eventType,event.targetType,event.targetId,JSON.stringify(event.payload),event.occurredAt).run();
  }};
  store=createD1OAuthIncidentStore(db,companyResource);
  await writePermit(permit);
},60000);
afterAll(async()=>{await platform?.dispose()});

describe("owner OAuth incident diagnostic against migrated D1",()=>{
  it("returns just subject-scoped fixed categories, safe metadata, and consumption state",async()=>{
    const response=await post(projectApp(),token.reviewer);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const data=await response.json() as Record<string,any>;
    expect(data.events).toHaveLength(3);
    expect(data.events.map((event:any)=>event.reason)).toContain(null);
    expect(data.events.some((event:any)=>event.event_type==="oidc.token.exchange.succeeded")).toBe(true);
    expect(data.consent_challenges).toHaveLength(1);
    expect(data.consent_challenges[0]).toMatchObject({consumed:true,client:{
      application_type:"native",token_endpoint_auth_method:"none",registered_redirect_count:1,redirect_kind:"https"
    }});
    expect(data.authorization_codes).toHaveLength(2);
    expect(data.authorization_codes[0]).toMatchObject({consumed:false,consumed_at:null,client:{redirect_kind:"loopback_http"}});
    expect(data.authorization_codes[1]).toMatchObject({consumed:true});
    expect(data.client_level_token_failures).toEqual({subject_attribution:false,
      events:expect.arrayContaining([{reason:"invalid_grant",count:1},{reason:null,count:1}]),truncated:false});
    expect(data.client_level_token_failures.events).toHaveLength(2);
    expect(data.anonymous_requests).toBe("not_attributable");
    expect(data.truncated).toEqual({events:false,consent_challenges:false,authorization_codes:false});
    for(const disallowed of [secretMarker,target,knownClient,other,unknownClient,"fixture-code","http://","https://","user_id","client_id","session_id","token_hash"])
      expect(JSON.stringify(data)).not.toContain(disallowed);
    const row=await db.prepare("SELECT target_id,payload FROM audit_events WHERE event_type='oidc.incident.read'").first<{target_id:string|null,payload:string}>();
    expect(row?.target_id).toBeNull();
    expect(JSON.stringify(row)).not.toContain(target);
    expect(JSON.stringify(row)).not.toContain(from);
  });
  it("fails closed for missing auth, generic scopes, incorrect principal, mixed scope, and host",async()=>{
    const app=projectApp();
    expect((await post(app,undefined)).status).toBe(401);
    for(const key of [token.other,token.broad,token.mixed]) expect((await post(app,key)).status).toBe(403);
    expect((await post(app,token.reviewer,body,tenant,"auth.example.test")).status).toBe(404);
    expect((await post(app,token.reviewer,{...body,subject:other})).status).toBe(403);
    expect((await post(app,token.reviewer,body,otherTenant)).status).toBe(403);
    expect((await post(app,token.reviewer,{...body,from:at(-19)})).status).toBe(403);
    expect((await post(app,token.reviewer,{...body,project:"other"})).status).toBe(400);
    expect((await post(app,token.reviewer,{...body,from:at(-50)})).status).toBe(400);
    expect((await post(app,token.reviewer,{...body,limit:101})).status).toBe(400);
    expect((await post(app,token.reviewer,{...body,query:"bad"})).status).toBe(400);
  });
  it("owner direct query remains company agent and row-limit bound, independent of machine permit",async()=>{
    const app=projectApp();
    const ok=await post(app,token.owner,{...body,limit:1});
    expect(ok.status).toBe(200);
    const data=await ok.json() as Record<string,any>;
    expect(data.events).toHaveLength(1);
    expect(data.authorization_codes).toHaveLength(1);
    expect(data.truncated).toEqual({events:true,consent_challenges:false,authorization_codes:true});
    expect(data.client_level_token_failures.truncated).toBe(true);
    expect((await post(app,token.owner,{...body,subject:"agent_other_tenant"},otherTenant)).status).toBe(404);
    expect((await post(app,token.owner,{...body,subject:human})).status).toBe(404);
  });
  it("mints the dedicated scope only as a temporary single-purpose principal; no permit, no data",async()=>{
    const app=projectApp(), mint=(scopes:string[],ttl_seconds?:number)=>app.request("https://idp.example.test/admin/service-principals",{
      method:"POST",headers:{authorization:"Bearer "+token.owner,"content-type":"application/json"},
      body:JSON.stringify({label:"incident reviewer fixture",scopes,...(ttl_seconds===undefined?{}:{ttl_seconds})})
    });
    for(const [scopes,ttl] of [
      [[OAUTH_INCIDENT_SCOPE],undefined],[[OAUTH_INCIDENT_SCOPE],3600],[[OAUTH_INCIDENT_SCOPE,"user.read"],900]
    ] as [string[],number|undefined][]) expect((await mint(scopes,ttl)).status).toBe(400);
    const mintedResponse=await mint([OAUTH_INCIDENT_SCOPE],900);
    expect(mintedResponse.status).toBe(201);
    const minted=await mintedResponse.json() as {id:string,token:string,created_at:string,expires_at:string,scopes:string[]};
    expect(minted.scopes).toEqual([OAUTH_INCIDENT_SCOPE]);
    expect(Date.parse(minted.expires_at)-Date.parse(minted.created_at)).toBe(900_000);
    expect((await post(app,minted.token)).status).toBe(403);
    try {
      await writePermit({...permit,principal_id:minted.id});
      expect((await post(app,minted.token)).status).toBe(200);
      const row=(await admins.findServicePrincipalById(minted.id))!;
      row.createdAt=at(-16);
      expect((await post(app,minted.token)).status).toBe(401);
      row.createdAt=at(0);
      // The existing explicit revocation dominates any still-matching permit.
      const revoked=await app.request("https://idp.example.test/admin/service-principals/"+minted.id+"/revoke",{
        method:"POST",headers:{authorization:"Bearer "+token.owner}
      });
      expect(revoked.status).toBe(200);
      expect((await post(app,minted.token)).status).toBe(403);
    } finally {await writePermit(permit);}
  });

  it("owner config deletion, invalid and expired permits immediately deny; audit failure never discloses",async()=>{
    const app=projectApp();
    try {
      await db.prepare("DELETE FROM platform_config WHERE key=?").bind(OAUTH_INCIDENT_PERMIT_KEY).run();
      expect((await post(app,token.reviewer)).status).toBe(403);
      await writePermit({...permit,expires_at:at(-0.5)});
      expect((await post(app,token.reviewer)).status).toBe(403);
      await writePermit({...permit,expires_at:at(45)});
      expect((await post(app,token.reviewer)).status).toBe(403);
      await writePermit({...permit,unexpected:"ignored?"});
      expect((await post(app,token.reviewer)).status).toBe(403);
      await writePermit(permit);
      const failure=await post(projectApp({record:async()=>{throw new Error(secretMarker)}}),token.reviewer);
      expect(failure.status).toBe(503);
      expect(await failure.json()).toEqual({error:"diagnostic_unavailable"});
      const raceStore={...store,read:async(...args:Parameters<typeof store.read>)=>{
        const result=await store.read(...args);
        await db.prepare("DELETE FROM platform_config WHERE key=?").bind(OAUTH_INCIDENT_PERMIT_KEY).run();
        return result;
      }};
      expect((await post(projectApp(audit,raceStore),token.reviewer)).status).toBe(403);
    } finally { await writePermit(permit); }
    expect((await post(app,token.reviewer)).status).toBe(200);
    await admins.revokeServicePrincipal(principalId,at(0));
    expect((await post(app,token.reviewer)).status).toBe(403);
  });
});
