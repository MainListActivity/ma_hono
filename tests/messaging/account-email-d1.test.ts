import { readFile, readdir } from "node:fs/promises";
import { expect, it } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { consumeAccountEmailAction as consume, createAccountEmailSignup as signup,
  isAccountEmailSessionCurrent, issueAccountEmailAction as issue } from "../../src/domain/messaging/account-email";
import { verifyPassword } from "../../src/domain/users/passwords";

it("real D1: self-enrollment grants no credentials; purpose/tenant/address/expiry, atomic consumption and reset", async () => {
  const platform = await getPlatformProxy<{ DB:D1Database }>({ persist:false });
  const db = platform.env.DB;
  try {
    for (const name of (await readdir("drizzle/migrations")).filter(n=>n.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/"+name,"utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(s=>db.prepare(s)));
    }
    for (const t of ["t","other"]) await db.prepare("INSERT INTO tenants VALUES (?,?,?,'active','0','0')").bind(t,t,t).run();
    const email="recipient@example.test", tenantId="t", password="test-password-one", input={email,tenantId};
    const status = () => db.prepare("SELECT status,email_verified FROM users WHERE email=?").bind(email).first();
    await Promise.all([signup(db,input),signup(db,input)]);
    expect(await status()).toEqual({ status:"provisioned",email_verified:0 });
    expect(await db.prepare("SELECT count(*) AS n FROM user_password_credentials").first("n")).toBe(0);
    expect(await db.prepare("SELECT count(*) AS n FROM account_email_enrollments").first("n")).toBe(1);
    expect(await issue(db,{...input,purpose:"reset"})).toBeNull();
    expect(await issue(db,{...input,email:"unknown@example.test",purpose:"verify"})).toBeNull();
    const verify = (await issue(db,{...input,purpose:"verify"}))!;
    expect(verify).not.toBeNull();
    const verify2 = (await issue(db,{...input,purpose:"verify"}))!;
    const persisted = await db.prepare("SELECT * FROM account_email_actions").all();
    expect(JSON.stringify(persisted.results)).not.toContain(verify.token);
    expect(JSON.stringify(persisted.results)).not.toContain(email);
    const request = {tenantId,token:verify.token,purpose:"verify" as const,password};
    expect(await consume(db,{...request,tenantId:"other"})).toBe(false);
    expect(await consume(db,{...request,purpose:"reset"})).toBe(false);
    await db.prepare("UPDATE users SET email='changed@example.test'").run();
    expect(await consume(db,request)).toBe(false);
    await db.prepare("UPDATE users SET email=?,status='disabled'").bind(email).run();
    expect(await consume(db,request)).toBe(false);
    await db.prepare("UPDATE users SET status='provisioned'").run();
    const consumed=await Promise.all([consume(db,request),consume(db,request)]);
    expect(consumed.sort()).toEqual([false,true]);
    expect(await consume(db,{...request,token:verify2.token})).toBe(false);
    expect(await status()).toEqual({status:"active",email_verified:1});
    const userId=(await db.prepare("SELECT id FROM users WHERE email=?").bind(email).first<string>("id"))!;
    expect(await issue(db,{...input,purpose:"verify"})).toBeNull();
    const getHash=()=>db.prepare("SELECT password_hash FROM user_password_credentials WHERE user_id=?").bind(userId).first<string>("password_hash");
    expect(await verifyPassword({password,passwordHash:(await getHash())!})).toBe(true);

    const resetInput={ ...input,purpose:"reset" as const };
    const reset=(await issue(db,resetInput))!;
    const expired=(await issue(db,resetInput))!;
    const { sha256Base64Url }=await import("../../src/lib/hash");
    await db.prepare("UPDATE account_email_actions SET expires_at_ms=0 WHERE token_hash=?").bind(await sha256Base64Url(expired.token)).run();
    expect(await consume(db,{...request,purpose:"reset",token:expired.token})).toBe(false);
    await db.prepare("INSERT INTO email_login_tokens(id,tenant_id,user_id,issuer,token_hash,redirect_after_login,expires_at,created_at) VALUES('login',?,?, 'fixture','digest','/', '2099','0')").bind(tenantId,userId).run();
    await db.prepare(`INSERT INTO oidc_clients(id,tenant_id,client_id,client_name,application_type,token_endpoint_auth_method,
      redirect_uris,grant_types,response_types,created_at,updated_at) VALUES('fixture',?,'client','fixture','web','none','[]','[]','[]','0','0')`).bind(tenantId).run();
    await db.prepare(`INSERT INTO authorization_codes(id,tenant_id,issuer,client_id,user_id,redirect_uri,scope,code_challenge,code_challenge_method,token_hash,expires_at,created_at)
      VALUES('auth',?,'fixture','client',?,'/','openid','fixture','S256','digest','2099','0')`).bind(tenantId,userId).run();
    await db.prepare(`INSERT INTO refresh_tokens(id,tenant_id,issuer,client_id,user_id,scope,token_hash,absolute_expires_at,created_at)
      VALUES('refresh',?,'fixture','client',?,'openid','digest','2099','0')`).bind(tenantId,userId).run();
    await db.prepare(`INSERT INTO remote_grants(id,tenant_id,user_id,client_id,code_hash,code_expires_at,resources_json,expires_at,status,created_at)
      VALUES('remote',?,?,'client','remote','2099','[]','2099','active','0')`).bind(tenantId,userId).run();
    const changed={ ...request,token:reset.token,purpose:"reset" as const,password:"test-password-two" };
    // Force a middle-batch error: neither credential nor action consumption may commit.
    await db.prepare("CREATE TRIGGER fixture_abort BEFORE UPDATE ON email_login_tokens BEGIN SELECT RAISE(ABORT,'fixture'); END").run();
    await expect(consume(db,changed)).rejects.toThrow();
    expect(await verifyPassword({password,passwordHash:(await getHash())!})).toBe(true);
    await db.prepare("DROP TRIGGER fixture_abort").run();
    expect(await consume(db,changed)).toBe(true);
    expect(await consume(db,changed)).toBe(false);
    expect(await verifyPassword({password:changed.password,passwordHash:(await getHash())!})).toBe(true);
    for (const table of ["email_login_tokens", "authorization_codes", "refresh_tokens"]) {
      expect(await db.prepare(`SELECT consumed_at FROM ${table}`).first("consumed_at")).toBeTruthy();
    }
    expect(await db.prepare("SELECT status FROM remote_grants").first("status")).toBe("revoked");
    expect(await isAccountEmailSessionCurrent(db,{tenantId,userId,createdAt:"2000-01-01T00:00:00Z"})).toBe(false);
    expect(await isAccountEmailSessionCurrent(db,{tenantId,userId,createdAt:"2099-01-01T00:00:00Z"})).toBe(true);
    await db.prepare("UPDATE users SET expires_at='2000-01-01T00:00:00Z'").run();
    expect(await issue(db,resetInput)).toBeNull();
    await db.prepare("UPDATE users SET expires_at=NULL,email_verified=0").run();
    const legacyVerify=await issue(db,{...input,purpose:"verify"});
    expect(legacyVerify).not.toBeNull();
    await db.prepare(`INSERT INTO webauthn_credentials(id,tenant_id,user_id,credential_id,public_key,counter,device_type,backed_up,created_at,updated_at)
      VALUES('authenticator',?,?,'credential','public',0,'singleDevice',0,'0','0')`).bind(tenantId,userId).run();
    expect(await consume(db,{...request,token:legacyVerify!.token})).toBe(false);
    expect(await issue(db,{...input,purpose:"verify"})).toBeNull();
    await db.prepare("DELETE FROM webauthn_credentials").run();
    const oldReset=(await issue(db,resetInput))!;
    expect(await consume(db,{...request,token:legacyVerify!.token})).toBe(true);
    expect(await consume(db,{...changed,token:oldReset.token})).toBe(false); // other-purpose sibling is stale
    await db.prepare("UPDATE users SET status='provisioned',email_verified=0").run();
    expect(await issue(db,{...input,purpose:"verify"})).toBeNull(); // no marker: cannot adopt admin invite
  } finally { await platform.dispose(); }
},60000);
