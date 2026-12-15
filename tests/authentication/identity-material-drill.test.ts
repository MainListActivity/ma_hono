// Synthetic only: fresh local Wrangler bindings, no production route or remote storage.
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { Decrypter, Encrypter, generateIdentity, identityToRecipient } from "age-encryption";
import { importJWK, jwtVerify, SignJWT, type JWK } from "jose";
import { expect, it } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import worker from "../../src/index";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { encryptTotpSecret } from "../../src/adapters/auth/totp/totp-crypto";
import { readRuntimeConfig } from "../../src/config/env";
import { readRecoveryInventory } from "../../src/adapters/db/drizzle/recovery-inventory";
import { createIdentityMaterialExport, signerMetadataSha256 } from "../../src/domain/keys/identity-material-export";
import { generateTotpCode, generateTotpSecret } from "../../src/domain/mfa/totp-service";
import { hashPassword } from "../../src/domain/users/passwords";
import { sha256Base64Url } from "../../src/lib/hash";

const local = async () => {
  const platform = await getPlatformProxy<{ DB: D1Database; KEY_MATERIAL_R2: R2Bucket;
    USER_SESSIONS_KV: KVNamespace }>({ persist: false, remoteBindings: false });
  const { env } = platform;
  const db = env.DB;
  for (const f of (await readdir("drizzle/migrations")).filter(f => f.endsWith(".sql")).sort()) {
    const sql = await readFile("drizzle/migrations/" + f, "utf8");
    await db.batch(unstable_splitSqlQuery(sql).map(s => db.prepare(s)));
  }
  const repos = await createRuntimeRepositories(readRuntimeConfig(env));
  const post = (path: string, body: string | URLSearchParams, cookie = "") =>
    worker.fetch(new Request("https://auth.example.test/api/" + path, {
      method: "POST", headers: { cookie, origin: "https://auth.example.test",
        "content-type": typeof body === "string" ? "application/json" : "application/x-www-form-urlencoded" },
      body
    }), env, platform.ctx as ExecutionContext);
  return { db, bucket: env.KEY_MATERIAL_R2, kv: env.USER_SESSIONS_KV, repos, post, dispose: platform.dispose };
};

it("restores synthetic D1 + age R2 set: old and new signatures, stale cookie rejection and password + original TOTP", async () => {
  const source = await local();
  try {
    const { db, repos, bucket, kv } = source;
    const now = new Date().toISOString();
    const password = crypto.randomUUID();
    const issuer = "https://o.example.test/t/example";
    const redirectUri = "https://app.example.test/callback";
    await db.batch([
      db.prepare("INSERT INTO platform_config VALUES ('root_domain','example.test',?), ('management_api_token','',?), ('admin_bootstrap_password_hash','',?), ('admin_whitelist','',?)").bind(now,now,now,now),
      db.prepare("INSERT INTO tenants VALUES ('t','example','Example','active',?,?)").bind(now,now),
      db.prepare("INSERT INTO tenant_issuers VALUES ('i','t','platform_path',?,NULL,1,'verified',NULL,?,?)").bind(issuer,now,now),
      db.prepare("INSERT INTO users (id,tenant_id,email,email_verified,username,display_name,status,created_at,updated_at) VALUES ('u','t','fixture@example.test',1,'fixture','Fixture','active',?,?)").bind(now,now),
      db.prepare("INSERT INTO user_password_credentials VALUES ('p','t','u',?,?,?)").bind(await hashPassword(password),now,now)
    ]);
    await repos.clientRepository.create({id:"c", tenantId:"t", clientId:"app", clientName:"App",
      applicationType:"web", grantTypes:["authorization_code"], redirectUris:[redirectUri], responseTypes:["code"],
      tokenEndpointAuthMethod:"none", clientSecretHash:null, trustLevel:"first_party_trusted", consentPolicy:"skip",
      clientProfile:"web", accessTokenAudience:null});
    await repos.clientAuthMethodPolicyRepository.create({clientId:"c", tenantId:"t", mfaRequired:true,
      password:{enabled:true,allowRegistration:false}, emailMagicLink:{enabled:false,allowRegistration:false},
      passkey:{enabled:false,allowRegistration:false}, google:{enabled:false}, apple:{enabled:false},
      facebook:{enabled:false}, wechat:{enabled:false}});
    const original = await repos.signer.ensureActiveSigningKeyMaterial("t");
    const kid = original.key.kid;
    const sign = async (jwk:JWK) => new SignJWT({ sub:"u" }).setProtectedHeader({alg:"RS256", kid})
      .setIssuer(issuer).setExpirationTime("10m").sign(await importJWK(jwk, "RS256"));
    const oldJwt = await sign(original.privateJwk);
    const seed = generateTotpSecret();
    const totpKey = crypto.getRandomValues(new Uint8Array(32));
    await bucket.put("totp-encryption-key", totpKey.buffer);
    await repos.totpRepository.create({id:"m",tenantId:"t",userId:"u",algorithm:"SHA1",digits:6,period:30,
      secretEncrypted:await encryptTotpSecret(seed,totpKey), lastUsedWindow:0, enrolledAt:now,createdAt:now});
    const stale = crypto.randomUUID();
    const tokenHash = await sha256Base64Url(stale);
    await kv.put("user_session:"+tokenHash, JSON.stringify({id:"s",tenantId:"t",userId:"u",tokenHash,
      expiresAt:new Date(Date.now()+600000).toISOString(),createdAt:now}));
    const probe = (p:typeof source, cookie:string) => p.post("passkey/example/enroll/start","{}",cookie);
    expect((await probe(source,"user_session="+stale)).status).toBe(200);

    // Logical fixture snapshot. Copy only durable identity rows, never KV or session challenges.
    const tables = ["platform_config","tenants","tenant_issuers","users","user_password_credentials",
      "oidc_clients","client_auth_method_policies","signing_keys","totp_credentials"];
    const inserts:string[] = [];
    for (const table of tables) {
      const cols = (await db.prepare("PRAGMA table_info("+table+")").all<{name:string}>()).results.map(c=>c.name);
      const values = (await db.prepare("SELECT "+cols.map(c=>"quote("+c+")").join(",")+" FROM "+table).raw<string[]>());
      for (const row of values) inserts.push((table === "platform_config" ? "INSERT OR REPLACE INTO " : "INSERT INTO ")+table+" ("+cols.join(",")+") VALUES ("+row.join(",")+")");
    }
    const identity = await generateIdentity();
    const recipient = await identityToRecipient(identity);
    const encrypt = new Encrypter();
    encrypt.addRecipient(recipient);
    const sql = await encrypt.encrypt(inserts.join(";\n"));
    const ref = {object:"idp-d1-20260101T000000Z.sql.age",sha256:createHash("sha256").update(sql).digest("hex")};
    const encrypted = await createIdentityMaterialExport({inventory:()=>readRecoveryInventory(db),bucket,recipient})(ref);
    const decrypt = new Decrypter();
    decrypt.addIdentity(identity);
    const target = await local();
    try {
      expect((await target.kv.list()).keys.length).toBe(0);
      expect((await target.bucket.list()).objects.length).toBe(0);
      const set = JSON.parse(await decrypt.decrypt(encrypted,"text"));
      expect(set.version).toBe(1);
      expect(set.d1_snapshot).toEqual(ref);
      const restoredSql = await decrypt.decrypt(sql,"text");
      await target.db.batch(unstable_splitSqlQuery(restoredSql).map(s=>target.db.prepare(s)));
      const restored = await readRecoveryInventory(target.db);
      expect(await signerMetadataSha256(restored.signing_keys)).toBe(set.signer_metadata_sha256);
      expect(restored.has_totp_credentials).toBe(true);
      expect(set.signing_keys.length).toBe(1);
      expect(set.signing_keys[0].ref).toBe(restored.signing_keys[0].ref);
      await target.bucket.put(restored.signing_keys[0].ref, JSON.stringify(set.signing_keys[0].private_jwk));
      await target.bucket.put("totp-encryption-key", Uint8Array.from(Buffer.from(set.totp_encryption_key_b64,"base64")).buffer);
      const recovered = await target.repos.signer.loadActiveSigningKeyMaterial("t");
      if (!recovered) throw new Error("missing recovered signer");
      expect(recovered.key.kid).toBe(kid);
      for (const [token,pub] of [[oldJwt,recovered.key.publicJwk],[await sign(recovered.privateJwk),original.key.publicJwk]] as const) {
        const verified = await jwtVerify(token,await importJWK(pub,"RS256"),{issuer,algorithms:["RS256"]});
        expect(verified.protectedHeader.kid).toBe(kid);
        expect(verified.payload.sub).toBe("u");
      }
      expect((await probe(target,"user_session="+stale)).status).toBe(401);
      const challenge = crypto.randomUUID();
      await target.repos.loginChallengeRepository.create({id:crypto.randomUUID(),tenantId:"t",issuer,
        clientId:"app",redirectUri,scope:"openid",state:"fixture",codeChallenge:"x".repeat(43),codeChallengeMethod:"S256",
        nonce:null,tokenHash:await sha256Base64Url(challenge),expiresAt:new Date(Date.now()+300000).toISOString(),
        consumedAt:null,authenticatedUserId:null,mfaState:"none",mfaAttemptCount:0,enrollmentAttemptCount:0,
        totpEnrollmentSecretEncrypted:null,createdAt:now});
      const login = await target.post("login/example/password",new URLSearchParams({login_challenge:challenge,username:"fixture",password}));
      expect(login.status).toBe(200);
      expect((await login.json() as {mfa_state:string}).mfa_state).toBe("pending_totp");
      const code = await generateTotpCode(seed,Math.floor(Date.now()/30000));
      const mfa = await target.post("login/example/mfa/totp/verify",JSON.stringify({login_challenge:challenge,code}));
      expect([200,302]).toContain(mfa.status);
      const cookie = mfa.headers.get("set-cookie")?.split(";")[0];
      if (!cookie?.startsWith("user_session=")) throw new Error("missing fresh session");
      expect((await probe(target,cookie)).status).toBe(200);
    } finally { await target.dispose(); }
  } finally { await source.dispose(); }
},60000);
