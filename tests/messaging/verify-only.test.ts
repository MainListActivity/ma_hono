import { drizzle } from "drizzle-orm/d1";
import { Hono } from "hono";
import { exportJWK, generateKeyPair, jwtVerify } from "jose";
import { readFile, readdir } from "node:fs/promises";
import { expect, it, vi } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createApp } from "../../src/app/app";
import { resolveMailOptions } from "../../src/app/mail-policy";
import { mountTransactionalEmailRoutes } from "../../src/app/transactional-email";
import { D1UserRepository } from "../../src/adapters/db/drizzle/runtime";
import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { createAccountEmailSignup, issueAccountEmailAction } from "../../src/domain/messaging/account-email";
import { sha256Base64Url } from "../../src/lib/hash";
import { mailFixture } from "./mail-policy-fixture";

const host = "auth.example.test";
const origin = "https://" + host;
const web = "https://l.example.test";
const issuer = "https://o.example.test/t/ck";
const redirectUri = web + "/auth/callback";
const environment = { ...mailFixture, EMAIL_MODE: "verify_only" };
const owner = { tenantId: "test-ck", userId: "test-owner" };
const recipient = "owner@example.test";
const open = (db: D1Database, fetcher: typeof fetch, extra = {}) =>
  resolveMailOptions({ ...environment, ...extra }, db, "example.test", undefined, fetcher);

it("verify_only is exact, ck only, honors a closed tenant list and fails closed on invalid QA pins", () => {
  const config = (values: Record<string, unknown>) => open({} as D1Database, fetch, values);
  expect(config({})?.mode).toBe("verify_only");
  const mixed = config({ EMAIL_LIVE_TENANTS: "other,ck" });
  expect(mixed?.mode === "verify_only" && [...mixed.tenants]).toEqual(["ck"]);
  for (const patch of [
    { EMAIL_LIVE_TENANTS: "other" }, { EMAIL_LIVE_TENANTS: "" }, { EMAIL_MODE: "verify-only" },
    { EMAIL_VERIFY_ONLY_QA_ONLY: true }, { EMAIL_VERIFY_ONLY_QA_ONLY: "" },
    { EMAIL_VERIFY_ONLY_QA_ONLY: "true", EMAIL_QA_RECIPIENT: recipient },
    { EMAIL_VERIFY_ONLY_QA_ONLY: "true", EMAIL_QA_PROOF_KEY: "wrong" },
    { EMAIL_VERIFY_ONLY_QA_ONLY: "true", EMAIL_QA_USER_ID: undefined },
  ]) expect(config(patch)).toBeUndefined();
  // The original QA policy is unchanged; only the new opt-in pilot admits an exact test-kit address.
  const EMAIL_QA_RECIPIENT = "qa-k-checkout@qa.example.test";
  expect(config({ EMAIL_MODE: "qa", EMAIL_QA_RECIPIENT })).toBeUndefined();
  const pilot = config({ EMAIL_VERIFY_ONLY_QA_ONLY: "true", EMAIL_QA_RECIPIENT });
  expect(pilot?.mode === "verify_only" && pilot.recipient?.email).toBe(EMAIL_QA_RECIPIENT);
});

it("real D1 and signed PKCE exchange: own email only, verified once without resetting credentials, off stops immediately", async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  try {
    const db = platform.env.DB;
    for (const name of (await readdir("drizzle/migrations")).filter(n => n.endsWith(".sql")).sort()) {
      await db.batch(unstable_splitSqlQuery(await readFile("drizzle/migrations/" + name, "utf8")).map(s => db.prepare(s)));
    }
    const other = { tenantId: owner.tenantId, userId: "another-user" };
    const qa = { tenantId: owner.tenantId, userId: mailFixture.EMAIL_QA_USER_ID };
    const qaEmail = "qa-k-checkout@qa.example.test";
    const dbUser = new D1UserRepository(drizzle(db));
    await db.batch([
      db.prepare("INSERT INTO tenants VALUES (?, 'ck','Fixture','active','0','0')").bind(owner.tenantId),
      ...[[owner.userId,recipient], [other.userId,"another@example.test"], [qa.userId,qaEmail]].map(([id,email]) =>
        db.prepare(`INSERT INTO users(id,tenant_id,email,email_verified,display_name,status,created_at,updated_at,kind)
          VALUES(?,?,?,0,'Fixture','active','0','0','human')`).bind(id, owner.tenantId, email)),
      db.prepare(`INSERT INTO user_password_credentials(id,tenant_id,user_id,password_hash,created_at,updated_at)
        VALUES('fixture-pwd',?,?,'unmodified-fixture','0','0')`).bind(owner.tenantId, owner.userId)
    ]);
    const tenant = { id: owner.tenantId, slug: "ck", displayName: "Fixture", status: "active" as const,
      issuers: [{ id: "issuer-ck", issuerType: "platform_path" as const, issuerUrl: issuer,
        domain: null, isPrimary: true, verificationStatus: "verified" as const }] };
    const send = vi.fn<typeof fetch>(async () => new Response(null, {status:200}));
    let session: typeof owner | null = null;
    const makeRoutes = (opts: ReturnType<typeof open>) => {
      const app = new Hono();
      mountTransactionalEmailRoutes(app, opts, host, dbUser, async slug => slug === "ck" ? tenant : null, () => session);
      return app;
    };
    const app = makeRoutes(open(db, send));
    const pilot = makeRoutes(open(db, send, { EMAIL_VERIFY_ONLY_QA_ONLY: "true", EMAIL_QA_RECIPIENT: qaEmail }));
    const off = makeRoutes(open(db, send, { EMAIL_MODE: "off" }));
    const shutdown = makeRoutes(open(db, send, { EMAIL_MODE: "off", EMAIL_LIVE_STOPPED_AT: new Date().toISOString().replace(/\.\d+Z$/, "Z") }));
    const live = makeRoutes(open(db, send, { EMAIL_MODE: "live" }));
    const base = origin + "/t/ck/email/";
    const post = (route: string, body: object, using = app, source = origin) => using.request(base + route, {
      method: "POST", headers: { Origin: source, "Content-Type": "application/json" }, body: JSON.stringify(body)
    });
    const resend = (body = {}, using = app) => post("verification/resend", body, using);
    const confirm = (token: string, using = app) => post("action/verify", { token }, using);
    const statusPath = base + "verification/resend/availability";
    const availability = (using = app, source = web) => using.request(statusPath, { headers: { Origin: source } });
    const available = await availability();
    expect(available.headers.get("Access-Control-Allow-Origin")).toBe(web);
    expect(available.headers.get("Cache-Control")).toBe("no-store");
    expect(await available.json()).toEqual({ available: true });
    expect((await availability(app, "https://unrelated.example.test")).headers.has("Access-Control-Allow-Origin")).toBe(false);
    expect(await (await availability(off)).json()).toEqual({ available: false });
    expect(await (await availability(pilot)).json()).toEqual({ available: false });
    expect((await app.request(origin + "/t/company/email/action/verify")).status).toBe(404);
    expect((await app.request(origin + "/t/company/email/verification/resend")).status).toBe(403);
    expect((await resend()).status).toBe(401);
    session = { ...owner, tenantId: "other-tenant" };
    expect((await resend()).status).toBe(401);
    session = owner;
    expect((await resend({ email: "another@example.test" })).status).toBe(400);
    expect((await resend({}, pilot)).status).toBe(403);
    expect((await resend({}, off)).status).toBe(403);
    expect((await post("verification/resend?ui_locales=en", {}, off)).status).toBe(403);
    expect((await post("verification/resend", {}, app, web)).status).toBe(400);
    expect(send).not.toHaveBeenCalled();

    const codes = new MemoryAuthorizationCodeRepository();
    const claims = new MemoryAccessTokenClaimsRepository();
    await claims.createMany([{ id: "c-verified", clientId: "local-web", tenantId: owner.tenantId,
      claimName: "email_verified", sourceType: "user_field", fixedValue: null, userField: "email_verified",
      hookField: null, createdAt: "0", updatedAt: "0" }]);
    const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
    const material = { key: { id: "key-ck", tenantId: owner.tenantId, kid: "kid-ck", alg: "RS256" as const,
      kty: "RSA" as const, status: "active" as const, publicJwk: await exportJWK(publicKey) }, privateJwk: await exportJWK(privateKey) };
    const issuerApp = createApp({ oidcHost: "o.example.test", authDomain: host, authorizationCodeRepository: codes,
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      tenantRepository: new MemoryTenantRepository([tenant]), userRepository: dbUser,
      clientRepository: new MemoryClientRepository([{ id: "local-web", tenantId: owner.tenantId,
        clientId: "test-web", clientName: "Test Web", applicationType: "web", grantTypes: ["authorization_code"],
        redirectUris: [redirectUri], responseTypes: ["code"], tokenEndpointAuthMethod: "none", clientSecretHash: null,
        trustLevel: "first_party_trusted", consentPolicy: "skip", clientProfile: "web", accessTokenAudience: null }]),
      accessTokenClaimsRepository: claims,
      totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32), signer: {
        ensureActiveSigningKeyMaterial: async () => material, loadActiveSigningKeyMaterial: async () => material
      } });
    async function mint() {
      const code = crypto.randomUUID(), verifier = "synthetic-local-pkce-verifier-for-verify-only";
      await codes.create({ id: code, tenantId: owner.tenantId, issuer, clientId: "test-web", userId: owner.userId,
        redirectUri, scope: "openid profile", resource: null, nonce: null,
        codeChallenge: await sha256Base64Url(verifier), codeChallengeMethod: "S256",
        tokenHash: await sha256Base64Url(code), expiresAt: new Date(Date.now() + 60000).toISOString(),
        consumedAt: null, createdAt: new Date().toISOString() });
      const response = await issuerApp.request(issuer + "/token", { method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({
          grant_type: "authorization_code", client_id: "test-web", redirect_uri: redirectUri, code, code_verifier: verifier
        }) });
      expect(response.status).toBe(200);
      const { access_token } = await response.json() as { access_token: string };
      return (await jwtVerify(access_token, publicKey, { issuer, audience: "test-web" })).payload;
    }
    expect(await mint()).toMatchObject({ sub: owner.userId, email_verified: false });
    expect((await post("verification/resend?ui_locales=en-GB", {})).status).toBe(202);
    expect(send).toHaveBeenCalledTimes(1);
    const mail = (index: number) => JSON.parse(String(send.mock.calls[index]![1]?.body));
    const tokenOf = (index: number) => new URLSearchParams(new URL(mail(index).text.split("\n")[2]).hash.slice(1)).get("token")!;
    expect(mail(0).to).toEqual([recipient]);
    const token = tokenOf(0);
    const link = new URL(mail(0).text.split("\n")[2]);
    expect(mail(0).subject).toBe("Verify your Jiji email address");
    expect(link.search).toBe("?ui_locales=en");
    expect(link.hash).toBe("#token=" + token);
    const english = await app.request(base + "action/verify" + link.search, { headers: { "Accept-Language": "zh-CN" } });
    expect(english.headers.get("Content-Language")).toBe("en");
    expect(await english.text()).toContain("Verify your sign-in email");
    const landing = await app.request(base + "action/verify");
    expect(landing.status).toBe(200);
    const html = await landing.text();
    expect(html).toContain("确认验证邮箱");
    expect(html).not.toContain('type="password"');
    expect(html).not.toContain(token);
    expect(landing.headers.get("Referrer-Policy")).toBe("no-referrer");
    expect((await confirm(token, off)).status).toBe(404);
    expect((await post("action/verify", { token, password: "no-reset" }, shutdown)).status).toBe(400);
    expect((await post("action/verify", { token, password: "no-reset" }, live)).status).toBe(400);
    expect((await post("action/verify", { token, password: "no-reset" })).status).toBe(400);
    expect((await post("action/verify", { token }, app, web)).status).toBe(400);
    session = null;
    expect((await confirm(token)).status).toBe(401);
    session = other;
    expect((await confirm(token)).status).toBe(400);
    session = owner;
    await db.prepare("UPDATE users SET email='moved@example.test' WHERE id=?").bind(owner.userId).run();
    expect((await confirm(token)).status).toBe(400);
    await db.prepare("UPDATE users SET email=? WHERE id=?").bind(recipient,owner.userId).run();
    await createAccountEmailSignup(db, { tenantId: owner.tenantId, email: "pending@example.test" });
    const enrollment = await issueAccountEmailAction(db, { tenantId: owner.tenantId, email: "pending@example.test", purpose:"verify" });
    expect(enrollment).not.toBeNull();
    expect((await confirm(enrollment!.token)).status).toBe(400);
    expect((await resend()).status).toBe(202);
    expect((await resend()).status).toBe(202);
    expect((await resend()).status).toBe(429);
    const secondToken = tokenOf(1);
    expect((await Promise.all([confirm(token), confirm(secondToken)])).map(res => res.status).sort()).toEqual([200,400]);
    expect((await confirm(token)).status).toBe(400);
    expect((await resend()).status).toBe(409);
    expect(await mint()).toMatchObject({ sub: owner.userId, email_verified: true });
    expect(await db.prepare("SELECT password_hash FROM user_password_credentials WHERE user_id=?").bind(owner.userId).first("password_hash")).toBe("unmodified-fixture");
    expect(await db.prepare("SELECT count(*) n FROM account_email_session_cutoffs").first("n")).toBe(0);
    expect(await db.prepare("SELECT email_verified FROM users WHERE id=?").bind(other.userId).first("email_verified")).toBe(0);
    expect(await db.prepare("SELECT daily FROM transactional_email_budget").first("daily")).toBe(3);

    session = qa;
    expect((await resend({}, pilot)).status).toBe(202);
    expect(mail(3).to).toEqual([qaEmail]);
    expect(mail(3).headers["X-QA-Proof"]).toMatch(/^\d{10}\.[0-9a-f]{64}$/u);
    session = other;
    expect((await confirm(tokenOf(3), pilot)).status).toBe(401);
    session = qa;
    expect((await confirm(tokenOf(3), pilot)).status).toBe(200);
    expect(send).toHaveBeenCalledTimes(4);
  } finally {
    await platform.dispose();
  }
}, 60_000);
