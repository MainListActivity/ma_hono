import { readFile, readdir } from "node:fs/promises";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { resolveMailOptions } from "../../src/app/mail-policy";
import { mailFixture } from "../messaging/mail-policy-fixture";
import { describe, expect, it, vi } from "vitest";
import type { TransactionalEmailOptions } from "../../src/app/transactional-email";

import { MemoryEmailSender } from "../../src/adapters/messaging/memory-email-sender";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import type { AuthenticationLoginChallengeRepository } from "../../src/domain/authentication/login-challenge-repository";
import type { ClientAuthMethodPolicy } from "../../src/domain/clients/types";
import type { LoginChallengeRepository } from "../../src/domain/authorization/repository";
import type { LoginChallenge } from "../../src/domain/authorization/types";
import { sha256Base64Url } from "../../src/lib/hash";

class TestLoginChallengeRepository
  implements LoginChallengeRepository, AuthenticationLoginChallengeRepository
{
  private readonly challenges: LoginChallenge[];

  constructor(initialChallenges: LoginChallenge[] = []) {
    this.challenges = [...initialChallenges];
  }

  async create(challenge: LoginChallenge): Promise<void> {
    this.challenges.push(challenge);
  }

  async consume(challengeId: string, consumedAt: string): Promise<boolean> {
    const challenge = this.challenges.find(
      (c) => c.id === challengeId && c.consumedAt === null
    );
    if (challenge !== undefined) {
      challenge.consumedAt = consumedAt;
      return true;
    }
    return false;
  }

  async findByTokenHash(tokenHash: string): Promise<LoginChallenge | null> {
    return (
      this.challenges.find((c) => c.tokenHash === tokenHash && c.consumedAt === null) ?? null
    );
  }

  async setMfaState(challengeId: string, authenticatedUserId: string, mfaState: LoginChallenge["mfaState"]): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) { c.authenticatedUserId = authenticatedUserId; c.mfaState = mfaState; }
  }

  async incrementMfaAttemptCount(challengeId: string): Promise<number> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (!c) return 0;
    c.mfaAttemptCount = (c.mfaAttemptCount ?? 0) + 1;
    return c.mfaAttemptCount;
  }

  async incrementEnrollmentAttemptCount(challengeId: string): Promise<number> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (!c) return 0;
    c.enrollmentAttemptCount = (c.enrollmentAttemptCount ?? 0) + 1;
    return c.enrollmentAttemptCount;
  }

  async satisfyMfa(challengeId: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) c.mfaState = "satisfied";
  }

  async setTotpEnrollmentSecret(challengeId: string, secretEncrypted: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) c.totpEnrollmentSecretEncrypted = secretEncrypted;
  }

  async completeEnrollment(challengeId: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) { c.mfaState = "satisfied"; c.totpEnrollmentSecretEncrypted = null; }
  }
}

const tenantRepository = new MemoryTenantRepository([
  {
    id: "tenant_acme",
    slug: "acme",
    displayName: "Acme Corp",
    status: "active",
    issuers: [
      {
        id: "issuer_platform_acme",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/acme",
        domain: null,
        isPrimary: true,
        verificationStatus: "verified"
      }
    ]
  }
]);

const buildChallenge = async (token: string, tenantId = "tenant_acme"): Promise<LoginChallenge> => ({
  id: `challenge_${token}`,
  tenantId,
  issuer: "https://idp.example.test/t/acme",
  clientId: "client_acme",
  redirectUri: "https://app.acme.test/callback",
  scope: "openid",
  state: "state",
  codeChallenge: "pkce",
  codeChallengeMethod: "S256",
  nonce: null,
  tokenHash: await sha256Base64Url(token),
  expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
  consumedAt: null,
  authenticatedUserId: null,
  mfaState: "none" as const,
  mfaAttemptCount: 0,
  enrollmentAttemptCount: 0,
  totpEnrollmentSecretEncrypted: null,
  createdAt: new Date().toISOString()
});

// The challenge uses clientId: "client_acme" (OAuth string).
// The client record maps that to UUID "client_acme_id" for policy lookups.
const clientRepository = new MemoryClientRepository([
  {
    id: "client_acme_id",
    tenantId: "tenant_acme",
    clientId: "client_acme",
    clientName: "Acme App",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://app.acme.test/callback"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: null,
    trustLevel: "first_party_trusted",
    consentPolicy: "skip",
    clientProfile: "web",
    accessTokenAudience: null
  }
]);

const makeApp = (
  challengeRepo: TestLoginChallengeRepository,
  policyRepo: MemoryClientAuthMethodPolicyRepository,
  transactionalEmail?: TransactionalEmailOptions,
  adminRepository?: MemoryAdminRepository,
  emailSender?: MemoryEmailSender,
  tenants = tenantRepository
) =>
  createApp({
    transactionalEmail,
    adminRepository,
    emailSender,
    authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
    browserSessionRepository: new MemoryUserSessionRepository(),
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    auditRepository: new MemoryAuditRepository(),
    tenantRepository: tenants,
    userRepository: new MemoryUserRepository({ policies: [] }),
    clientRepository,
    clientAuthMethodPolicyRepository: policyRepo,
    loginChallengeLookupRepository: challengeRepo,
    loginChallengeRepository: challengeRepo,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(7)
  });

const makePolicy = (
  overrides: Partial<Pick<ClientAuthMethodPolicy, "password" | "emailMagicLink" | "passkey">> = {}
): ClientAuthMethodPolicy => ({
  clientId: "client_acme_id",
  tenantId: "tenant_acme",
  password: { enabled: false, allowRegistration: false },
  emailMagicLink: { enabled: false, allowRegistration: false },
  passkey: { enabled: false, allowRegistration: false },
  google: { enabled: false },
  apple: { enabled: false },
  facebook: { enabled: false },
  wechat: { enabled: false },
  mfaRequired: false,
  ...overrides
});

describe("GET /login/:tenant/challenge-info", () => {
  it.each([
    ["?ui_locales=fr+EN-gb+zh-CN", "zh", "en"],
    ["?ui_locales=fr", "en-GB;q=0.5, zh-CN;q=0.9", "zh"],
    ["", "fr, en-GB;q=0.9, zh;q=0.5", "en"],
    ["", "*", "zh"]
  ])("reports the selected language even without a challenge (query %s, Accept-Language %s)", async (
    query, acceptLanguage, expected
  ) => {
    const app = makeApp(
      new TestLoginChallengeRepository(),
      new MemoryClientAuthMethodPolicyRepository()
    );
    const response = await app.request(`https://auth.example.test/login/acme/challenge-info${query}`, {
      headers: { "Accept-Language": acceptLanguage }
    });
    expect(response.status).toBe(400);
    expect(response.headers.get("Content-Language")).toBe(expected);
  });

  it("returns 400 when login_challenge is missing", async () => {
    const app = makeApp(
      new TestLoginChallengeRepository(),
      new MemoryClientAuthMethodPolicyRepository()
    );
    const res = await app.request(
      "https://auth.example.test/login/acme/challenge-info"
    );
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toMatchObject({ error: "missing_login_challenge" });
  });

  it("returns 400 when login_challenge token is not found", async () => {
    const app = makeApp(
      new TestLoginChallengeRepository(),
      new MemoryClientAuthMethodPolicyRepository()
    );
    const res = await app.request(
      "https://auth.example.test/login/acme/challenge-info?login_challenge=nonexistent"
    );
    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toMatchObject({ error: "invalid_login_challenge" });
  });

  it("returns 400 when login_challenge is expired", async () => {
    const token = "challenge-expired";
    const challenge = await buildChallenge(token);
    challenge.expiresAt = new Date(Date.now() - 1_000).toISOString();
    const app = makeApp(
      new TestLoginChallengeRepository([challenge]),
      new MemoryClientAuthMethodPolicyRepository()
    );

    const res = await app.request(
      `https://auth.example.test/login/acme/challenge-info?login_challenge=${token}`
    );

    expect(res.status).toBe(400);
    await expect(res.json()).resolves.toMatchObject({ error: "invalid_login_challenge" });
  });

  it("returns 404 when tenant slug is unknown", async () => {
    const token = "challenge-unknown-tenant";
    const challengeRepo = new TestLoginChallengeRepository([
      await buildChallenge(token)
    ]);
    const app = makeApp(
      challengeRepo,
      new MemoryClientAuthMethodPolicyRepository()
    );
    const res = await app.request(
      `https://auth.example.test/login/unknown-tenant/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(404);
  });

  it("returns tenant display name and all enabled methods", async () => {
    const token = "challenge-all-methods";
    const challengeRepo = new TestLoginChallengeRepository([
      await buildChallenge(token)
    ]);
    const policyRepo = new MemoryClientAuthMethodPolicyRepository();
    await policyRepo.create(makePolicy({
      password: { enabled: true, allowRegistration: false },
      emailMagicLink: { enabled: true, allowRegistration: false },
      passkey: { enabled: true, allowRegistration: false }
    }));
    const app = makeApp(challengeRepo, policyRepo, undefined, undefined, new MemoryEmailSender());
    const res = await app.request(
      `https://auth.example.test/login/acme/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(200);
    const body = await res.json() as {
      tenant_display_name: string;
      methods: { method: string; allow_registration: boolean }[];
    };
    expect(body.tenant_display_name).toBe("Acme Corp");
    const methodNames = body.methods.map((m) => m.method);
    expect(methodNames).toContain("password");
    expect(methodNames).toContain("magic_link");
    expect(methodNames).toContain("passkey");
    const withoutSender = await makeApp(challengeRepo, policyRepo)
      .request("https://auth.example.test/login/acme/challenge-info?login_challenge=" + token);
    expect(withoutSender.status).toBe(200);
    const missingSenderBody = await withoutSender.json() as {methods: {method:string}[]};
    expect(missingSenderBody.methods.map(method => method.method)).toEqual(["password","passkey"]);
  });

  it("returns only password method when only password is enabled", async () => {
    const token = "challenge-password-only";
    const challengeRepo = new TestLoginChallengeRepository([
      await buildChallenge(token)
    ]);
    const policyRepo = new MemoryClientAuthMethodPolicyRepository();
    await policyRepo.create(makePolicy({
      password: { enabled: true, allowRegistration: false }
    }));
    const app = makeApp(challengeRepo, policyRepo);
    const res = await app.request(
      `https://auth.example.test/login/acme/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { methods: { method: string; allow_registration: boolean }[] };
    expect(body.methods).toHaveLength(1);
    expect(body.methods[0].method).toBe("password");
  });

  it("returns empty methods when no policy exists for the client", async () => {
    const token = "challenge-no-policy";
    const challengeRepo = new TestLoginChallengeRepository([
      await buildChallenge(token)
    ]);
    const app = makeApp(
      challengeRepo,
      new MemoryClientAuthMethodPolicyRepository()
    );
    const res = await app.request(
      `https://auth.example.test/login/acme/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { methods: unknown[] };
    // No policy row → fail-safe deny-all → empty methods array
    expect(body.methods).toEqual([]);
  });

  it("includes allow_registration flag in method objects", async () => {
    const token = "challenge-allow-reg";
    const challengeRepo = new TestLoginChallengeRepository([
      await buildChallenge(token)
    ]);
    const policyRepo = new MemoryClientAuthMethodPolicyRepository();
    await policyRepo.create(makePolicy({
      password: { enabled: true, allowRegistration: true }
    }));
    const app = makeApp(challengeRepo, policyRepo);
    const res = await app.request(
      `https://auth.example.test/login/acme/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(200);
    const body = await res.json() as { methods: { method: string; allow_registration: boolean }[] };
    const passwordMethod = body.methods.find((m) => m.method === "password");
    expect(passwordMethod).toBeDefined();
    expect(passwordMethod?.allow_registration).toBe(true);
  });
});

it("carries the signup UI language and negotiates reset without exposing whether the address exists", async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  const db = platform.env.DB;
  try {
    for (const name of (await readdir("drizzle/migrations")).filter(n => n.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(s => db.prepare(s)));
    }
    await db.prepare("INSERT INTO tenants VALUES ('tenant_acme','acme','Fixture','active','0','0')").run();
    const raw = "mail-locale-challenge";
    const repo = new TestLoginChallengeRepository([await buildChallenge(raw)]);
    const policies = new MemoryClientAuthMethodPolicyRepository();
    await policies.create(makePolicy({ password: { enabled: true, allowRegistration: true } }));
    const provider = vi.fn<typeof fetch>(async () => new Response());
    const mail = resolveMailOptions({ ...mailFixture, EMAIL_MODE: "live", EMAIL_LIVE_TENANTS: "acme" },
      db, "example.test", undefined, provider);
    const app = makeApp(repo, policies, mail);
    const origin = "https://auth.example.test";
    const post = (route: string, body: object, language = "zh") => app.request(origin + "/t/acme/" + route, {
      method: "POST", headers: { Origin: origin, "Content-Type": "application/json", "Accept-Language": language },
      body: JSON.stringify(body)
    });
    const email = "signup@example.test";
    const signup = () => post("register?ui_locales=fr+en-GB+zh", { email, login_challenge: raw });
    for (const response of [await signup(), await signup()]) {
      expect(response.status).toBe(202);
      expect(await response.json()).toEqual({ accepted: true });
      expect(response.headers.get("Set-Cookie")).toBeNull();
    }
    expect(provider).toHaveBeenCalledTimes(1);
    const message = (index: number) => JSON.parse(String(provider.mock.calls[index]![1]?.body));
    expect(message(0).subject).toBe("Verify your Jiji email address");
    const url = new URL(message(0).text.split("\n")[2]);
    expect(url.search).toBe("?ui_locales=en");
    const landing = await app.request(origin + "/t/acme/email/action/verify" + url.search, { headers: { "Accept-Language": "zh" } });
    expect(await landing.text()).toContain("Verify your email and set a password");
    const token = new URLSearchParams(url.hash.slice(1)).get("token");
    expect((await post("email/action/verify", { token, password: "fixture-secure-password" })).status).toBe(200);
    for (const to of [email, "unknown@example.test"]) {
      const response = await post("email/password/request?ui_locales=fr", { email: to }, "zh;q=0.3, en-US;q=0.9");
      expect(response.status).toBe(202);
      expect(await response.json()).toEqual({ accepted: true });
    }
    expect(provider).toHaveBeenCalledTimes(2);
    expect(message(1).subject).toBe("Reset your Jiji password");
    expect(message(1).text).toContain("/reset?ui_locales=en#token=");
    const invalid = encodeURIComponent("<script>unsafe()</script>");
    expect((await post("email/password/request?ui_locales=" + invalid, { email }, "*")).status).toBe(202);
    // A different locale cannot bypass the 3/hour address cap or change the public acknowledgement.
    expect(provider).toHaveBeenCalledTimes(2);
    expect((await post("register?ui_locales=" + invalid,
      { login_challenge: raw, email: "second@example.test" }, "*")).status).toBe(202);
    expect(message(2).subject).toBe("验证你的吉吉账户邮箱");
    expect(message(2).text).toContain("/verify?ui_locales=zh#token=");
    expect(JSON.stringify(message(2))).not.toContain("unsafe");
    for (const [action, title] of [["reset", "Reset your password"], ["invite", "Accept your invitation"]]) {
      const page = await app.request(origin + "/t/acme/email/action/" + action + "?ui_locales=" + invalid,
        { headers: { "Accept-Language": "en" } });
      const html = await page.text();
      expect(html).toContain("<h1>" + title + "</h1>");
      expect(html).not.toContain("unsafe");
      expect(html).not.toMatch(/\p{Script=Han}/u);
    }
  } finally {
    await platform.dispose();
  }
}, 60_000);

it("D63 gates the new API and never makes a registration session before email confirmation", async () => {
  const raw = "d63-signup-challenge";
  const challenge = await buildChallenge(raw);
  const repo = new TestLoginChallengeRepository([challenge]);
  const policies = new MemoryClientAuthMethodPolicyRepository();
  await policies.create(makePolicy({ password: { enabled: true, allowRegistration: true } }));
  const origin = "https://auth.example.test";
  const challengeInfo = origin + "/login/acme/challenge-info?login_challenge=" + raw;
  const off = makeApp(repo, policies);
  expect(await (await off.request(challengeInfo)).json()).not.toHaveProperty("transactional_email_available");
  expect((await off.request(origin + "/t/acme/email/action/verify")).status).toBe(404);
  const send = vi.fn(async () => "sent" as const);
  const run = vi.fn(async () => false); // the same public response even for a throttled/unknown request
  const excluded = makeApp(repo, policies, {mode: "live", tenants: new Set(["ck"]),
    db: {} as D1Database, transport: { allowRequest: run, checkRequest: async () => "limited", send }});
  expect(await (await excluded.request(challengeInfo)).json()).not.toHaveProperty("transactional_email_available");
  const on = makeApp(repo, policies, {mode: "live", tenants: new Set(["acme"]), db: {} as D1Database, transport: { allowRequest: run, checkRequest: async () => "limited", send }});
  expect(await (await on.request(challengeInfo)).json()).toHaveProperty("transactional_email_available", true);
  const response = await on.request(origin + "/t/acme/register", {
    method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ login_challenge: raw, email: "fixture@example.test" })
  });
  expect(response.status).toBe(202);
  expect(response.headers.get("set-cookie")).toBe(null);
  expect(await response.json()).toEqual({accepted:true});
  expect(send).not.toHaveBeenCalled();
});

it.each([
  ["legacy", "acme"], ["off", "acme"], ["qa", "acme"], ["live", "acme"], ["empty", "acme"],
  ["off", "ck"], ["verify_only", "ck"], ["verify_only", "acme"]
] as const)("D63 %s keeps normal password registration, login UI and manual invitation behavior in %s", async (mode, slug) => {
  const raw = "fixture-password-signup";
  const issuer = "https://idp.example.test/t/" + slug;
  const repo = new TestLoginChallengeRepository([{ ...await buildChallenge(raw), issuer }]);
  const policies = new MemoryClientAuthMethodPolicyRepository();
  await policies.create(makePolicy({ password: { enabled: true, allowRegistration: true } }));
  const origin = "https://auth.example.test";
  const provider = vi.fn<typeof fetch>(async () => new Response());
  const prepare = vi.fn();
  const mail = mode === "legacy" ? undefined : resolveMailOptions({
    ...mailFixture, EMAIL_MODE: mode === "empty" ? "live" : mode,
    ...(mode === "empty" ? { EMAIL_LIVE_TENANTS: "" } : {})
  },
    { prepare } as unknown as D1Database, "example.test", undefined, provider);
  expect(mail?.mode).toBe(mode === "qa" || mode === "live" || mode === "verify_only" ? mode : undefined);
  const adminToken = crypto.randomUUID();
  const admin = new MemoryAdminRepository({ sessions: [{
    id: "session", adminUserId: "administrator", sessionTokenHash: await sha256Base64Url(adminToken),
    expiresAt: new Date(Date.now() + 60_000).toISOString()
  }] });
  const tenant = (await tenantRepository.findById("tenant_acme"))!;
  const tenants = new MemoryTenantRepository([{ ...tenant, slug, issuers: tenant.issuers.map(value => ({
    ...value, issuerUrl: issuer
  })) }]);
  const app = makeApp(repo, policies, mail, admin, undefined, tenants);
  const info = await app.request(origin + "/login/" + slug + "/challenge-info?login_challenge=" + raw);
  expect(info.status).toBe(200);
  expect(await info.json()).not.toHaveProperty("transactional_email_available");
  const post = (path: string, data: object) => app.request(origin + path, {
    method: "POST", headers: { Origin: origin, "Content-Type": "application/json",
      ...(path.startsWith("/admin/") ? { Authorization: "Bearer " + adminToken } : {}) },
    body: JSON.stringify(data)
  });
  expect((await app.request(origin + "/t/" + slug + "/email/action/verify")).status)
    .toBe(mode === "verify_only" && slug === "ck" ? 200 : 404);
  if (mode === "empty") expect((await app.request(origin + "/t/ck/email/action/verify")).status).toBe(404);
  const registration = { login_challenge: raw, email: "ordinary@example.test" };
  expect((await post("/t/" + slug + "/register", registration)).status).toBe(400);
  const result = await post("/t/" + slug + "/register", { ...registration, password: "fixture-password" });
  expect(result.status).toBe(200);
  expect(result.headers.get("set-cookie")).toContain("user_session=");
  expect((await post("/t/" + slug + "/email/password/request", registration)).status).toBe(404);
  for (const kind of ["reset", "invite"]) {
    const path = origin + "/t/" + slug + "/email/action/" + kind;
    const landing = await app.request(path);
    if (kind === "invite" && mode !== "live") {
      expect(landing.status).toBe(200);
      expect(await landing.text()).toContain('role="status"');
    } else expect(landing.status).toBe(404);
    expect((await post(path.slice(origin.length), registration)).status).toBe(404);
  }
  const invite = { email: "invitee@example.test", display_name: "Invitee" };
  const users = "/admin/tenants/tenant_acme/users";
  const denied = await post(users, { ...invite, send_invitation: true });
  expect(denied.status).toBe(409);
  expect(await denied.json()).toEqual({ error: "email_delivery_disabled" });
  expect((await post(users, invite)).status).toBe(201);
  expect(provider).not.toHaveBeenCalled();
  expect(prepare).not.toHaveBeenCalled();
});
