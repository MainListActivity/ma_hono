import { readFile, readdir } from "node:fs/promises";
import { setTimeout } from "node:timers/promises";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { expect, it, vi } from "vitest";
import worker from "../../src/index";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { readRuntimeConfig } from "../../src/config/env";
import { loginFlowTimingEvent } from "../../src/lib/login-flow-timing";

const ctx = { waitUntil: () => undefined } as unknown as ExecutionContext;
const appOrigin = "https://app.fixture.test";
const rootDomain = "fixture.test";
const slug = "redacted-tenant";
const oidc = "https://o." + rootDomain;
const auth = "https://auth." + rootDomain;
const clientId = "redacted-client";
const tenantId = "tenant-fixture";
const callback = appOrigin + "/cb";
const state = "never-log-this-fixture-state";
const eligibility = "never-log-this-cookie";

// Execute actual SQLite via the isolated D1 binding, injecting a local delay
// only before its challenge write. No actual auth traffic or remote bindings.
function delayedChallengeWrite(db: D1Database): D1Database {
  const delay = (st: D1PreparedStatement): D1PreparedStatement => new Proxy(st, {
    get(target, key, receiver) {
      if (key === "bind") return (...params: unknown[]) => delay(target.bind(...params));
      if (key === "run") return async () => {
        await setTimeout(80);
        return target.run();
      };
      return Reflect.get(target, key, receiver);
    }
  });
  return new Proxy(db, {
    get(target, key, receiver) {
      if (key === "prepare") return (sql: string) => {
        const st = target.prepare(sql);
        return /^insert into "login_challenges"/iu.test(sql) ? delay(st) : st;
      };
      const value = Reflect.get(target, key, receiver) as unknown;
      return typeof value === "function" ? value.bind(target) : value;
    }
  });
}

it("keeps the real anonymous redirect and no-store guards, and attributes a delayed D1 challenge write locally", async () => {
  const platform = await getPlatformProxy<Record<string, unknown>>({ persist: false });
  const info = vi.spyOn(console, "info").mockImplementation(() => undefined);
  try {
    const db = platform.env.DB as D1Database;
    for (const name of (await readdir("drizzle/migrations")).filter(name => name.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(line => db.prepare(line)));
    }
    await db.batch(Object.entries({
      admin_bootstrap_password_hash: "fixture",
      admin_whitelist: "never-log-this-fixture-account@fixture.test",
      management_api_token: "never-log-this-fixture-token",
      root_domain: rootDomain
    }).map(([key, value]) => db.prepare(
      "INSERT INTO platform_config(key, value, updated_at) VALUES (?, ?, ?)"
    ).bind(key, value, "2000-01-01")));
    const repo = await createRuntimeRepositories(readRuntimeConfig(platform.env));
    await repo.tenantRepository.create({
      id: tenantId, slug, displayName: "Local fixture tenant", status: "active",
      issuers: [{
        id: "fixture-issuer", issuerType: "platform_path", issuerUrl: oidc + "/t/" + slug,
        domain: null, isPrimary: true, verificationStatus: "verified"
      }]
    });
    await repo.clientRepository.create({
      id: "client_uuid", tenantId, clientId, clientName: "Local fixture client", applicationType: "web",
      grantTypes: ["authorization_code"], redirectUris: [callback], responseTypes: ["code"],
      tokenEndpointAuthMethod: "none", clientSecretHash: null, trustLevel: "first_party_trusted",
      consentPolicy: "skip", clientProfile: "web", accessTokenAudience: null
    });
    await repo.clientAuthMethodPolicyRepository.create({
      clientId: "client_uuid", tenantId, mfaRequired: false,
      password: { enabled: true, allowRegistration: false },
      emailMagicLink: { enabled: false, allowRegistration: false },
      passkey: { enabled: false, allowRegistration: false },
      google: { enabled: false }, apple: { enabled: false }, facebook: { enabled: false }, wechat: { enabled: false }
    });
    const env = { ...platform.env, DB: delayedChallengeWrite(db) };
    const query = new URLSearchParams({
      client_id: clientId, redirect_uri: callback, response_type: "code", scope: "openid",
      code_challenge: "a".repeat(43), code_challenge_method: "S256", state, ui_locales: "en"
    });
    const get = (url: string, cookie?: string) => worker.fetch(new Request(url, {
      headers: cookie ? { cookie: "user_session=" + cookie } : {}
    }), env, ctx);
    const bridge = await get(oidc + "/t/" + slug + "/authorize?" + query);
    expect(bridge.status).toBe(302);
    const apiUrl = auth + "/api/t/" + slug + "/authorize?" + query;
    expect(bridge.headers.get("Location")).toBe(apiUrl);
    const author = await get(apiUrl);
    expect(author.status).toBe(302);
    expect(author.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    const challengeUrl = new URL(author.headers.get("Location")!);
    expect(challengeUrl.origin).toBe(auth);
    expect(challengeUrl.pathname).toBe("/login/" + slug);
    const challenge = challengeUrl.searchParams.get("login_challenge");
    expect(challenge).toBeTruthy();
    const infoPath = auth + "/api/login/" + slug + "/challenge-info";
    const allowed = await get(infoPath + challengeUrl.search);
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toMatchObject({ methods: [{ method: "password", allow_registration: false }] });
    expect(allowed.headers.get("Content-Language")).toBe("en");
    const missing = await get(infoPath);
    expect(await missing.json()).toEqual({ error: "missing_login_challenge" });
    expect(missing.status).toBe(400);
    const invalid = await get(apiUrl.replace(encodeURIComponent(callback), encodeURIComponent(appOrigin + "/not-configured")));
    expect(invalid.status).toBe(400);
    expect(invalid.headers.get("Location")).toBeNull();
    const withCookie = await get(apiUrl, eligibility);
    expect(withCookie.status).toBe(302);
    for (const result of [bridge, author, allowed, missing, invalid, withCookie]) {
      expect(result.headers.get("Cache-Control")).toBe("no-store");
      expect(result.headers.get("Server-Timing")).toBeNull();
    }

    const summaries = info.mock.calls.map(args => args[0]).filter(row =>
      row?.event === loginFlowTimingEvent && row?.phase === "finished");
    expect(summaries.map(row => [row.route, row.result])).toEqual([
      ["issuer_authorize", "redirect"], ["browser_authorize", "redirect"],
      ["challenge_info", "ok"], ["challenge_info", "rejected"],
      ["browser_authorize", "rejected"], ["browser_authorize", "redirect"]
    ]);
    expect(summaries[0].stages.platform_d1.calls).toBe(1);
    expect(summaries[1].stages.platform_d1.calls).toBe(0);
    expect(summaries[1].stages.policy_d1.calls).toBe(2);
    expect(summaries[1].stages.session_kv_read.calls).toBe(0);
    expect(summaries[1].stages.challenge_d1_write.calls).toBe(1);
    expect(summaries[1].stages.challenge_d1_write.ms).toBeGreaterThanOrEqual(70);
    expect(summaries[1].handler_ms).toBeGreaterThanOrEqual(summaries[1].stages.challenge_d1_write.ms);
    expect(summaries[2].stages.challenge_d1_read.calls).toBe(1);
    expect(summaries[2].stages.policy_wait.calls).toBeGreaterThan(summaries[2].stages.policy_d1.calls);
    expect(summaries[3].stages.challenge_d1_read.calls).toBe(0);
    expect(summaries[4].stages.challenge_d1_write.calls).toBe(0);
    expect(summaries[5].stages.session_kv_read.calls).toBe(1);
    const explicitDebug = await worker.fetch(new Request(infoPath + challengeUrl.search), {
      ...env, SERVER_TIMING_DETAIL: "1"
    }, ctx);
    const header = explicitDebug.headers.get("Server-Timing") ?? "";
    expect(header).toContain("cfg.platform;dur=");
    expect(header).not.toMatch(/cfg\.platform-d1|wait\.tenant|io\.session/u);
    const log = JSON.stringify(info.mock.calls);
    for (const privateValue of [slug, rootDomain, tenantId, clientId, state, challenge, eligibility,
      "never-log-this-fixture-account", "never-log-this-fixture-token"]) {
      expect(log).not.toContain(privateValue!);
    }
  } finally {
    info.mockRestore();
    await platform.dispose();
  }
}, 60_000);
