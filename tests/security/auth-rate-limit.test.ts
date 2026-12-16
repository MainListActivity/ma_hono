import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { MemoryEmailSender } from "../../src/adapters/messaging/memory-email-sender";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { createApp } from "../../src/app/app";
import { createD1AuthRateLimiter, createMemoryAuthRateLimiter, type AuthRateLimitAction, type AuthRateLimiter } from "../../src/domain/security/auth-rate-limit";

const tenantRepository = new MemoryTenantRepository([{
  id: "tenant_acme",
  slug: "acme",
  displayName: "Acme",
  status: "active",
  issuers: [{
    id: "issuer_platform_acme",
    issuerType: "platform_path",
    issuerUrl: "https://idp.example.test/t/acme",
    domain: null,
    isPrimary: true,
    verificationStatus: "verified"
  }]
}]);

function appWithLimiter(limiter: AuthRateLimiter, enabled = true) {
  return createApp({
    authRateLimiter: limiter,
    ...(enabled ? { emailSender: new MemoryEmailSender() } : {}),
    tenantRepository,
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "fixture-management-token",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(7)
  });
}

function wrapSqlite(sql: DatabaseSync) {
  const stmt = (q: string, values: (string | number)[] = []) => ({
    bind: (...args: (string | number)[]) => stmt(q, args),
    first: (column?: string) => {
      const row = sql.prepare(q).get(...values) as Record<string, unknown> | undefined;
      return column === undefined ? row : row?.[column];
    },
    run: () => ({ meta: { changes: Number(sql.prepare(q).run(...values).changes) } })
  });
  return {
    prepare: stmt,
    batch: (statements: ReturnType<typeof stmt>[]) => {
      sql.exec("BEGIN");
      try { const results = statements.map((s) => s.run()); sql.exec("COMMIT"); return results; }
      catch (error) { sql.exec("ROLLBACK"); throw error; }
    }
  } as unknown as D1Database;
}

function denyingLimiter(calls: AuthRateLimitAction[]): AuthRateLimiter {
  return {
    admit: async (action) => { calls.push(action); return false; },
    allow: async (action) => { calls.push(action); return false; },
    record: async () => undefined
  };
}

describe("auth endpoint rate-limit wiring", () => {
  it.each([
    ["password_login", "/login/acme/password", { login_challenge: "c", username: "alice", password: "wrong" }],
    ["magic_link_request", "/login/acme/magic-link/request", { login_challenge: "c", email: "alice@example.test" }],
    ["token_exchange", "/t/acme/token", { grant_type: "authorization_code", client_id: "client", code: "bad" }]
  ] as const)("%s returns 429 before doing credential work when limited", async (action, path, fields) => {
    const calls: AuthRateLimitAction[] = [];
    const app = appWithLimiter(denyingLimiter(calls));
    const response = await app.request(`https://idp.example.test${path}`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "cf-connecting-ip": "192.0.2.10" },
      body: new URLSearchParams(fields)
    });
    expect(response.status).toBe(429);
    expect(await response.json()).toEqual({ error: "too_many_requests" });
    expect(calls).toEqual([action]);
  });

  it("missing D1 schema stays fail-closed with fixed 503 rather than a raw error or false 429", async () => {
    const sql = new DatabaseSync(":memory:");
    const limiter = createD1AuthRateLimiter(wrapSqlite(sql), "fictional");
    const app = appWithLimiter(limiter);
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      for (const [path, operation] of [
        ["/login/acme/password", "password_login"],
        ["/login/acme/magic-link/request", "magic_link_request"],
        ["/t/acme/token", "token_exchange"]
      ] as const) {
        const response = await app.request("https://idp.example.test" + path, { method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ login_challenge:"private-fixture",email:"other@example.invalid",password:"secret-fixture" }) });
        expect(response.status).toBe(503);
        expect(await response.json()).toEqual({ error: "temporarily_unavailable" });
        expect(response.headers.get("cache-control")).toContain("no-store");
        expect(warn).toHaveBeenCalledWith("[idp-auth-availability]", {
          operation, stage:"limit_check", reason:"rate_limit_schema_missing"
        });
      }
      expect(JSON.stringify(warn.mock.calls)).not.toMatch(/private-fixture|secret-fixture|other@example/);
    } finally { warn.mockRestore(); sql.close(); }
  });

  it("missing magic-link sender short-circuits before limiter and any account-dependent response", async () => {
    const calls: AuthRateLimitAction[] = [];
    const app = appWithLimiter(denyingLimiter(calls), false);
    for (const email of ["known@example.invalid", "another@example.invalid", ""]) {
      const response = await app.request("https://idp.example.test/login/acme/magic-link/request", {
        method: "POST", headers: { "content-type":"application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email, login_challenge:"unused" })
      });
      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({ error: "email_delivery_unavailable" });
    }
    expect(calls).toEqual([]);
  });

  it("register returns 429 when limited", async () => {
    const calls: AuthRateLimitAction[] = [];
    const app = appWithLimiter(denyingLimiter(calls));
    const response = await app.request("https://idp.example.test/t/acme/register", {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "192.0.2.10" },
      body: JSON.stringify({ login_challenge: "c", email: "alice@example.test", password: "password-long-enough" })
    });
    expect(response.status).toBe(429);
    expect(calls).toEqual(["register"]);
  });
});

describe("auth rate limiter policy", () => {
  it("enforces per-account and per-IP rolling hourly thresholds", async () => {
    let now = Date.UTC(2026, 0, 1, 12);
    const limiter = createMemoryAuthRateLimiter(() => now);
    for (let i = 0; i < 10; i++) await limiter.record("password_login", "192.0.2.1", "tenant:alice");
    expect(await limiter.allow("password_login", "192.0.2.9", "tenant:alice")).toBe(false);
    expect(await limiter.allow("password_login", "192.0.2.9", "tenant:bob")).toBe(true);
    for (let i = 0; i < 20; i++) await limiter.record("password_login", "192.0.2.1", `tenant:user${i}`);
    expect(await limiter.allow("password_login", "192.0.2.1", "tenant:new")).toBe(false);
    now += 3601_000;
    expect(await limiter.allow("password_login", "192.0.2.1", "tenant:alice")).toBe(true);
  });

  it("uses endpoint-specific thresholds", async () => {
    const limiter = createMemoryAuthRateLimiter();
    for (let i = 0; i < 3; i++) await limiter.record("magic_link_request", "192.0.2.1", "tenant:a@example.test");
    expect(await limiter.allow("magic_link_request", "192.0.2.2", "tenant:a@example.test")).toBe(false);
    for (let i = 0; i < 5; i++) await limiter.record("register", "192.0.2.3", "tenant:b@example.test");
    expect(await limiter.allow("register", "192.0.2.4", "tenant:b@example.test")).toBe(false);
    for (let i = 0; i < 120; i++) await limiter.record("token_exchange", "192.0.2.5", "tenant:client");
    expect(await limiter.allow("token_exchange", "192.0.2.6", "tenant:client")).toBe(false);
  });
});

describe("D1 auth rate limiter", () => {
  it("migration is valid, enforces counts and stores no plaintext identities", async () => {
    const sql = new DatabaseSync(":memory:");
    sql.exec(readFileSync(new URL("../../drizzle/migrations/0026_auth_rate_limit_attempt.sql", import.meta.url), "utf8"));
    const db = wrapSqlite(sql);
    const limiter = createD1AuthRateLimiter(db, "fixture-pepper", () => Date.UTC(2026, 0, 1, 12));
    for (let i = 0; i < 3; i++) expect(await limiter.admit("magic_link_request", "192.0.2.1", "tenant:a@example.test")).toBe(true);
    expect(await limiter.admit("magic_link_request", "192.0.2.1", "tenant:a@example.test")).toBe(false);
    expect(await limiter.allow("magic_link_request", "192.0.2.2", "tenant:a@example.test")).toBe(false);
    const stored = JSON.stringify(sql.prepare("SELECT action,subject,ts FROM auth_rate_limit_attempt").all());
    expect(stored).not.toMatch(/192\.0\.2|example\.test|alice/);
    expect(stored).toContain("magic_link_request");
  });
});
