import { readFile, readdir } from "node:fs/promises";
import { setTimeout } from "node:timers/promises";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { readRuntimeConfig } from "../../src/config/env";
import type { Tenant } from "../../src/domain/tenants/types";

export const testOrigin = "https://app.fixture.test";
export const issuerOrigin = "https://o.fixture.test";
export const authOrigin = "https://auth.fixture.test";
export const ctx = { waitUntil: () => undefined } as unknown as ExecutionContext;

export function tenantFixture(slug: string, label = "test", withIssuer = true): Tenant {
  const id = label + ":" + slug;
  return {
    id, slug, displayName: id, status: slug === "disabled" ? "disabled" : "active",
    issuers: withIssuer ? [
      {
        id: id + ":platform", issuerType: "platform_path", issuerUrl: issuerOrigin + "/t/" + slug,
        domain: null, isPrimary: true, verificationStatus: "verified"
      },
      {
        id: id + ":custom", issuerType: "custom_domain", issuerUrl: "https://" + slug + ".fixture.test",
        domain: slug + ".fixture.test", isPrimary: false, verificationStatus: "pending"
      }
    ] : []
  };
}

export async function createLoginFixture(label = "test", withPlatform = true) {
  const platform = await getPlatformProxy<Record<string, unknown>>({ persist: false });
  try {
    const db = platform.env.DB as D1Database;
    for (const name of (await readdir("drizzle/migrations")).filter(name => name.endsWith(".sql")).sort()) {
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(part => db.prepare(part)));
    }
    if (withPlatform) {
      await db.batch(Object.entries({
        admin_bootstrap_password_hash: "local-fixture",
        admin_whitelist: "fixture@fixture.test",
        management_api_token: "local-fixture-management",
        root_domain: "fixture.test"
      }).map(([key, value]) => db.prepare(
        "INSERT INTO platform_config(key, value, updated_at) VALUES (?, ?, '2000-01-01')"
      ).bind(key, value)));
    }
    const repos = await createRuntimeRepositories(readRuntimeConfig(platform.env));
    for (const slug of ["alpha", "bravo", "empty", "disabled"]) {
      const tenant = tenantFixture(slug, label, slug !== "empty");
      await repos.tenantRepository.create(tenant);
      const id = "app:" + slug;
      await repos.clientRepository.create({
        id, tenantId: tenant.id, clientId: "public:" + slug, clientName: "Local fixture",
        applicationType: "web", grantTypes: ["authorization_code"], redirectUris: [testOrigin + "/cb"],
        responseTypes: ["code"], tokenEndpointAuthMethod: "none", clientSecretHash: null,
        trustLevel: "first_party_trusted", consentPolicy: "skip", clientProfile: "web",
        accessTokenAudience: null
      });
      if (slug === "empty") continue;
      await repos.clientAuthMethodPolicyRepository.create({
        clientId: id, tenantId: tenant.id, mfaRequired: false,
        password: { enabled: slug === "alpha", allowRegistration: false },
        emailMagicLink: { enabled: false, allowRegistration: false },
        passkey: { enabled: slug === "bravo", allowRegistration: false },
        google: { enabled: false }, apple: { enabled: false }, facebook: { enabled: false }, wechat: { enabled: false }
      });
    }

    // Distinct OAuth clients under the same tenant must keep distinct policies.
    const secondClient = (await repos.clientRepository.findByClientId("public:alpha"))!;
    await repos.clientRepository.create({ ...secondClient, id: "app:alpha-secondary", clientId: "public:alpha-secondary" });
    const secondPolicy = (await repos.clientAuthMethodPolicyRepository.findByClientId("app:alpha"))!;
    await repos.clientAuthMethodPolicyRepository.create({
      ...secondPolicy, clientId: "app:alpha-secondary",
      password: { ...secondPolicy.password, enabled: false },
      passkey: { ...secondPolicy.passkey, enabled: true }
    });

    return { db, env: platform.env, dispose: platform.dispose };
  } catch (error) {
    await platform.dispose();
    throw error;
  }
}

export type Call = { kind: "batch" | "statement"; names: string[] };

export function instrumentBinding(db: D1Database, perCallMs = 0) {
  const calls: Call[] = [];
  const statements = new WeakMap<D1PreparedStatement, { native: D1PreparedStatement; sql: string }>();
  let failTenantBatch = false;
  const remember = (native: D1PreparedStatement, sql: string): D1PreparedStatement => {
    const wrapped = new Proxy(native, {
      get(_target, method) {
        if (method === "bind") return (...values: unknown[]) => remember(native.bind(...values), sql);
        const value: unknown = Reflect.get(native, method, native);
        if (typeof value !== "function") return value;
        if (typeof method === "string" && ["all", "first", "raw", "run"].includes(method)) {
          return async (...args: unknown[]) => {
            calls.push({ kind: "statement", names: [sql] });
            if (perCallMs > 0) await setTimeout(perCallMs);
            return value.apply(native, args);
          };
        }
        return value.bind(native);
      }
    });
    statements.set(wrapped, { native, sql });
    return wrapped;
  };
  const binding = new Proxy(db, {
    get(target, method) {
      if (method === "prepare") return (sql: string) => remember(target.prepare(sql), sql);
      if (method === "batch") return async (batch: D1PreparedStatement[]) => {
        const batchInfo = batch.map(item => statements.get(item));
        const names = batchInfo.map(x => x?.sql ?? "");
        calls.push({ kind: "batch", names });
        if (perCallMs > 0) await setTimeout(perCallMs);
        if (failTenantBatch && names.some(x => x.includes('"tenant_issuers"'))) {
          failTenantBatch = false;
          throw new Error("isolated D1 batch interrupted");
        }
        return target.batch(batch.map((opaque, index) => batchInfo[index]?.native ?? opaque));
      };
      const value: unknown = Reflect.get(target, method, target);
      return typeof value === "function" ? value.bind(target) : value;
    }
  });

  return { binding, calls, failNextTenantBatch: () => { failTenantBatch = true; } };
}

export function authorizationUrl(slug: string, clientSlug = slug, host = authOrigin): string {
  const args = new URLSearchParams({
    client_id: "public:" + clientSlug, redirect_uri: testOrigin + "/cb", response_type: "code",
    scope: "openid", code_challenge: "a".repeat(43), code_challenge_method: "S256", state: "local-state"
  });
  return host + "/api/t/" + slug + "/authorize?" + args;
}

export function challengeInfoUrl(response: Response, slug: string): string {
  const location = new URL(response.headers.get("Location")!);
  return authOrigin + "/api/login/" + slug + "/challenge-info" + location.search;
}
