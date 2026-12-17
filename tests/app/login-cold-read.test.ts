import { expect, it, vi } from "vitest";
import worker from "../../src/index";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { readRuntimeConfig } from "../../src/config/env";
import { loadPlatformConfig } from "../../src/config/platform-config";
import { cachedMetadataRead, wrapWithMetadataCache } from "../../src/lib/metadata-cache";
import {
  authOrigin, authorizationUrl, challengeInfoUrl, createLoginFixture, ctx,
  instrumentBinding, issuerOrigin, tenantFixture
} from "../support/login-cold-fixture";

const tenantReads = ["findById", "findBySlug", "findByCustomDomain", "list"] as const;
const groups = (calls: ReturnType<typeof instrumentBinding>["calls"]) =>
  calls.filter(c => c.kind === "batch" && c.names.some(q => q.includes('"tenant_issuers"') && /select/i.test(q)));

it("reduces the cold tenant+issuer transport to one read-only batch but leaves the actual authorization decisions unchanged", async () => {
  const fixture = await createLoginFixture();
  const info = vi.spyOn(console, "info").mockImplementation(() => undefined);
  const errors = vi.spyOn(console, "error").mockImplementation(() => undefined);
  try {
    const cold = instrumentBinding(fixture.db);
    const env = { ...fixture.env, DB: cold.binding };
    const get = (url: string, scope: Record<string, unknown> = env) => worker.fetch(new Request(url), scope, ctx);
    const response = await get(authorizationUrl("alpha"));
    expect(response.status).toBe(302);
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect(response.headers.get("Set-Cookie")).toBeNull();
    expect(new URL(response.headers.get("Location")!).pathname).toBe("/login/alpha");
    const authCalls = cold.calls.splice(0);
    expect(authCalls).toHaveLength(4); // platform, tenant+issuer, client and normal challenge creation
    const [tenantBatch] = groups(authCalls);
    expect(tenantBatch.names).toHaveLength(2);
    expect(tenantBatch.names[0]).toMatch(/from "tenants" where "tenants"."slug" = \?/i);
    expect(tenantBatch.names[1]).toMatch(/from "tenant_issuers" where "tenant_issuers"."tenant_id" = \(\s*\(?select "id" from "tenants" where "tenants"."slug" = \?/i);
    // EXPLAIN the actual parameterized fixture query, not a production table.
    const planSql = tenantBatch.names[1];
    const plan = await fixture.db.prepare("EXPLAIN QUERY PLAN " + planSql)
      .bind("alpha", ...(planSql.match(/\?/g)?.length === 2 ? [1] : []))
      .all<{ detail: string }>();
    expect(plan.results.map(row => row.detail)).toEqual(expect.arrayContaining([
      expect.stringContaining("tenant_issuers_tenant_id_idx"),
      expect.stringContaining("tenants_slug_unique")
    ]));

    const coldInfo = instrumentBinding(fixture.db);
    const infoEnv = { ...fixture.env, DB: coldInfo.binding };
    const allowed = await get(challengeInfoUrl(response, "alpha"), infoEnv);
    expect(allowed.status).toBe(200);
    expect(await allowed.json()).toMatchObject({ methods: [{ method: "password" }], tenant_display_name: "test:alpha" });
    expect(coldInfo.calls.splice(0)).toHaveLength(5); // platform, tenant+issuer, challenge, client, policy
    const warm = await get(challengeInfoUrl(response, "alpha"), infoEnv);
    expect(warm.status).toBe(200);
    expect(coldInfo.calls.splice(0).map(c => c.names[0])).toEqual([expect.stringMatching(/from "login_challenges"/i)]);

    const secondClient = await get(authorizationUrl("alpha", "alpha-secondary"), infoEnv);
    expect(secondClient.status).toBe(302);
    const secondInfo = await get(challengeInfoUrl(secondClient, "alpha"), infoEnv);
    expect(await secondInfo.json()).toMatchObject({ methods: [{ method: "passkey" }], tenant_display_name: "test:alpha" });
    const primaryAgain = await get(challengeInfoUrl(response, "alpha"), infoEnv);
    expect(await primaryAgain.json()).toMatchObject({ methods: [{ method: "password" }], tenant_display_name: "test:alpha" });

    expect((await get(challengeInfoUrl(response, "bravo"))).status).toBe(400);
    expect(cold.calls.splice(0).some(c => c.names.some(q => q.includes('"client_auth_method_policies"')))).toBe(false);
    const wrongClient = await get(authorizationUrl("alpha", "bravo"));
    expect(wrongClient.status).toBe(400);
    expect(await wrongClient.json()).toEqual({ error: "invalid_client" });
    expect(wrongClient.headers.get("Location")).toBeNull();
    expect(cold.calls.splice(0).some(c => c.names.some(q => /insert into "login_challenges"/i.test(q)))).toBe(false);

    for (const slug of ["nonexistent", "empty", "disabled"]) {
      const res = await get(authorizationUrl(slug));
      expect(res.status).toBe(404);
      expect(res.headers.get("Location")).toBeNull();
      const attempted = cold.calls.splice(0);
      expect(groups(attempted)).toHaveLength(1);
      expect(attempted.some(c => c.names.some(q => /oidc_clients|login_challenges/.test(q)))).toBe(false);
    }
    const foreignHost = await get(authorizationUrl("alpha", "alpha", "https://unregistered.fixture.test"));
    expect(foreignHost.status).toBe(404);
    expect(groups(cold.calls.splice(0))).toHaveLength(0);

    const interrupted = instrumentBinding(fixture.db);
    interrupted.failNextTenantBatch();
    const failureEnv = { ...fixture.env, DB: interrupted.binding };
    const failed = await get(authorizationUrl("alpha"), failureEnv);
    expect(failed.status).toBe(500);
    expect(failed.headers.get("Location")).toBeNull();
    expect(interrupted.calls.splice(0).some(c => c.names.some(q => /oidc_clients|login_challenges/.test(q)))).toBe(false);
    expect((await get(authorizationUrl("alpha"), failureEnv)).status).toBe(302);
    expect(groups(interrupted.calls)).toHaveLength(1);
  } finally {
    info.mockRestore();
    errors.mockRestore();
    await fixture.dispose();
  }
}, 60_000);

it("retains tenant bounds, negative caching, TTL, and independent namespace/binding invalidation with real D1", async () => {
  const home = await createLoginFixture("home");
  try {
    const alternate = await createLoginFixture("other");
    try {
      const source = instrumentBinding(home.db);
      const second = instrumentBinding(alternate.db);
      const repoFor = async (base: Record<string, unknown>, scope: D1Database) => {
        const repos = await createRuntimeRepositories(readRuntimeConfig({ ...base, DB: scope }));
        return {
          platform: () => cachedMetadataRead("platform-config", "singleton", () => loadPlatformConfig(scope), scope),
          tenant: wrapWithMetadataCache(repos.tenantRepository, "tenant-meta", tenantReads, scope),
          client: wrapWithMetadataCache(repos.clientRepository, "client-meta", ["findByClientId"], scope),
          policy: wrapWithMetadataCache(repos.clientAuthMethodPolicyRepository, "client-policy-meta", ["findByClientId"], scope)
        };
      };
      const core = await repoFor(home.env, source.binding);
      const other = await repoFor(alternate.env, second.binding);
      vi.useFakeTimers({ toFake: ["Date"] });
      const t0 = Date.now();

      const [a, a2] = await Promise.all([core.tenant.findBySlug("alpha"), core.tenant.findBySlug("alpha")]);
      expect(a).toEqual(a2);
      expect(a?.id).toBe("home:alpha");
      expect(a?.issuers.map(i => i.id)).toEqual(["home:alpha:platform", "home:alpha:custom"]);
      expect(a?.issuers[0]?.issuerUrl).toBe(issuerOrigin + "/t/alpha");
      expect(groups(source.calls.splice(0))).toHaveLength(1);
      expect((await other.tenant.findBySlug("alpha"))?.id).toBe("other:alpha");
      expect(groups(second.calls.splice(0))).toHaveLength(1);
      const bad = "missing";
      expect(await core.tenant.findBySlug(bad)).toBeNull();
      expect(await core.tenant.findBySlug(bad)).toBeNull();
      expect(groups(source.calls.splice(0))).toHaveLength(1);

      const platform = await core.platform();
      expect(platform?.rootDomain).toBe("fixture.test");
      expect((await core.client.findByClientId("public:alpha"))?.tenantId).toBe("home:alpha");
      expect((await core.policy.findByClientId("app:alpha"))?.password.enabled).toBe(true);
      source.calls.splice(0);
      await core.tenant.create(tenantFixture(bad, "home"));
      expect((await core.tenant.findBySlug(bad))?.id).toBe("home:missing");
      expect(await other.tenant.findBySlug(bad)).toBeNull();
      expect(groups(source.calls.splice(0))).toHaveLength(1);
      expect((await core.client.findByClientId("public:alpha"))?.tenantId).toBe("home:alpha");
      expect((await core.policy.findByClientId("app:alpha"))?.password.enabled).toBe(true);
      expect(await core.platform()).toBe(platform);
      expect(source.calls).toHaveLength(0); // no cross-namespace invalidation

      vi.setSystemTime(t0 + 29_999);
      expect((await core.tenant.findBySlug(bad))?.id).toBe("home:missing");
      expect(source.calls).toHaveLength(0);
      vi.setSystemTime(t0 + 30_000);
      expect((await core.tenant.findBySlug(bad))?.id).toBe("home:missing");
      expect(groups(source.calls.splice(0))).toHaveLength(1);
    } finally {
      vi.useRealTimers();
      await alternate.dispose();
    }
  } finally {
    await home.dispose();
  }
}, 60_000);
