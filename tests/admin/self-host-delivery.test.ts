import { randomBytes } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { expect, it, vi } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createRuntimeRepositories } from "../../src/adapters/db/drizzle/runtime";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { createApp } from "../../src/app/app";
import { readRuntimeConfig } from "../../src/config/env";
import { resolveCustomClaims } from "../../src/domain/clients/resolve-custom-claims";
import { sha256Base64Url } from "../../src/lib/hash";

it("按订单幂等开通、修复中断的客户端配置，并限制管理凭据范围", async () => {
  const platform = await getPlatformProxy({ persist: false });
  try {
    const config = readRuntimeConfig(platform.env);
    for (const file of (await readdir("drizzle/migrations")).filter(name => name.endsWith(".sql")).sort()) {
      const sql = await readFile(`drizzle/migrations/${file}`, "utf8");
      await config.db.batch(unstable_splitSqlQuery(sql).map(statement => config.db.prepare(statement)));
    }

    const repositories = await createRuntimeRepositories(config);
    const bearer = randomBytes(32).toString("base64url");
    const inviteBearer = randomBytes(32).toString("base64url");
    const readBearer = randomBytes(32).toString("base64url");
    const auditRepository = new MemoryAuditRepository();
    const humanSession = randomBytes(32).toString("base64url");
    const now = new Date().toISOString();
    const adminRepository = new MemoryAdminRepository({ servicePrincipals: [{
      id: "delivery", label: "delivery", tokenHash: await sha256Base64Url(bearer),
      scopes: ["delivery.identity.provision"], status: "active", createdAt: now, createdBy: "fixture", revokedAt: null
    }, {
      id: "invite", label: "invite", tokenHash: await sha256Base64Url(inviteBearer),
      scopes: ["user.provision"], status: "active", createdAt: now, createdBy: "fixture", revokedAt: null
    }, {
      id: "delivery-read", label: "delivery-read", tokenHash: await sha256Base64Url(readBearer),
      scopes: ["delivery.identity.read"], status: "active", createdAt: now, createdBy: "fixture", revokedAt: null
    }] });
    await adminRepository.createSession({
      id: "operator-session", adminUserId: "operator", sessionTokenHash: await sha256Base64Url(humanSession),
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    const origin = "https://idp.example.test";
    const app = createApp({
      ...repositories,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      adminRepository,
      auditRepository,
      managementApiToken: "",
      authDomain: "auth.example.test",
      oidcHost: "idp.example.test",
      totpEncryptionKey: new Uint8Array(32)
    });
    const slug = `byoc-${"a".repeat(40)}`;
    const clientId = `${slug}-web`;
    const path = `/admin/self-host-deliveries/${slug}`;
    const api = (method: string, endpoint = path, body?: object, token = bearer) => app.request(origin + endpoint, {
      method,
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body)
    });

    const capabilities = "/admin/self-host-deliveries/capabilities";
    const capability = await api("GET", capabilities);
    expect(capability.status).toBe(200);
    expect(capability.headers.get("cache-control")).toBe("no-store");
    await expect(capability.json()).resolves.toEqual({ installation_audience: true });
    for (const token of [inviteBearer, readBearer, humanSession]) {
      const forbidden = await api("GET", capabilities, undefined, token);
      expect(forbidden.status).toBe(403);
      await expect(forbidden.json()).resolves.toEqual({ error: "forbidden" });
    }
    expect((await api("GET", capabilities, undefined, "")).status).toBe(401);
    expect(auditRepository.listEvents()).toHaveLength(0);
    expect((await api("PUT", path, undefined, inviteBearer)).status).toBe(403);
    expect((await api("PUT", path, undefined, readBearer)).status).toBe(403);
    expect((await api("POST", "/admin/tenants", { slug: "another", display_name: "Another" })).status).toBe(403);
    expect((await api("PUT", "/admin/self-host-deliveries/ck")).status).toBe(400);
    await expect((await api("GET")).json()).resolves.toEqual({ error: "delivery_not_found" });
    const foreignSlug = `byoc-${"b".repeat(40)}`;
    await repositories.tenantRepository.create({ id: "foreign", slug: foreignSlug, displayName: "Foreign", status: "active", issuers: [] });
    expect((await api("PUT", `/admin/self-host-deliveries/${foreignSlug}`)).status).toBe(409);
    for (const response of await Promise.all([api("PUT"), api("PUT")])) {
      expect(response.status).toBe(200);
      expect(response.headers.get("cache-control")).toBe("no-store");
      await expect(response.json()).resolves.toEqual({ id: slug, slug, status: "active", issuer: `${origin}/t/${slug}` });
    }

    const clientSecret = randomBytes(32).toString("base64url");
    const hookSecret = randomBytes(32).toString("base64url");
    const client = {
      app_domain: "app.example.test",
      client_id: clientId,
      client_secret: clientSecret,
      claim_hook_auth_header_value: `Bearer ${hookSecret}`,
      access_token_custom_claims: [
        { claim_name: "ns", source_type: "fixed", fixed_value: "main" },
        { claim_name: "db", source_type: "hook", hook_field: "db" },
        { claim_name: "ac", source_type: "hook", hook_field: "ac" },
        { claim_name: "can_create_workspace", source_type: "hook", hook_field: "can_create_workspace" },
        { claim_name: "RL", source_type: "fixed", fixed_value: '["Owner"]', value_type: "json" },
        { claim_name: "email", source_type: "user_field", user_field: "email" }
      ]
    };
    const administrator = {
      email: "lawyer@example.test", display_name: "Administrator", client_secret: clientSecret,
      activation_token: randomBytes(32).toString("hex")
    };
    expect((await api("PUT", `${path}/administrator`, administrator)).status).toBe(409);
    expect((await api("PUT", `${path}/client`, { ...client, access_token_custom_claims: [] })).status).toBe(400);

    vi.spyOn(repositories.clientAuthMethodPolicyRepository, "create")
      .mockRejectedValueOnce(new Error(hookSecret));
    const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const failed = await api("PUT", `${path}/client`, client);
      expect(failed.status).toBe(500);
      await expect(failed.json()).resolves.toEqual({ error: "internal_error" });
      expect(stderr).not.toHaveBeenCalled();
    } finally {
      stderr.mockRestore();
    }

    for (const response of await Promise.all([api("PUT", `${path}/client`, client), api("PUT", `${path}/client`, client)])) {
      await expect(response.json()).resolves.toEqual({ client_id: clientId });
      expect(response.status).toBe(200);
    }
    expect((await api("PUT", `${path}/client`, {
      ...client, client_secret: randomBytes(32).toString("base64url")
    })).status).toBe(409);
    expect((await api("PATCH", `/admin/tenants/${slug}`, { status: "disabled" })).status).toBe(403);
    expect((await api("POST", `/admin/tenants/${slug}/clients/${clientId}/secret/reset`)).status).toBe(403);

    const storedClient = await repositories.clientRepository.findByClientId(clientId);
    expect(storedClient).toMatchObject({
      tenantId: slug,
      clientSecretHash: await sha256Base64Url(clientSecret),
      tokenEndpointAuthMethod: "client_secret_basic",
      grantTypes: ["authorization_code"],
      responseTypes: ["code"],
      redirectUris: ["https://app.example.test/auth/callback"],
      accessTokenAudience: "https://app.example.test",
      claimHookUrl: "https://app.example.test/api/internal/idp/default-scope",
      claimHookAuthHeaderName: "authorization",
      claimHookAuthHeaderValue: `Bearer ${hookSecret}`
    });
    if (!storedClient) throw new Error("missing client");
    const policy = await repositories.clientAuthMethodPolicyRepository.findByClientId(storedClient.id);
    expect(policy).toMatchObject({
      password: { enabled: true, allowRegistration: false },
      emailMagicLink: { enabled: false, allowRegistration: false },
      passkey: { enabled: false, allowRegistration: false },
      google: { enabled: false },
      apple: { enabled: false },
      facebook: { enabled: false },
      wechat: { enabled: false }
    });

    const activationUrl = new URL("/activate-account", origin);
    activationUrl.searchParams.set("token", administrator.activation_token);
    const subject = `${slug}-admin`;
    const responses = await Promise.all([
      api("PUT", `${path}/administrator`, administrator),
      api("PUT", `${path}/administrator`, administrator)
    ]);
    const activations = await Promise.all(responses.map(response => response.json()));
    expect(responses.map(response => response.status)).toEqual([200, 200]);
    expect(activations[0]).toEqual(activations[1]);
    expect(activations[0]).toMatchObject({ subject, activation_url: activationUrl.toString() });
    expect((await repositories.userRepository.listByTenantId(slug)).map(user => user.id)).toEqual([subject]);
    expect((await api("PUT", `${path}/administrator`, {
      ...administrator, activation_token: randomBytes(32).toString("hex")
    })).status).toBe(409);

    const user = await repositories.userRepository.findUserById(slug, subject);
    if (!user) throw new Error("missing user");
    const hook = vi.fn(async () => ({ db: "ws_example", ac: "admin", can_create_workspace: false }));
    const claims = await repositories.accessTokenClaimsRepository.listByClientIdAndTenantId(storedClient.id, slug);
    await expect(resolveCustomClaims(claims, user, { config: { url: "https://app.example.test/api/internal/idp/default-scope" }, fetcher: hook }))
      .resolves.toEqual({ ns: "main", db: "ws_example", ac: "admin", can_create_workspace: false, RL: ["Owner"], email: administrator.email });
    expect(hook).toHaveBeenCalledOnce();

    const events = auditRepository.listEvents().filter(event => event.actorId === "delivery");
    expect(events.map(event => event.eventType)).toEqual(["tenant.created", "oidc.client.registered", "user.provisioned"]);
    for (const secret of [bearer, clientSecret, hookSecret, administrator.activation_token]) {
      expect(JSON.stringify(events)).not.toContain(secret);
    }
    const password = randomBytes(24).toString("base64url");
    const activation = await app.request(activationUrl, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: administrator.email, password })
    });
    expect(activation.ok).toBe(true);
    expect((await api("PUT", `${path}/administrator`, administrator)).status).toBe(409);

    // Model a client persisted before rolling this service back: the old registration
    // request must fail closed instead of modifying a pre-existing stable audience.
    const recoverySlug = "byoc-" + "d".repeat(40);
    const recoveryId = recoverySlug + "-web";
    const recoveryPath = "/admin/self-host-deliveries/" + recoverySlug;
    const recoveryRegistration = { ...client, client_id: recoveryId, app_domain: "recovery.example.test" };
    expect((await api("PUT", recoveryPath)).status).toBe(200);
    expect((await api("PUT", recoveryPath + "/client", recoveryRegistration)).status).toBe(200);
    const beforeRollback = await repositories.clientRepository.findByClientId(recoveryId);
    if (!beforeRollback) throw new Error("missing recovery fixture");
    const stableRow = { ...beforeRollback, accessTokenAudience: "urn:surreal-ck:installation:" + recoverySlug };
    await repositories.clientRepository.update(stableRow);
    expect((await api("PUT", recoveryPath + "/client", recoveryRegistration)).status).toBe(409);
    expect(await repositories.clientRepository.findByClientId(recoveryId)).toEqual(stableRow);

    const stableSlug = `byoc-i1-${"c".repeat(48)}`;
    const otherStableSlug = `byoc-i1-${"b".repeat(48)}`;
    const stableId = `${stableSlug}-web`;
    const stablePath = `/admin/self-host-deliveries/${stableSlug}`;
    const stableAudience = `urn:surreal-ck:installation:${stableSlug}`;
    const stableClient = { ...client, client_id: stableId, app_domain: "new-app.example.test" };
    expect((await api("PUT", stablePath)).status).toBe(200);
    expect((await api("PUT", `${stablePath}/client`, stableClient)).status).toBe(400);
    expect((await api("PUT", `${stablePath}/client`, { ...stableClient, installation_audience: stableAudience }, readBearer)).status).toBe(403);
    for (const wrong of [`urn:surreal-ck:installation:${otherStableSlug}`, "surreal-ck", "https://new-app.example.test", "urn:example:arbitrary"]) {
      expect((await api("PUT", `${stablePath}/client`, { ...stableClient, installation_audience: wrong })).status).toBe(400);
    }
    expect(await repositories.clientRepository.findByClientId(stableId)).toBeNull();
    // A privileged client writer may have used this string before it was reserved for delivery.
    await repositories.clientRepository.update({ ...beforeRollback, accessTokenAudience: stableAudience });
    const registerStable = () => api("PUT", `${stablePath}/client`, { ...stableClient, installation_audience: stableAudience });
    expect((await registerStable()).status).toBe(409);
    expect(await repositories.clientRepository.findByClientId(stableId)).toBeNull();
    await repositories.clientRepository.update(stableRow);
    for (const response of await Promise.all([registerStable(), registerStable()])) {
      expect(response.status).toBe(200);
      expect(await response.text()).toBe(JSON.stringify({ client_id: stableId }));
    }
    for (const wrong of [`urn:surreal-ck:installation:${otherStableSlug}`, "surreal-ck", "https://new-app.example.test"]) {
      expect((await api("PUT", `${stablePath}/client`, {
        ...stableClient, installation_audience: wrong
      })).status).toBe(409);
    }
    expect((await api("PUT", `${stablePath}/client`, stableClient)).status).toBe(409);
    expect((await api("PUT", `${stablePath}/client`, {
      ...stableClient, app_domain: "another-app.example.test", installation_audience: stableAudience
    })).status).toBe(409);
    expect(await repositories.clientRepository.findByClientId(stableId)).toMatchObject({
      tenantId: stableSlug, clientId: stableId, accessTokenAudience: stableAudience,
      redirectUris: ["https://new-app.example.test/auth/callback"],
      claimHookUrl: "https://new-app.example.test/api/internal/idp/default-scope"
    });
    expect(await repositories.clientRepository.findByClientId(clientId)).toEqual(storedClient);

    expect((await api("PUT", `${path}/client`, {
      ...client, installation_audience: stableAudience
    })).status).toBe(409);
    await repositories.tenantRepository.update(slug, { status: "disabled" });
    await expect((await api("GET", path, undefined, readBearer)).json()).resolves.toMatchObject({ id: slug, status: "disabled" });
    expect((await api("PUT")).status).toBe(409);
    expect((await api("PUT", `${path}/client`, client)).status).toBe(409);
    expect((await api("PUT", `${path}/administrator`, administrator)).status).toBe(409);

  } finally {
    await platform.dispose();
  }
}, 15_000);
