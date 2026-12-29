import { describe, expect, it, vi } from "vitest";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import { sha256Base64Url } from "../../src/lib/hash";

interface AdminLoginResponse {
  session_token: string;
}

interface MintResponse {
  id: string;
  label: string;
  scopes: string[];
  status: string;
  token: string;
  created_at: string;
  revoked_at: string | null;
  created_by: string;
}

const bootstrapHash = "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI";

const createFixture = (transactionalEmail?: Parameters<typeof createApp>[0]["transactionalEmail"]) => {
  const adminRepository = new MemoryAdminRepository({
    adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
  });
  const auditRepository = new MemoryAuditRepository();
  const tenantRepository = new MemoryTenantRepository([
    {
      id: "tenant_ck",
      slug: "ck",
      displayName: "CK",
      status: "active",
      issuers: [
        {
          id: "issuer_ck",
          issuerType: "platform_path",
          issuerUrl: "https://idp.example.test/t/ck",
          domain: null,
          isPrimary: true,
          verificationStatus: "verified"
        }
      ]
    }
  ]);
  const userRepository = new MemoryUserRepository();
  const app = createApp({
    adminBootstrapPasswordHash: bootstrapHash,
    adminWhitelist: ["admin@example.test"],
    adminRepository,
    auditRepository,
    managementApiToken: "mgmt-token-not-for-provision",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    tenantRepository,
    userRepository,
    ...(transactionalEmail ? { transactionalEmail } : {}),
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0)
  });

  return { app, adminRepository, auditRepository, tenantRepository, userRepository };
};

const loginAsAdmin = async (app: ReturnType<typeof createApp>) => {
  const loginResponse = await app.request("https://idp.example.test/admin/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      email: "admin@example.test",
      password: "bootstrap-secret"
    })
  });
  expect(loginResponse.status).toBe(200);
  const body = (await loginResponse.json()) as AdminLoginResponse;
  return body.session_token;
};

const mintPrincipal = async (
  app: ReturnType<typeof createApp>,
  sessionToken: string,
  scopes = ["tenant.read", "user.read", "user.provision"]
) => {
  const response = await app.request("https://idp.example.test/admin/service-principals", {
    method: "POST",
    headers: {
      authorization: `Bearer ${sessionToken}`,
      "content-type": "application/json"
    },
    body: JSON.stringify({
      label: "surreal-ck-invite",
      scopes
    })
  });
  expect(response.status).toBe(201);
  return (await response.json()) as MintResponse;
};

describe("admin service principals", () => {
  it("lets a human admin mint a principal that only stores a hash", async () => {
    const { app, adminRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const minted = await mintPrincipal(app, sessionToken);

    expect(minted.token).toBeTypeOf("string");
    expect(minted.token.length).toBeGreaterThan(20);
    expect(minted.status).toBe("active");
    expect(minted.created_by).toBe("admin_1");

    const stored = adminRepository.listServicePrincipalsRaw();
    expect(stored).toHaveLength(1);
    expect(stored[0]?.tokenHash).toBe(await sha256Base64Url(minted.token));
    expect(JSON.stringify(stored)).not.toContain(minted.token);

    const listResponse = await app.request("https://idp.example.test/admin/service-principals", {
      headers: { authorization: `Bearer ${sessionToken}` }
    });
    expect(listResponse.status).toBe(200);
    const listBody = (await listResponse.json()) as {
      service_principals: Array<Record<string, unknown>>;
    };
    expect(listBody.service_principals).toHaveLength(1);
    expect(listBody.service_principals[0]).not.toHaveProperty("token");
    expect(listBody.service_principals[0]).not.toHaveProperty("token_hash");
    expect(listBody.service_principals[0]).not.toHaveProperty("tokenHash");
  });

  it("allows an active service token on the three invite scopes and audits provision as service_principal", async () => {
    const { app, auditRepository, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const minted = await mintPrincipal(app, sessionToken);

    const tenantsResponse = await app.request("https://idp.example.test/admin/tenants", {
      headers: { authorization: `Bearer ${minted.token}` }
    });
    expect(tenantsResponse.status).toBe(200);
    await expect(tenantsResponse.json()).resolves.toMatchObject({
      tenants: [{ slug: "ck" }]
    });

    const usersResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      { headers: { authorization: `Bearer ${minted.token}` } }
    );
    expect(usersResponse.status).toBe(200);

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${minted.token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "lawyer@example.test",
          display_name: "Lawyer"
        })
      }
    );
    expect(provisionResponse.status).toBe(201);
    const provisionBody = (await provisionResponse.json()) as {
      user: { id: string; email: string };
      invitation_token: string;
      activation_url: string;
    };
    expect(provisionBody.user.email).toBe("lawyer@example.test");
    expect(provisionBody.invitation_token).toBeTypeOf("string");
    expect(provisionBody.activation_url).toContain("token=");

    expect(userRepository.listUsers()).toHaveLength(1);

    const provisioned = auditRepository
      .listEvents()
      .find((event) => event.eventType === "user.provisioned");
    expect(provisioned).toMatchObject({
      actorType: "service_principal",
      actorId: minted.id,
      targetId: provisionBody.user.id,
      payload: { email: "lawyer@example.test" }
    });
    expect(JSON.stringify(provisioned)).not.toContain(minted.token);
    expect(JSON.stringify(provisioned)).not.toContain(provisionBody.invitation_token);
    expect(JSON.stringify(provisioned)).not.toContain(provisionBody.activation_url);
  });

  it("lets a service principal use invitation email while keeping a copyable fallback on failure", async () => {
    const send = vi.fn(async (_mail: { url: string }) => "failed" as const);
    const allowRequest = vi.fn(async () => true);
    const { app, auditRepository, userRepository } = createFixture({
      mode: "live",
      tenants: new Set(["ck"]),
      db: {} as D1Database,
      transport: { send, allowRequest, checkRequest: async () => "allowed" }
    });
    const sessionToken = await loginAsAdmin(app);
    const principal = await mintPrincipal(app, sessionToken);
    const endpoint = "https://idp.example.test/admin/tenants/tenant_ck/users";
    const post = (path: string, body: object) => app.request(`${endpoint}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${principal.token}`, "content-type": "application/json", "Accept-Language": "zh" },
      body: JSON.stringify(body)
    });
    const tokenFrom = (url: string) => {
      const token = new URL(url).searchParams.get("token");
      expect(token).toBeTypeOf("string");
      return token as string;
    };
    const activate = (token: string) => app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ invitation_token: token, email: "mail-fallback@example.test", password: "CorrectHorseBatteryStaple!42" })
    });

    const provisioned = await post("", {
      email: "mail-fallback@example.test",
      display_name: "Mail Fallback",
      send_invitation: true
    });
    expect(provisioned.status).toBe(201);
    expect(provisioned.headers.get("cache-control")).toBe("no-store");
    const provisionBody = await provisioned.json() as {
      user: { id: string; email: string };
      user_id: string;
      email_delivery: string;
      activation_url: string;
    };
    expect(provisionBody).toMatchObject({
      email_delivery: "failed",
      user: { email: "mail-fallback@example.test" },
      user_id: provisionBody.user.id
    });
    expect(provisionBody.activation_url).toContain("/activate-account");
    expect(provisionBody).not.toHaveProperty("invitation_token");
    const invitation = userRepository.listInvitations().find((row) => row.userId === provisionBody.user.id);
    expect(invitation).toBeDefined();
    expect(Date.parse(invitation?.expiresAt ?? "") - Date.parse(invitation?.createdAt ?? "")).toBe(24 * 60 * 60 * 1000);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0]?.[0]).toHaveProperty("locale", undefined); // not the inviter's Chinese locale
    const mailedUrl = String(send.mock.calls[0]?.[0].url);
    expect(mailedUrl).toContain("https://auth.example.test/api/t/ck/email/action/invite#token=");
    expect(mailedUrl).toContain(`user=${provisionBody.user.id}`);

    const firstToken = tokenFrom(provisionBody.activation_url);
    const reissued = await post(`/${provisionBody.user.id}/reissue-activation`, {
      send_invitation: true, recipient_locale: "en-US"
    });
    expect(send.mock.calls[1]?.[0]).toHaveProperty("locale", "en");
    expect(send.mock.calls[1]?.[0].url).toContain("/invite?ui_locales=en#token=");
    expect(reissued.status).toBe(200);
    expect(reissued.headers.get("cache-control")).toBe("no-store");
    const reissueBody = await reissued.json() as { email_delivery: string; activation_url: string; user: { id: string } };
    expect(reissueBody).toMatchObject({ email_delivery: "failed", user: { id: provisionBody.user.id } });
    const secondToken = tokenFrom(reissueBody.activation_url);
    expect(secondToken).not.toBe(firstToken);
    expect((await activate(firstToken)).status).toBe(400);
    expect((await activate(secondToken)).status).toBe(200);
    expect(send).toHaveBeenCalledTimes(2);
    expect(allowRequest).toHaveBeenCalled();

    const serializedAudit = JSON.stringify(auditRepository.listEvents());
    expect(serializedAudit).not.toContain(firstToken);
    expect(serializedAudit).not.toContain(secondToken);
    expect(serializedAudit).not.toContain("activation_url");
  });

  it.each(["lowercase", "uppercase"])("cancels only a pending user bound to the original %s provision proof", async (format) => {
    const { app, userRepository, auditRepository } = createFixture();
    const session = await loginAsAdmin(app);
    const principal = await mintPrincipal(app, session);
    const readOnly = await mintPrincipal(app, session, ["user.read"]);
    const endpoint = "https://idp.example.test/admin/tenants/tenant_ck/users";
    const post = (path: string, body: object, bearer = principal.token) => app.request(`${endpoint}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/json" },
      body: JSON.stringify(body)
    });
    const uuid = crypto.randomUUID();
    const proof = format === "uppercase" ? uuid.toUpperCase() : uuid;
    const cancelled = await post("", {
      email: "cancel@example.test", display_name: "Cancel",
      cancellation_token_hash: await sha256Base64Url(proof)
    });
    expect(cancelled.status).toBe(201);
    expect(await cancelled.json()).toMatchObject({ cancellable: true });
    expect((await post("", { email: "keep@example.test", display_name: "Keep" })).status).toBe(201);
    expect((await post("/cancel-provision", { cancellation_token: proof }, readOnly.token)).status).toBe(403);
    expect((await post("/cancel-provision", { cancellation_token: crypto.randomUUID() })).status).toBe(204);
    expect(userRepository.listUsers()).toHaveLength(2);
    expect((await post("/cancel-provision", { cancellation_token: proof })).status).toBe(204);
    expect((await post("/cancel-provision", { cancellation_token: proof })).status).toBe(204);
    expect(userRepository.listUsers().map((user) => user.email)).toEqual(["keep@example.test"]);
    expect(auditRepository.listEvents().filter((event) => event.eventType === "user.provision_cancelled")).toHaveLength(1);
    expect(JSON.stringify(auditRepository.listEvents())).not.toContain(proof);

    const disabledProof = crypto.randomUUID();
    const disabledCreated = await post("", {
      email: "disabled@example.test", display_name: "Disabled",
      cancellation_token_hash: await sha256Base64Url(disabledProof)
    });
    expect(disabledCreated.status).toBe(201);
    const disabledStored = userRepository.listUsers().find((user) => user.email === "disabled@example.test");
    expect(disabledStored).toMatchObject({ status: "provisioned", emailVerified: false });
    await userRepository.updateUser({ ...disabledStored!, status: "disabled" });
    expect((await post("/cancel-provision", { cancellation_token: disabledProof })).status).toBe(204);
    expect(userRepository.listUsers().some((user) => user.email === "disabled@example.test")).toBe(false);
  });

  it("rejects a provision after its proof was cancelled and never cancels an active user", async () => {
    const { app, userRepository, auditRepository } = createFixture();
    const principal = await mintPrincipal(app, await loginAsAdmin(app));
    const post = (path: string, body: object) => app.request(`https://idp.example.test${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${principal.token}`, "content-type": "application/json" },
      body: JSON.stringify(body)
    });
    const usersPath = "/admin/tenants/tenant_ck/users";
    const cancel = (proof: string) => post(`${usersPath}/cancel-provision`, { cancellation_token: proof });
    const provision = async (email: string, proof: string) => post(usersPath, {
      email, display_name: "Fixture", cancellation_token_hash: await sha256Base64Url(proof)
    });
    const earlyProof = crypto.randomUUID();
    expect((await cancel(earlyProof)).status).toBe(204);
    expect((await provision("delayed@example.test", earlyProof)).status).toBe(409);
    expect(userRepository.listUsers()).toHaveLength(0);
    const reservations = auditRepository.listEvents().filter((event) => event.eventType === "user.provision_cancellation_reserved");
    expect(reservations).toMatchObject([{ actorId: principal.id, tenantId: "tenant_ck", payload: {} }]);
    expect(JSON.stringify(reservations)).not.toContain(earlyProof);

    const activeProof = crypto.randomUUID();
    const created = await provision("active@example.test", activeProof);
    expect(created.status).toBe(201);
    const { invitation_token } = await created.json() as { invitation_token: string };
    expect((await post("/activate-account", {
      invitation_token, email: "active@example.test", password: "FixturePasswordOnly!42"
    })).status).toBe(200);
    expect((await cancel(activeProof)).status).toBe(409);
    expect(userRepository.listUsers()).toMatchObject([{ email: "active@example.test", status: "active" }]);
  });

  it("lets user.provision cancel a pending invitation by user id without a cancellation proof", async () => {
    const { app, userRepository } = createFixture();
    const principal = await mintPrincipal(app, await loginAsAdmin(app));
    const post = (path: string, body: object) => app.request(`https://idp.example.test${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${principal.token}`, "content-type": "application/json" },
      body: JSON.stringify(body)
    });
    const usersPath = "/admin/tenants/tenant_ck/users";

    const created = await post(usersPath, { email: "revoked-invite@example.test", display_name: "Revoked Invite" });
    expect(created.status).toBe(201);
    const createdBody = await created.json() as { user: { id: string }; invitation_token: string };
    expect((await post(`${usersPath}/cancel-provision`, { user_id: createdBody.user.id })).status).toBe(204);
    expect(userRepository.listUsers()).toHaveLength(0);

    const activation = await post("/activate-account", {
      invitation_token: createdBody.invitation_token,
      email: "revoked-invite@example.test",
      password: "FixturePasswordOnly!42"
    });
    expect(activation.status).toBe(400);
    expect(await activation.json()).toEqual({ error: "invalid_invitation" });

    const active = await post(usersPath, { email: "already-active@example.test", display_name: "Already Active" });
    const activeBody = await active.json() as { user: { id: string }; invitation_token: string };
    expect((await post("/activate-account", {
      invitation_token: activeBody.invitation_token,
      email: "already-active@example.test",
      password: "FixturePasswordOnly!42"
    })).status).toBe(200);
    expect((await post(`${usersPath}/cancel-provision`, { user_id: activeBody.user.id })).status).toBe(409);
    expect(userRepository.listUsers()).toMatchObject([{ email: "already-active@example.test", status: "active" }]);
  });

  it("rejects a revoked service token with 403 and does not create a user", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const minted = await mintPrincipal(app, sessionToken);

    const revokeResponse = await app.request(
      `https://idp.example.test/admin/service-principals/${minted.id}/revoke`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${sessionToken}` }
      }
    );
    expect(revokeResponse.status).toBe(200);
    await expect(revokeResponse.json()).resolves.toMatchObject({
      id: minted.id,
      status: "revoked"
    });

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${minted.token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "after-revoke@example.test",
          display_name: "After Revoke"
        })
      }
    );
    expect(provisionResponse.status).toBe(403);
    expect(userRepository.listUsers()).toHaveLength(0);
  });

  it("returns 403 when a service token calls out-of-scope admin routes including mint", async () => {
    const { app } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const minted = await mintPrincipal(app, sessionToken);

    const createTenant = await app.request("https://idp.example.test/admin/tenants", {
      method: "POST",
      headers: {
        authorization: `Bearer ${minted.token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({ display_name: "Other", slug: "other" })
    });
    expect(createTenant.status).toBe(403);

    const mintAgain = await app.request("https://idp.example.test/admin/service-principals", {
      method: "POST",
      headers: {
        authorization: `Bearer ${minted.token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        label: "should-fail",
        scopes: ["tenant.read"]
      })
    });
    expect(mintAgain.status).toBe(403);

    const rotate = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/keys/rotate",
      {
        method: "POST",
        headers: { authorization: `Bearer ${minted.token}` }
      }
    );
    expect(rotate.status).toBe(403);
  });

  it("returns 401 for missing or unknown bearer on scoped routes", async () => {
    const { app, userRepository } = createFixture();

    const missing = await app.request("https://idp.example.test/admin/tenants");
    expect(missing.status).toBe(401);

    const unknown = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      {
        method: "POST",
        headers: {
          authorization: "Bearer totally-unknown-token",
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "nope@example.test",
          display_name: "Nope"
        })
      }
    );
    expect(unknown.status).toBe(401);
    expect(userRepository.listUsers()).toHaveLength(0);
  });

  it("keeps human admin login and the three invite routes working", async () => {
    const { app, auditRepository, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);

    const tenantsResponse = await app.request("https://idp.example.test/admin/tenants", {
      headers: { authorization: `Bearer ${sessionToken}` }
    });
    expect(tenantsResponse.status).toBe(200);

    const usersResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      { headers: { authorization: `Bearer ${sessionToken}` } }
    );
    expect(usersResponse.status).toBe(200);

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${sessionToken}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "human-provision@example.test",
          display_name: "Human Provision"
        })
      }
    );
    expect(provisionResponse.status).toBe(201);
    expect(userRepository.listUsers()).toHaveLength(1);

    const provisioned = auditRepository
      .listEvents()
      .find((event) => event.eventType === "user.provisioned");
    expect(provisioned).toMatchObject({
      actorType: "admin_user",
      actorId: "admin_1"
    });
  });

  it("does not accept management_api_token as a service principal", async () => {
    const { app } = createFixture();

    const response = await app.request("https://idp.example.test/admin/tenants", {
      headers: { authorization: "Bearer mgmt-token-not-for-provision" }
    });
    expect(response.status).toBe(401);
  });

  it("returns 403 when an active token lacks the route scope", async () => {
    const { app } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const minted = await mintPrincipal(app, sessionToken, ["tenant.read"]);

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_ck/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${minted.token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "missing-scope@example.test",
          display_name: "Missing Scope"
        })
      }
    );
    expect(provisionResponse.status).toBe(403);
  });
});

it("resends only a pending invitation, keeps the old link on mail failure and hides address eligibility", async () => {
  const { provisionUser } = await import("../../src/domain/users/provision-user");
  let allowed = true;
  let delivered = false;
  const send = vi.fn(async (_mail: { url: string }): Promise<"failed" | "sent"> => delivered ? "sent" : "failed");
  const { app, userRepository, auditRepository } = createFixture({
    mode: "live", tenants: new Set(["ck"]), db: {} as D1Database,
    transport: { send, allowRequest: async () => allowed, checkRequest: async () => "allowed" }
  });
  const email = "pending@example.test";
  const original = await provisionUser({ email, displayName: "Pending", tenantId: "tenant_ck", userRepository });
  const origin = "https://idp.example.test";
  const request = async (address: string, tenant = "ck") => {
    const res = await app.request(origin + "/activate-account/resend?ui_locales=en", {
      method: "POST", headers: { origin, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ tenant, email: address })
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    return res.text();
  };
  const generic = await request("unknown@example.test");
  expect(generic).toContain("latest link");
  expect(await request(email, "other")).toContain("Email is temporarily unavailable");
  allowed = false;
  expect(await request(email)).toBe(generic);
  expect(send).not.toHaveBeenCalled();
  allowed = true;
  expect(await request(email)).toBe(generic);
  expect(userRepository.listInvitations()).toEqual([original.invitation]);
  delivered = true;
  expect(await request(email)).toBe(generic);
  const url = new URL(send.mock.calls[1]![0].url);
  const replacement = new URLSearchParams(url.hash.slice(1)).get("token")!;
  const activate = (token: string) => app.request(origin + "/activate-account", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ email, invitation_token: token, password: "FixturePass-12345" })
  });
  expect((await activate(original.invitationToken)).status).toBe(400);
  expect((await activate(replacement)).status).toBe(200);
  const active = await userRepository.findUserByEmail("tenant_ck", email);
  expect(await request(email)).toBe(generic);
  expect(await userRepository.findUserByEmail("tenant_ck", email)).toEqual(active);
  expect(send).toHaveBeenCalledTimes(2);
  expect(JSON.stringify(auditRepository.listEvents())).not.toContain(replacement);
  for (const lang of ["zh", "en"]) {
    const page = await app.request(origin + "/activate-account?ui_locales=" + lang);
    expect(await page.text()).toContain("activate-account/resend?ui_locales=" + lang);
    const form = await app.request(origin + "/activate-account/resend?ui_locales=" + lang);
    expect(await form.text()).toContain(lang === "zh" ? "重发激活邮件" : "Resend activation email");
    const landing = await app.request("https://auth.example.test/t/ck/email/action/invite?ui_locales=" + lang);
    expect(await landing.text()).toContain("/api/activate-account/resend?tenant=ck");
  }
});

it("replaces expired invitations through the email-only admin path without returning a token", async () => {
  const { provisionUser } = await import("../../src/domain/users/provision-user");
  let allowed = false;
  const send = vi.fn(async (_mail: { url: string }) => "sent" as const);
  const { app, userRepository } = createFixture({
    mode: "live", tenants: new Set(["ck"]), db: {} as D1Database,
    transport: { send, allowRequest: async () => allowed, checkRequest: async () => "allowed" }
  });
  const original = await provisionUser({
    tenantId: "tenant_ck", userRepository, displayName: "Pending", email: "expired@example.test",
    now: new Date(Date.now() - 48 * 3600_000)
  });
  const principal = await mintPrincipal(app, await loginAsAdmin(app));
  const request = () => app.request(
    `https://idp.example.test/admin/tenants/tenant_ck/users/${original.user.id}/reissue-activation`, {
      method: "POST", headers: { authorization: `Bearer ${principal.token}`, "content-type": "application/json" },
      body: JSON.stringify({ send_invitation: true, require_email: true })
    });
  expect((await request()).status).toBe(429);
  expect(send).not.toHaveBeenCalled();
  allowed = true;
  const response = await request();
  expect(response.status).toBe(200);
  const result = await response.json();
  expect(result).toMatchObject({ email_delivery: "sent" });
  expect(result).not.toHaveProperty("activation_url");
  expect(result).not.toHaveProperty("invitation_token");
  expect(userRepository.listInvitations().filter(row => Date.parse(row.expiresAt) > Date.now())).toHaveLength(1);
  expect(send).toHaveBeenCalledTimes(1);
});

it("shows the same disabled notice before any recipient lookup and keeps old invite pages reachable", async () => {
  const { app, userRepository } = createFixture();
  const lookup = vi.spyOn(userRepository, "findUserByEmail");
  const origin = "https://idp.example.test";
  const url = origin + "/activate-account/resend?ui_locales=zh";
  const notice = "邮件暂不可用，请管理员复制激活链接";
  const page = await (await app.request(url)).text();
  expect(page).toContain(notice);
  expect(page).not.toContain("<form");
  expect(await (await app.request("https://auth.example.test/t/ck/email/action/invite?ui_locales=zh")).text()).toContain(notice);
  expect(await (await app.request(origin + "/t/ck/email/invitation/availability")).json()).toEqual({available:false});
  for (const email of ["unknown@example.test","pending@example.test"]) {
    const response = await app.request(url, {method:"POST", headers:{origin}, body:new URLSearchParams({tenant:"ck",email})});
    expect(await response.text()).toBe(page);
  }
  expect(lookup).not.toHaveBeenCalled();
});

it("invite_only keeps tenant selection hidden and other mail flows closed", async () => {
  const send = vi.fn(async () => "sent" as const);
  const { app } = createFixture({mode:"invite_only", tenants:new Set(["ck"]),db:{} as D1Database,
    transport:{send,allowRequest:async()=>true,checkRequest:async()=>"allowed"}});
  const origin = "https://auth.example.test";
  const base = origin + "/t/ck/email/";
  expect(await (await app.request(base+"invitation/availability")).json()).toEqual({available:true});
  expect((await app.request(base+"action/invite")).status).toBe(200);
  for (const kind of ["verify","reset"]) expect((await app.request(base+"action/"+kind)).status).toBe(404);
  expect((await app.request(base+"password/request",{method:"POST"})).status).toBe(404);
  expect((await app.request(base+"verification/resend")).status).toBe(403);
  const form = await app.request(origin+"/activate-account/resend");
  expect(form.headers.get("referrer-policy")).toBe("same-origin");
  expect(await form.text()).toContain('type="hidden" name="tenant" value="ck"');
  expect((await app.request(origin+"/activate-account/resend",{method:"POST",headers:{origin:"null"},body:new URLSearchParams({tenant:"ck"})})).status).toBe(400);
  expect(send).not.toHaveBeenCalled();
});

it.each(["exact", "different", "ordinary", "unmarked"] as const)("isolates private invitations (%s)", async variant => {
  const { provisionUser } = await import("../../src/domain/users/provision-user");
  const email = "qa-private@qa.example.test";
  const send = vi.fn(async () => "sent" as const);
  const { app, userRepository } = createFixture({
    mode: "invite_only", tenants: new Set(["ck"]), db: {} as D1Database,
    privateRecipient: variant === "ordinary" ? undefined : variant === "different" ? "qa-other@qa.example.test" : email,
    transport: { send, allowRequest: async () => true, checkRequest: async () => "allowed" }
  });
  const { user } = await provisionUser({
    tenantId: "tenant_ck", userRepository, displayName: "Test", email,
    testOrigin: variant === "unmarked" ? null : "test-kit"
  });
  const principal = await mintPrincipal(app, await loginAsAdmin(app), ["tenant.read", "user.provision"]);
  const issue = (require_email: boolean) => app.request(
    `https://idp.example.test/admin/tenants/tenant_ck/users/${user.id}/reissue-activation`, {
      method: "POST", headers: { authorization: `Bearer ${principal.token}`, "content-type": "application/json" },
      body: JSON.stringify({ send_invitation: true, require_email })
    });
  expect((await issue(false)).status).toBe(409);
  const res = await issue(true);
  if (variant === "ordinary") expect(await res.json()).toMatchObject({ email_delivery: "suppressed" });
  else if (variant === "exact") expect(await res.json()).toMatchObject({ email_delivery: "sent" });
  else expect(res.status).toBe(409);
  expect(send).toHaveBeenCalledTimes(variant === "exact" ? 1 : 0);
});

it("limits temporary principals to the two provisioning scopes and 15 minutes", async () => {
  const { app } = createFixture();
  const session = await loginAsAdmin(app);
  const mint = (ttl_seconds: number, scopes = ["tenant.read", "user.provision"]) =>
    app.request("https://idp.example.test/admin/service-principals", {
      method: "POST", headers: { authorization: `Bearer ${session}`, "content-type": "application/json" },
      body: JSON.stringify({ label: "pilot", scopes, ttl_seconds })
    });
  expect((await mint(901)).status).toBe(400);
  expect((await mint(900, ["tenant.read", "user.write"])).status).toBe(400);
  const data = await (await mint(900)).json() as MintResponse & { expires_at: string };
  const read = () => app.request("https://idp.example.test/admin/tenants", {
    headers: { authorization: `Bearer ${data.token}` }
  });
  expect((await read()).status).toBe(200);
  expect(Date.parse(data.expires_at) - Date.parse(data.created_at)).toBe(900000);
  const clock = vi.spyOn(Date, "now").mockReturnValue(Date.parse(data.expires_at));
  try { expect((await read()).status).toBe(401); } finally { clock.mockRestore(); }
});
