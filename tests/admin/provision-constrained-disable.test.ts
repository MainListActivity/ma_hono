import { describe, expect, it } from "vitest";

import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { createApp } from "../../src/app/app";
import type { KeyRepository } from "../../src/domain/keys/repository";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import type { User } from "../../src/domain/users/types";

const bootstrapHash = "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI";
const timestamp = "2026-01-01T00:00:00.000Z";
const TEST_PATTERN = "qa-[a-z0-9-]{1,40}@qa[.]maplayer[.]top";

const keyRotationRepository: KeyRepository = {
  async listActiveKeysForTenant() {
    return [];
  }
};

const keyRotationSigner: SigningKeySigner = {
  async loadActiveSigningKeyMaterial() {
    return null;
  },
  async ensureActiveSigningKeyMaterial(tenantId: string) {
    return {
      key: {
        id: "key_rotated",
        tenantId,
        kid: "kid_rotated",
        alg: "RS256",
        kty: "RSA",
        status: "active",
        publicJwk: { kty: "RSA", kid: "kid_rotated", alg: "RS256", use: "sig" }
      },
      privateJwk: { kty: "RSA", kid: "kid_rotated", alg: "RS256" }
    };
  }
};

const makeUser = (tenantId: string, id: string, email: string): User => ({
  id,
  tenantId,
  email,
  emailVerified: true,
  username: null,
  displayName: id,
  status: "active",
  kind: "human",
  createdAt: timestamp,
  updatedAt: timestamp
});

const createFixture = (options: { withPattern?: boolean } = {}) => {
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
      issuers: []
    },
    {
      id: "tenant_company",
      slug: "company",
      displayName: "Company",
      status: "active",
      issuers: []
    }
  ]);
  const userRepository = new MemoryUserRepository({
    users: [
      makeUser("tenant_ck", "u_testkit", "qa-cce-synth@qa.maplayer.top"),
      makeUser("tenant_ck", "u_legacy_nearmatch", "qa-legacy-nearmatch@qa.maplayer.top"),
      makeUser("tenant_ck", "u_customer", "lawyer@example.com"),
      makeUser("tenant_ck", "u_admin_member", "admin@example.test"),
      makeUser("tenant_company", "u_company_testish", "qa-cce-synth@qa.maplayer.top"),
      makeUser("tenant_company", "u_company_staff", "ops@company.test")
    ]
  });
  const app = createApp({
    accessTokenClaimsRepository: new MemoryAccessTokenClaimsRepository(),
    adminBootstrapPasswordHash: bootstrapHash,
    adminWhitelist: ["admin@example.test"],
    adminRepository,
    auditRepository,
    clientAuthMethodPolicyRepository: new MemoryClientAuthMethodPolicyRepository(),
    clientRepository: new MemoryClientRepository(),
    keyRepository: keyRotationRepository,
    managementApiToken: "mgmt-token",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    signer: keyRotationSigner,
    tenantRepository,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0),
    userRepository,
    ...(options.withPattern === false ? {} : { testUserDisableEmailPattern: TEST_PATTERN })
  });
  return { app, adminRepository, auditRepository, tenantRepository, userRepository };
};

const loginAsAdmin = async (app: ReturnType<typeof createFixture>["app"]) => {
  const response = await app.request("https://idp.example.test/admin/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "admin@example.test", password: "bootstrap-secret" })
  });
  expect(response.status).toBe(200);
  return ((await response.json()) as { session_token: string }).session_token;
};

const mintPrincipal = async (
  app: ReturnType<typeof createFixture>["app"],
  sessionToken: string,
  scopes: string[]
) => {
  const response = await app.request("https://idp.example.test/admin/service-principals", {
    method: "POST",
    headers: { authorization: `Bearer ${sessionToken}`, "content-type": "application/json" },
    body: JSON.stringify({ label: "scope-check", scopes })
  });
  expect(response.status).toBe(201);
  return (await response.json()) as { id: string; token: string };
};

const patchUser = (
  app: ReturnType<typeof createFixture>["app"],
  token: string,
  tenantId: string,
  userId: string,
  body: unknown
) =>
  app.request(`https://idp.example.test/admin/tenants/${tenantId}/users/${userId}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body)
  });

const provisionViaApi = async (
  app: ReturnType<typeof createFixture>["app"],
  token: string,
  tenantId: string,
  body: Record<string, unknown>,
  path: "users" | "users/test-provision" = "users/test-provision"
) => {
  const response = await app.request(`https://idp.example.test/admin/tenants/${tenantId}/${path}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body)
  });
  expect(response.status).toBe(201);
  return ((await response.json()) as { user: { id: string } }).user;
};

describe("user.provision 受限停用（最小能力）", () => {
  it("expiry 预览只读，只允许精确来源；即使跨 agent，不能跨 IdP provision principal", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const owner = await mintPrincipal(app, sessionToken, ["user.provision"]);
    const other = await mintPrincipal(app, sessionToken, ["user.provision"]);
    const created = await provisionViaApi(app, owner.token, "tenant_ck", { email:"qa-expiry@qa.maplayer.top", display_name:"Expiry" });
    const ordinary = await provisionViaApi(app, owner.token, "tenant_ck", { email:"qa-not-expiry@qa.maplayer.top", display_name:"Ordinary" }, "users");
    const req = (id: string, token: string, method: string) => app.request(`https://idp.example.test/admin/tenants/tenant_ck/users/${id}/test-kit-expiry`,
      { method, headers:{ authorization:`Bearer ${token}` } });
    expect(await (await req(created.id,owner.token,"GET")).json()).toEqual({eligible:true});
    expect(await (await req(ordinary.id,owner.token,"GET")).json()).toEqual({eligible:false});
    expect((await req(created.id,other.token,"POST")).status).toBe(403);
    expect((await req(created.id,sessionToken,"POST")).status).toBe(403);
    expect((await req(ordinary.id,owner.token,"POST")).status).toBe(403);
    expect((await userRepository.findUserById("tenant_ck", created.id))?.status).toBe("provisioned");
    expect(await (await req(created.id,owner.token,"POST")).json()).toEqual({disabled:true});
    expect(await (await req(created.id,owner.token,"POST")).json()).toEqual({disabled:true});
    expect((await userRepository.findUserById("tenant_ck", ordinary.id))?.status).toBe("provisioned");
  });
  it("允许停用本主体创建+测试标记+邮箱命中规则的账号并写审计", async () => {
    const { app, auditRepository, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["tenant.read", "user.read", "user.provision"]);

    // 专用入口显式来源证明（dot 终版）：调用方即使携带 test_origin 也被忽略——
    // 标记只由 /users/test-provision 路径服务端固定写入
    const created = await provisionViaApi(app, provisioner.token, "tenant_ck", {
      email: "qa-positive-path@qa.maplayer.top",
      display_name: "cce 合成监控",
      test_origin: "attacker-controlled-junk"
    });
    // 开户调用方传入的垃圾值不得生效——服务端固定值
    await expect(userRepository.findUserById("tenant_ck", created.id)).resolves.toMatchObject({
      testOrigin: "test-kit",
      createdByPrincipal: expect.any(String)
    });
    const res = await patchUser(app, provisioner.token, "tenant_ck", created.id, { status: "disabled" });
    expect(res.status).toBe(200);
    await expect(userRepository.findUserById("tenant_ck", created.id)).resolves.toMatchObject({ status: "disabled" });

    const events = auditRepository.listEvents();
    expect(events.find((event) => event.eventType === "user.status_changed" && event.targetId === created.id)).toMatchObject({
      actorType: "service_principal",
      payload: { from: "provisioned", to: "disabled", via: "provision_constrained" }
    });
  });

  it("负例：同形邮箱但由另一主体创建 → 403（dot 复核：只凭邮箱样式不足）", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const owner = await mintPrincipal(app, sessionToken, ["user.provision"]);
    const attacker = await mintPrincipal(app, sessionToken, ["user.provision"]);

    const created = await provisionViaApi(app, owner.token, "tenant_ck", {
      email: "qa-other-owner@qa.maplayer.top",
      display_name: "别人的测试号"
    });
    const res = await patchUser(app, attacker.token, "tenant_ck", created.id, { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", created.id)).resolves.toMatchObject({ status: "provisioned" });
  });

  it("专用入口语义：命中规则邮箱才开户；普通入口即使同主体同形邮箱也永不打标 → 403", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    // dot 负例核心：同一服务主体走普通开户入口、邮箱恰好命中规则——不得打标
    const plain = await provisionViaApi(app, provisioner.token, "tenant_ck", {
      email: "qa-normal-path@qa.maplayer.top",
      display_name: "普通入口同形邮箱"
    }, "users");
    await expect(userRepository.findUserById("tenant_ck", plain.id)).resolves.toMatchObject({
      testOrigin: null,
      createdByPrincipal: expect.any(String)
    });
    const res = await patchUser(app, provisioner.token, "tenant_ck", plain.id, { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", plain.id)).resolves.toMatchObject({ status: "provisioned" });

    // 专用入口对不命中规则的邮箱直接拒开（400）——标记与停用条件同源
    const rejected = await app.request("https://idp.example.test/admin/tenants/tenant_ck/users/test-provision", {
      method: "POST",
      headers: { authorization: `Bearer ${provisioner.token}`, "content-type": "application/json" },
      body: JSON.stringify({ email: "customer-like@example.com", display_name: "客户形态邮箱" })
    });
    expect(rejected.status).toBe(400);
    expect(await userRepository.findUserByEmail("tenant_ck", "customer-like@example.com")).toBeNull();
  });

  it("负例：同形邮箱存量账号（无来源记录/人类 admin 所建）→ 一律 403", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    // u_testkit / u_legacy_nearmatch 是 fixture 里无来源无标记的存量行——同形也必拒
    const res = await patchUser(app, provisioner.token, "tenant_ck", "u_testkit", { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", "u_testkit")).resolves.toMatchObject({ status: "active" });
    const legacy = await patchUser(app, provisioner.token, "tenant_ck", "u_legacy_nearmatch", { status: "disabled" });
    expect(legacy.status).toBe(403);
  });

  it("负例：普通客户邮箱不命中规则 → 403 且状态不变", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    const res = await patchUser(app, provisioner.token, "tenant_ck", "u_customer", { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", "u_customer")).resolves.toMatchObject({ status: "active" });
  });

  it("负例：owner/admin 成员邮箱不命中规则 → 403", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    const res = await patchUser(app, provisioner.token, "tenant_ck", "u_admin_member", { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", "u_admin_member")).resolves.toMatchObject({ status: "active" });
  });

  it("负例：公司租户即使邮箱命中规则也 → 403", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    const res = await patchUser(app, provisioner.token, "tenant_company", "u_company_testish", { status: "disabled" });
    expect(res.status).toBe(403);
    await expect(userRepository.findUserById("tenant_company", "u_company_testish")).resolves.toMatchObject({ status: "active" });
  });

  it("负例：专用入口在非 ck 租户零落盘（dot 复核）——403 且无用户行无审计开户事件", async () => {
    const { app, userRepository, auditRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    const before = auditRepository.listEvents().length;
    const res = await app.request("https://idp.example.test/admin/tenants/tenant_company/users/test-provision", {
      method: "POST",
      headers: { authorization: `Bearer ${provisioner.token}`, "content-type": "application/json" },
      body: JSON.stringify({ email: "qa-nonck-tenant@qa.maplayer.top", display_name: "非 ck 租户" })
    });
    expect(res.status).toBe(403);
    // 零落盘：无用户行、无 user.provisioned 审计事件
    expect(await userRepository.findUserByEmail("tenant_company", "qa-nonck-tenant@qa.maplayer.top")).toBeNull();
    const events = auditRepository.listEvents().slice(before);
    expect(events.filter((event) => event.eventType === "user.provisioned")).toHaveLength(0);
  });

  it("负例：恢复 active、附加字段、规则未配置 → 一律 403", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const provisioner = await mintPrincipal(app, sessionToken, ["user.provision"]);

    // 恢复 active
    expect((await patchUser(app, provisioner.token, "tenant_ck", "u_testkit", { status: "active" })).status).toBe(403);
    // 附加字段
    expect((await patchUser(app, provisioner.token, "tenant_ck", "u_testkit", { status: "disabled", display_name: "x" })).status).toBe(403);
    await expect(userRepository.findUserById("tenant_ck", "u_testkit")).resolves.toMatchObject({ status: "active" });

    // 规则未配置即全拒
    const bare = createFixture({ withPattern: false });
    const bareSession = await loginAsAdmin(bare.app);
    const bareProvisioner = await mintPrincipal(bare.app, bareSession, ["user.provision"]);
    expect((await patchUser(bare.app, bareProvisioner.token, "tenant_ck", "u_testkit", { status: "disabled" })).status).toBe(403);

    // 拒绝也写审计
    const denied = bare.auditRepository.listEvents().find((event) => event.eventType === "user.status_change.denied");
    expect(denied).toMatchObject({ payload: { via: "provision_constrained", reason: "disable_rule_unconfigured" } });
  });

  it("user.write 主体与人类 admin 不受限：恢复 active 与普通客户均可", async () => {
    const { app, userRepository } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const writer = await mintPrincipal(app, sessionToken, ["user.write"]);

    // user.write：普通客户可停用、可恢复
    expect((await patchUser(app, writer.token, "tenant_ck", "u_customer", { status: "disabled" })).status).toBe(200);
    expect((await patchUser(app, writer.token, "tenant_ck", "u_customer", { status: "active" })).status).toBe(200);

    // 人类 admin：公司租户不受影响
    expect((await patchUser(app, sessionToken, "tenant_company", "u_company_staff", { status: "disabled" })).status).toBe(200);
    await expect(userRepository.findUserById("tenant_company", "u_company_staff")).resolves.toMatchObject({ status: "disabled" });
  });

  it("没有任何 scope 的 token 依旧 403", async () => {
    const { app } = createFixture();
    const sessionToken = await loginAsAdmin(app);
    const reader = await mintPrincipal(app, sessionToken, ["user.read"]);
    expect((await patchUser(app, reader.token, "tenant_ck", "u_testkit", { status: "disabled" })).status).toBe(403);
  });
});
