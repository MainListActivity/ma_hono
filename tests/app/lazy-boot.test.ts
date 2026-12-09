import { describe, expect, it, vi } from "vitest";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import { sha256Base64Url } from "../../src/lib/hash";
import type { LoginChallenge } from "../../src/domain/authorization/types";

const TEST_TOTP_KEY = new Uint8Array(32).fill(7);

const tenantRepository = new MemoryTenantRepository([{
  id: "tenant_acme", slug: "acme", displayName: "Acme", status: "active",
  issuers: [{
    id: "iss1", issuerType: "platform_path", issuerUrl: "https://idp.example.test/t/acme",
    domain: null, isPrimary: true, verificationStatus: "verified"
  }]
}]);

const buildChallenge = async (): Promise<{ challenge: LoginChallenge; token: string }> => {
  const token = crypto.randomUUID().replaceAll("-", "");
  return {
    token,
    challenge: {
      id: crypto.randomUUID(),
      tenantId: "tenant_acme",
      issuer: "https://idp.example.test/t/acme",
      clientId: "client_app1",
      redirectUri: "https://app.example.test/callback",
      scope: "openid",
      state: "state123",
      codeChallenge: "challenge",
      codeChallengeMethod: "S256",
      nonce: null,
      tokenHash: await sha256Base64Url(token),
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      consumedAt: null,
      createdAt: new Date().toISOString(),
      authenticatedUserId: null,
      mfaState: "none",
      mfaAttemptCount: 0,
      enrollmentAttemptCount: 0,
      totpEnrollmentSecretEncrypted: null
    }
  };
};

const buildLoginChallengeRepo = (challenges: LoginChallenge[]) => ({
  challenges,
  async create(c: LoginChallenge) { challenges.push(c); },
  async consume() { return true; },
  async findByTokenHash(hash: string) {
    return challenges.find((c) => c.tokenHash === hash && c.consumedAt === null) ?? null;
  },
  async setMfaState() {},
  async incrementMfaAttemptCount() { return 0; },
  async incrementEnrollmentAttemptCount() { return 0; },
  async satisfyMfa() {},
  async setTotpEnrollmentSecret() {},
  async completeEnrollment() {}
});

const buildApp = (
  loginChallengeRepo: ReturnType<typeof buildLoginChallengeRepo>,
  totpKeyLoader: () => Promise<Uint8Array>,
  contentPolicyLoader: () => Promise<null>
) =>
  createApp({
    adminBootstrapPasswordHash: "x",
    adminWhitelist: [],
    authDomain: "idp.example.test",
    oidcHost: "idp.example.test",
    managementApiToken: "token",
    tenantRepository,
    clientRepository: new MemoryClientRepository(),
    clientAuthMethodPolicyRepository: new MemoryClientAuthMethodPolicyRepository(),
    userRepository: new MemoryUserRepository({ policies: [], users: [], passwordCredentials: [] }),
    loginChallengeLookupRepository: loginChallengeRepo,
    loginChallengeRepository: loginChallengeRepo,
    auditRepository: new MemoryAuditRepository(),
    authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
    browserSessionRepository: new MemoryUserSessionRepository(),
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: totpKeyLoader,
    contentReaderPolicy: contentPolicyLoader
  });

describe("惰性启动加载", () => {
  it("非 TOTP/scope 端点（challenge-info）不触发 totp 密钥与内容策略加载", async () => {
    const { challenge, token } = await buildChallenge();
    const repo = buildLoginChallengeRepo([challenge]);
    const totpLoader = vi.fn(async () => TEST_TOTP_KEY);
    const policyLoader = vi.fn(async () => null);
    const app = buildApp(repo, totpLoader, policyLoader);

    const res = await app.request(
      `https://idp.example.test/login/acme/challenge-info?login_challenge=${token}`
    );

    // 端点正常工作（无 policy 行 → methods 为空）
    expect(res.status).toBe(200);
    // 两个惰性加载器均未被触发——这是性能契约
    expect(totpLoader).not.toHaveBeenCalled();
    expect(policyLoader).not.toHaveBeenCalled();
  });

  it("authorize 登录重定向路径同样不触发惰性加载", async () => {
    const repo = buildLoginChallengeRepo([]);
    const totpLoader = vi.fn(async () => TEST_TOTP_KEY);
    const policyLoader = vi.fn(async () => null);
    const app = buildApp(repo, totpLoader, policyLoader);

    const res = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=missing&redirect_uri=https%3A%2F%2Fapp.example.test%2Fcallback&response_type=code&scope=openid"
    );

    expect([400, 302]).toContain(res.status);
    expect(totpLoader).not.toHaveBeenCalled();
    expect(policyLoader).not.toHaveBeenCalled();
  });

  it("直接传 Uint8Array（测试/内存模式）时行为不变", async () => {
    const { challenge, token } = await buildChallenge();
    const repo = buildLoginChallengeRepo([challenge]);
    const app = createApp({
      adminBootstrapPasswordHash: "x",
      adminWhitelist: [],
      authDomain: "idp.example.test",
      oidcHost: "idp.example.test",
      managementApiToken: "token",
      tenantRepository,
      clientRepository: new MemoryClientRepository(),
      clientAuthMethodPolicyRepository: new MemoryClientAuthMethodPolicyRepository(),
      userRepository: new MemoryUserRepository({ policies: [], users: [], passwordCredentials: [] }),
      loginChallengeLookupRepository: repo,
      loginChallengeRepository: repo,
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: TEST_TOTP_KEY
    });

    const res = await app.request(
      `https://idp.example.test/login/acme/challenge-info?login_challenge=${token}`
    );
    expect(res.status).toBe(200);
  });
});
