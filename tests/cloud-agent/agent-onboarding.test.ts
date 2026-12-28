import { exportJWK, generateKeyPair } from "jose";
import { Hono } from "hono";
import { describe, expect, it } from "vitest";

import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryAccessTokenRevocationRepository } from "../../src/adapters/db/memory/memory-access-token-revocation-repository";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import {
  MemoryAccessTokenIssuanceRepository,
  MemoryCloudAgentRepository
} from "../../src/adapters/db/memory/memory-cloud-agent-repository";
import { MemoryConsentChallengeRepository } from "../../src/adapters/db/memory/memory-consent-challenge-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryRefreshTokenRepository } from "../../src/adapters/db/memory/memory-refresh-token-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { createApp } from "../../src/app/app";
import type { Client } from "../../src/domain/clients/types";
import type { AccessTokenIssuanceRecord } from "../../src/domain/cloud-agent/types";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import { sha256Base64Url } from "../../src/lib/hash";

const companyResource = "https://company.example.test/api/mcp";
const globalResource = "https://l.example.test/api/ops/mcp";

const tenantRepository = new MemoryTenantRepository([
  {
    id: "tenant_company",
    slug: "company",
    displayName: "Company",
    status: "active",
    issuers: [{
      id: "issuer_company",
      issuerType: "platform_path",
      issuerUrl: "https://idp.example.test/t/company",
      domain: null,
      isPrimary: true,
      verificationStatus: "verified"
    }]
  },
  {
    id: "tenant_acme",
    slug: "acme",
    displayName: "Acme",
    status: "active",
    issuers: [{
      id: "issuer_acme",
      issuerType: "platform_path",
      issuerUrl: "https://idp.example.test/t/acme",
      domain: null,
      isPrimary: true,
      verificationStatus: "verified"
    }]
  }
]);

const companyMcpClient: Client = {
  id: "client_record_company_mcp",
  tenantId: "tenant_company",
  clientId: "company-mcp",
  clientName: "Company MCP",
  applicationType: "native",
  grantTypes: ["authorization_code", "refresh_token"],
  redirectUris: ["https://company.example.test/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: "none",
  clientSecretHash: null,
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "native",
  accessTokenAudience: companyResource,
  allowedScopes: ["company.work", "company.self_upgrade", "product.iterate", "product.ops"],
  initiateLoginUri: null,
  claimHookUrl: null,
  claimHookAuthHeaderName: null,
  claimHookAuthHeaderValue: null
};

const humanWebClient: Client = {
  id: "client_record_web",
  tenantId: "tenant_company",
  clientId: "company-web",
  clientName: "Company Web",
  applicationType: "web",
  grantTypes: ["authorization_code", "refresh_token"],
  redirectUris: ["https://company.example.test/web-callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: "none",
  clientSecretHash: null,
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "spa",
  accessTokenAudience: "company-api",
  initiateLoginUri: null,
  claimHookUrl: null,
  claimHookAuthHeaderName: null,
  claimHookAuthHeaderValue: null
};

const createSigner = async (): Promise<{ signer: SigningKeySigner; material: SigningKeyMaterial }> => {
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const material: SigningKeyMaterial = {
    key: {
      id: "key_company",
      tenantId: "tenant_company",
      kid: "kid-company",
      alg: "RS256",
      kty: "RSA",
      status: "active",
      publicJwk: { ...publicJwk, alg: "RS256", kid: "kid-company", use: "sig" }
    },
    privateJwk: { ...privateJwk, alg: "RS256", kid: "kid-company" }
  };
  return {
    material,
    signer: {
      async ensureActiveSigningKeyMaterial() { return material; },
      async loadActiveSigningKeyMaterial() { return material; }
    }
  };
};

interface FixtureOptions {
  withSigner?: boolean;
  accessTokenIssuanceRepository?: MemoryAccessTokenIssuanceRepository;
  cloudAgentLoginOrigins?: readonly string[];
}

export const createCloudAgentFixture = async (options: FixtureOptions = {}) => {
  const opsBearer = "ops-bearer-token-1234567890abcdefghi";
  const readerBearer = "reader-bearer-token-1234567890abcde";
  const otherScopeBearer = "tenant-bearer-token-1234567890abcd";
  const now = new Date().toISOString();
  const adminRepository = new MemoryAdminRepository({
    servicePrincipals: [
      {
        id: "principal-ops", label: "ops", tokenHash: await sha256Base64Url(opsBearer),
        scopes: ["user.read", "user.write", "user.provision"], status: "active",
        createdAt: now, revokedAt: null, createdBy: "fixture"
      },
      {
        id: "principal-reader", label: "reader", tokenHash: await sha256Base64Url(readerBearer),
        scopes: ["user.read"], status: "active", createdAt: now, revokedAt: null, createdBy: "fixture"
      },
      {
        id: "principal-other", label: "other", tokenHash: await sha256Base64Url(otherScopeBearer),
        scopes: ["tenant.read"], status: "active", createdAt: now, revokedAt: null, createdBy: "fixture"
      }
    ]
  });
  const auditRepository = new MemoryAuditRepository();
  const userRepository = new MemoryUserRepository({
    users: [{
      id: "human-user",
      tenantId: "tenant_company",
      email: "human@company.test",
      emailVerified: true,
      username: null,
      displayName: "Human Owner",
      status: "active",
      kind: "human",
      createdAt: now,
      updatedAt: now
    }]
  });
  const clientRepository = new MemoryClientRepository([
    companyMcpClient,
    humanWebClient,
    {
      id: "client_record_introspect",
      tenantId: "tenant_company",
      clientId: "introspect-client",
      clientName: "Introspect client",
      applicationType: "web",
      grantTypes: ["client_credentials"],
      redirectUris: [],
      responseTypes: [],
      tokenEndpointAuthMethod: "client_secret_basic",
      clientSecretHash: await sha256Base64Url("introspect-secret"),
      trustLevel: "first_party_trusted",
      consentPolicy: "skip",
      clientProfile: "web",
      accessTokenAudience: companyResource,
      allowedScopes: ["company.work"],
      initiateLoginUri: null,
      claimHookUrl: null,
      claimHookAuthHeaderName: null,
      claimHookAuthHeaderValue: null
    }
  ]);
  // Matches Operations' existing machineClientSpec(gateway): confidential,
  // first-party client_credentials only, aud=company, admin-fixed ac=gateway.
  const genericIntrospector = await clientRepository.findByClientId("introspect-client");
  await clientRepository.create({
    ...genericIntrospector!,
    id: "client_record_company_gateway",
    clientId: "company-gateway",
    clientName: "Company gateway",
    accessTokenAudience: "company",
    clientSecretHash: await sha256Base64Url("gateway-fixture-secret")
  });
  const accessTokenClaimsRepository = new MemoryAccessTokenClaimsRepository();
  await accessTokenClaimsRepository.createMany([{
    id: "company_gateway_access_claim",
    clientId: "client_record_company_gateway",
    tenantId: "tenant_company",
    claimName: "ac",
    sourceType: "fixed",
    fixedValue: "gateway",
    valueType: "string",
    userField: null,
    hookField: null,
    createdAt: now,
    updatedAt: now
  }]);
  const cloudAgentRepository = new MemoryCloudAgentRepository();
  const accessTokenIssuanceRepository =
    options.accessTokenIssuanceRepository ?? new MemoryAccessTokenIssuanceRepository();
  const refreshTokenRepository = new MemoryRefreshTokenRepository();
  const accessTokenRevocationRepository = new MemoryAccessTokenRevocationRepository();
  const browserSessionRepository = new MemoryUserSessionRepository();
  const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
  const { signer } = options.withSigner ? await createSigner() : { signer: undefined };

  const create = () => createApp({
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    adminRepository,
    auditRepository,
    tenantRepository,
    userRepository,
    clientRepository,
    accessTokenClaimsRepository,
    clientAuthMethodPolicyRepository: new MemoryClientAuthMethodPolicyRepository(),
    authorizationCodeRepository,
    loginChallengeRepository: new MemoryLoginChallengeRepository(),
    consentChallengeRepository: new MemoryConsentChallengeRepository(),
    browserSessionRepository,
    refreshTokenRepository,
    accessTokenRevocationRepository,
    cloudAgentRepository,
    accessTokenIssuanceRepository,
    ...(signer === undefined ? {} : { signer }),
    managementApiToken: "management-secret",
    mcpResource: globalResource,
    mcpResourcesByTenant: {
      company: {
        resource: companyResource,
        scopes: [
          "company.work",
          "company.self_upgrade",
          "product.iterate",
          "product.ops"
        ],
        defaultScopes: ["company.work"]
      }
    },
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    cloudAgentLoginOrigins: options.cloudAgentLoginOrigins ?? ["https://auth.example.test", "https://company.example.test"],
    authorizeSessionResolver: async (context) => {
      const cookie = context.req.header("cookie") ?? "";
      const match = cookie.match(/(?:^|;\s*)user_session=([^;]+)/u);
      if (match === null) return null;
      const session = await browserSessionRepository.findByTokenHash(
        await sha256Base64Url(match[1]!)
      );
      if (session === null) return null;
      const record = await cloudAgentRepository.findSession(session.tenantId, session.id);
      if (record === null) return { tenantId: session.tenantId, userId: session.userId };
      return {
        tenantId: session.tenantId,
        userId: session.userId,
        browserSessionId: session.id,
        cloudAgent: true
      };
    },
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0)
  });

  const app = create();
  const authApp = new Hono().route("/api", create());
  const opsHeaders = { authorization: `Bearer ${opsBearer}`, "content-type": "application/json" };
  const readerHeaders = { authorization: `Bearer ${readerBearer}`, "content-type": "application/json" };
  const otherHeaders = { authorization: `Bearer ${otherScopeBearer}`, "content-type": "application/json" };

  const provision = async (identityKey: string, displayName?: string) => {
    const response = await app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities",
      {
        method: "POST",
        headers: opsHeaders,
        body: JSON.stringify({
          identity_key: identityKey,
          ...(displayName === undefined ? {} : { display_name: displayName })
        })
      }
    );
    expect([200, 201]).toContain(response.status);
    return (await response.json()) as {
      user: { id: string; identity_key: string; kind: string; status: string; email: string };
      identity_key: string;
      reused: boolean;
    };
  };

  const issueLoginLink = async (identityKey: string, destination: string) => {
    const response = await app.request(
      `https://idp.example.test/admin/tenants/tenant_company/agent-identities/${encodeURIComponent(identityKey)}/login-links`,
      {
        method: "POST",
        headers: opsHeaders,
        body: JSON.stringify({ destination })
      }
    );
    return response;
  };

  const openLoginPage = async (loginUrl: string) => {
    const url = new URL(loginUrl);
    const response = await authApp.request(
      `https://auth.example.test/api${url.pathname.replace(/^\/api/u, "")}${url.search}`
    );
    return response;
  };

  const consumeLoginPage = async ({
    loginUrl,
    csrf,
    cookie,
    tenant
  }: {
    loginUrl: string;
    csrf: string;
    cookie: string;
    tenant?: string;
  }) => {
    const url = new URL(loginUrl);
    const code = url.searchParams.get("code") ?? "";
    return authApp.request(`https://auth.example.test/api/agent-login/consume`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie,
        origin: "https://auth.example.test"
      },
      body: new URLSearchParams({
        code,
        csrf,
        ...(tenant === undefined ? {} : { tenant })
      }).toString()
    });
  };

  return {
    app,
    authApp,
    opsHeaders,
    readerHeaders,
    otherHeaders,
    adminRepository,
    auditRepository,
    userRepository,
    clientRepository,
    accessTokenClaimsRepository,
    tenantRepository,
    cloudAgentRepository,
    accessTokenIssuanceRepository,
    refreshTokenRepository,
    accessTokenRevocationRepository,
    browserSessionRepository,
    authorizationCodeRepository,
    provision,
    issueLoginLink,
    openLoginPage,
    consumeLoginPage
  };
};

export const extractCookie = (response: Response, name: string): string | null => {
  const setCookies = response.headers.getSetCookie?.() ?? [];
  for (const cookie of setCookies) {
    const match = cookie.match(new RegExp(`(?:^|,\\s*)${name}=([^;]*)`, "u"));
    if (match !== null) return match[1] ?? null;
  }
  for (const cookie of [response.headers.get("set-cookie") ?? ""]) {
    const match = cookie.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`, "u"));
    if (match !== null) return match[1] ?? null;
  }
  return null;
};

describe("AC-1 无密码合成 Agent 用户", () => {
  it("幂等创建同一稳定主体，隔离另一个合成主体，不写密码、不接管真实账号", async () => {
    const fixture = await createCloudAgentFixture();
    const first = await fixture.provision("ops-agent-alpha", "Alpha");
    expect(first.reused).toBe(false);
    expect(first.user.kind).toBe("agent");
    expect(first.user.status).toBe("active");

    const second = await fixture.provision("ops-agent-alpha", "Alpha");
    expect(second.reused).toBe(true);
    expect(second.user.id).toBe(first.user.id);

    const other = await fixture.provision("ops-agent-beta", "Beta");
    expect(other.reused).toBe(false);
    expect(other.user.id).not.toBe(first.user.id);

    // 重复请求即使改用同名显示名也不会接管真实用户或另一主体。
    const sameDisplay = await fixture.provision("ops-agent-alpha", "Human Owner");
    expect(sameDisplay.user.id).toBe(first.user.id);
    expect((await fixture.userRepository.findUserById("tenant_company", "human-user"))?.displayName)
      .toBe("Human Owner");

    const credential = await fixture.userRepository.findPasswordCredentialByUserId(
      "tenant_company",
      first.user.id
    );
    expect(credential).toBeNull();
    expect(fixture.cloudAgentRepository.listBindings()).toHaveLength(2);
    expect(fixture.cloudAgentRepository.listBindings().map((binding) => binding.userId))
      .toEqual(expect.arrayContaining([first.user.id, other.user.id]));
  });

  it("拒绝按邮箱接管、非授权主体与跨租户访问", async () => {
    const fixture = await createCloudAgentFixture();
    const emailAttempt = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities",
      {
        method: "POST",
        headers: fixture.opsHeaders,
        body: JSON.stringify({
          identity_key: "ops-agent-email",
          email: "human@company.test"
        })
      }
    );
    expect(emailAttempt.status).toBe(400);

    const missingAuth = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ identity_key: "ops-agent-noauth" })
      }
    );
    expect(missingAuth.status).toBe(401);

    const readOnly = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities",
      {
        method: "POST",
        headers: fixture.readerHeaders,
        body: JSON.stringify({ identity_key: "ops-agent-readonly" })
      }
    );
    expect(readOnly.status).toBe(403);

    const wrongScope = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities",
      {
        method: "POST",
        headers: fixture.otherHeaders,
        body: JSON.stringify({ identity_key: "ops-agent-other" })
      }
    );
    expect(wrongScope.status).toBe(403);

    const unknownTenant = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_unknown/agent-identities",
      {
        method: "POST",
        headers: fixture.opsHeaders,
        body: JSON.stringify({ identity_key: "ops-agent-unknown" })
      }
    );
    expect(unknownTenant.status).toBe(404);

    // 同一 identity_key 在不同租户下必须隔离为不同主体。
    const acmeCreate = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/agent-identities",
      {
        method: "POST",
        headers: fixture.opsHeaders,
        body: JSON.stringify({ identity_key: "ops-agent-alpha" })
      }
    );
    expect(acmeCreate.status).toBe(201);
    const acme = (await acmeCreate.json()) as { user: { id: string } };
    const company = await fixture.provision("ops-agent-alpha");
    expect(acme.user.id).not.toBe(company.user.id);
  });
});

describe("AC-2 单次免密浏览器登录网址", () => {
  it.each([false, true])("合成会话登记失败（是否已落库：%s）时拒绝交付并清理会话", async (written) => {
    const fixture = await createCloudAgentFixture();
    await fixture.provision("ops-agent-session-store-failure");
    const issued = await fixture.issueLoginLink("ops-agent-session-store-failure", "https://company.example.test/continue");
    const { login_url: loginUrl } = await issued.json() as { login_url: string };
    const page = await fixture.openLoginPage(loginUrl);
    const csrf = extractCookie(page, "agent_login_csrf")!;
    const originalCreate = fixture.cloudAgentRepository.createSession.bind(fixture.cloudAgentRepository);
    fixture.cloudAgentRepository.createSession = async (record) => {
      if (written) await originalCreate(record);
      throw new Error("synthetic store failure");
    };
    const args = { loginUrl, csrf, cookie: `agent_login_csrf=${csrf}` };
    const failed = await fixture.consumeLoginPage(args);
    expect({
      status: failed.status,
      hasBrowserCookie: extractCookie(failed, "user_session") !== null,
      browserSessionCount: fixture.browserSessionRepository.listSessions().length,
      activeRegistryCount: fixture.cloudAgentRepository.listSessions().filter((session) => session.revokedAt === null).length,
      replayStatus: (await fixture.consumeLoginPage(args)).status,
    }).toEqual({ status: 503, hasBrowserCookie: false, browserSessionCount: 0, activeRegistryCount: 0, replayStatus: 400 });
    expect(await failed.json()).toEqual({ error: "temporarily_unavailable" });
    expect(fixture.auditRepository.listEvents().some((event) => event.eventType === "cloud_agent.login_link.consumed")).toBe(false);
  });

  it("600 秒单次消费后建立 auth 域会话；重复/并发/过期/伪造/跨租户/非批准跳转拒绝", async () => {
    const fixture = await createCloudAgentFixture();
    const agent = await fixture.provision("ops-agent-login");
    const issued = await fixture.issueLoginLink(
      "ops-agent-login",
      "https://company.example.test/continue?from=agent"
    );
    expect(issued.status).toBe(201);
    const issuedBody = (await issued.json()) as {
      login_url: string;
      expires_at: string;
      expires_in: number;
      grant_id: string;
    };
    expect(issuedBody.expires_in).toBe(600);
    expect(Date.parse(issuedBody.expires_at) - Date.now()).toBeGreaterThan(590_000);
    expect(issuedBody.login_url).toContain("https://auth.example.test/api/agent-login?code=");

    const loginUrl = new URL(issuedBody.login_url);
    const code = loginUrl.searchParams.get("code") ?? "";
    expect(code.length).toBeGreaterThanOrEqual(40);
    const storedGrants = fixture.cloudAgentRepository.listLoginGrants();
    expect(storedGrants).toHaveLength(1);
    expect(JSON.stringify(storedGrants)).not.toContain(code);
    expect(JSON.stringify(fixture.auditRepository.listEvents())).not.toContain(code);

    // GET 只是确认页，不消费（链接预览/预取不会意外消费）。
    const page = await fixture.openLoginPage(issuedBody.login_url);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain("Continue");
    expect(fixture.cloudAgentRepository.listLoginGrants()[0]?.consumedAt).toBeNull();
    const csrf = extractCookie(page, "agent_login_csrf");
    expect(csrf).toBeTypeOf("string");
    // CSP 必须放行表单提交后的 303 目的地 origin，否则真实浏览器会拦截跨源跳转。
    const csp = page.headers.get("content-security-policy") ?? "";
    expect(csp).toContain("form-action 'self' https://company.example.test");
    // 泛放行 https: 会被回归拦下；白名单源应逐个出现。
    expect(csp).not.toContain("form-action 'self' https:;");
    expect(csp).toContain("https://auth.example.test");
    expect(csp).not.toContain("http://");
    // 非 https 源不进入 form-action。
    const nonHttps = await fixture.authApp.request(
      `https://auth.example.test/api/agent-login?code=${code}`,
      { headers: {} }
    );
    expect(nonHttps.status).toBe(200);

    // 缺 CSRF、跨站 Origin 都拒绝。
    const csrfCookieName = ["agent", "login", "csrf"].join("_");
    const csrfCookie = `${csrfCookieName}=${csrf ?? ""}`;
    const noCsrf = await fixture.authApp.request("https://auth.example.test/api/agent-login/consume", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", cookie: csrfCookie },
      body: new URLSearchParams({ code }).toString()
    });
    expect(noCsrf.status).toBe(400);
    const badOrigin = await fixture.authApp.request("https://auth.example.test/api/agent-login/consume", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        cookie: csrfCookie,
        origin: "https://evil.example"
      },
      body: new URLSearchParams({ code, csrf: csrf ?? "" }).toString()
    });
    expect(badOrigin.status).toBe(400);

    // 跨租户 hint 拒绝且不消费。
    const crossTenant = await fixture.consumeLoginPage({
      loginUrl: issuedBody.login_url,
      csrf: csrf ?? "",
      cookie: csrfCookie,
      tenant: "tenant_acme"
    });
    expect(crossTenant.status).toBe(400);
    expect(fixture.cloudAgentRepository.listLoginGrants()[0]?.consumedAt).toBeNull();

    const consumed = await fixture.consumeLoginPage({
      loginUrl: issuedBody.login_url,
      csrf: csrf ?? "",
      cookie: csrfCookie
    });
    expect(consumed.status).toBe(303);
    expect(consumed.headers.get("location")).toBe("https://company.example.test/continue?from=agent");
    const sessionCookie = extractCookie(consumed, "user_session");
    expect(sessionCookie).toBeTypeOf("string");
    const sessions = fixture.browserSessionRepository.listSessions();
    expect(sessions).toHaveLength(1);
    expect(sessions[0]?.userId).toBe(agent.user.id);
    expect(fixture.cloudAgentRepository.listSessions()[0]?.userId).toBe(agent.user.id);

    // 第二次（重放）拒绝，不建第二个会话。
    const replay = await fixture.consumeLoginPage({
      loginUrl: issuedBody.login_url,
      csrf: csrf ?? "",
      cookie: csrfCookie
    });
    expect(replay.status).toBe(400);
    expect(fixture.browserSessionRepository.listSessions()).toHaveLength(1);

    // 伪造 code 拒绝。
    const forged = await fixture.consumeLoginPage({
      loginUrl: "https://auth.example.test/api/agent-login?code=forged-code-forged-code-forged-code",
      csrf: csrf ?? "",
      cookie: csrfCookie
    });
    expect(forged.status).toBe(400);

    // 非批准跳转：签发时拒绝外部源与 http 源。
    const blockedDestination = await fixture.issueLoginLink(
      "ops-agent-login",
      "https://evil.example/callback"
    );
    expect(blockedDestination.status).toBe(400);
    const httpDestination = await fixture.issueLoginLink(
      "ops-agent-login",
      "http://auth.example.test/continue"
    );
    expect(httpDestination.status).toBe(400);

    // 并发第二次：两个并行 POST 只有一个成功。
    const issued2 = await fixture.issueLoginLink(
      "ops-agent-login",
      "https://company.example.test/continue2"
    );
    const body2 = (await issued2.json()) as { login_url: string };
    const page2 = await fixture.openLoginPage(body2.login_url);
    const csrf2 = extractCookie(page2, "agent_login_csrf");
    const [firstRace, secondRace] = await Promise.all([
      fixture.consumeLoginPage({ loginUrl: body2.login_url, csrf: csrf2 ?? "", cookie: `${csrfCookieName}=${csrf2}` }),
      fixture.consumeLoginPage({ loginUrl: body2.login_url, csrf: csrf2 ?? "", cookie: `${csrfCookieName}=${csrf2}` })
    ]);
    const statuses = [firstRace.status, secondRace.status].sort();
    expect(statuses).toEqual([303, 400]);
    expect(fixture.browserSessionRepository.listSessions()).toHaveLength(2);
  });

  it("过期或被预览的链接不消费；审计与持久层不出现明文授权码或会话凭据", async () => {
    const fixture = await createCloudAgentFixture();
    await fixture.provision("ops-agent-expired");
    const issued = await fixture.issueLoginLink(
      "ops-agent-expired",
      "https://company.example.test/continue"
    );
    const body = (await issued.json()) as { login_url: string; grant_id: string };
    const code = new URL(body.login_url).searchParams.get("code") ?? "";
    // 模拟过期：用服务端时钟之后的时刻无法直接改，重放一次已知过期 grant 由仓储判定；
    // 这里通过直接构造已过期 grant 验证消费拒绝。
    const expiredGrant = {
      id: "alg_expired",
      tenantId: "tenant_company",
      userId: (await fixture.provision("ops-agent-expired")).user.id,
      identityKey: "ops-agent-expired",
      issuerType: "service_principal",
      issuerId: "principal-ops",
      destination: "https://company.example.test/continue",
      codeHash: await sha256Base64Url("expired-code-expired-code-expired-code"),
      expiresAt: new Date(Date.now() - 1000).toISOString(),
      consumedAt: null,
      createdAt: new Date(Date.now() - 700_000).toISOString()
    };
    await fixture.cloudAgentRepository.createLoginGrant(expiredGrant);
    const page = await fixture.authApp.request(
      "https://auth.example.test/api/agent-login?code=expired-code-expired-code-expired-code",
      { headers: { purpose: "prefetch" } }
    );
    expect(page.status).toBe(400);

    // 原始链接只做预览（带 Purpose: prefetch）也不消费。
    const preview = await fixture.authApp.request(
      `https://auth.example.test/api/agent-login?code=${encodeURIComponent(code)}`,
      { headers: { purpose: "prefetch", "sec-fetch-mode": "no-cors" } }
    );
    expect(preview.status).toBe(200);
    expect(fixture.cloudAgentRepository.listLoginGrants()
      .find((grant) => grant.id === body.grant_id)?.consumedAt).toBeNull();

    const audit = JSON.stringify(fixture.auditRepository.listEvents());
    expect(audit).not.toContain(code);
    expect(audit).not.toContain("agent_login_csrf");
    const sessions = fixture.cloudAgentRepository.listSessions();
    expect(JSON.stringify(sessions)).not.toContain("user_session");
  });
});
