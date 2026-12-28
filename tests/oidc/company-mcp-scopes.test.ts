import { describe, expect, it } from "vitest";

import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryConsentChallengeRepository } from "../../src/adapters/db/memory/memory-consent-challenge-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryRegistrationAccessTokenRepository } from "../../src/adapters/db/memory/memory-registration-access-token-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { createApp } from "../../src/app/app";
import type { Client } from "../../src/domain/clients/types";

const companyResource = "https://company.example.test/api/mcp";
const globalResource = "https://l.example.test/api/ops/mcp";
const companyScopes = [
  "company.work",
  "company.self_upgrade",
  "product.iterate",
  "product.ops"
] as const;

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

const createCompanyApp = (
  clientRepository = new MemoryClientRepository(),
  authorizationCodeRepository = new MemoryAuthorizationCodeRepository()
) =>
  createApp({
    authorizationCodeRepository,
    authorizeSessionResolver: () => ({ tenantId: "tenant_company", userId: "user-company" }),
    clientRepository,
    consentChallengeRepository: new MemoryConsentChallengeRepository(),
    loginChallengeRepository: new MemoryLoginChallengeRepository(),
    registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "management-secret",
    mcpResource: globalResource,
    mcpResourcesByTenant: {
      company: {
        resource: companyResource,
        scopes: [...companyScopes],
        defaultScopes: ["company.work"]
      }
    },
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    tenantRepository,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0)
  });

const register = async (
  app: ReturnType<typeof createApp>,
  body: Record<string, unknown>,
  tenantSlug = "company"
) =>
  app.request(`https://idp.example.test/t/${tenantSlug}/connect/mcp/register`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body)
  });

const baseRegistration = {
  client_name: "Company connector",
  application_type: "native",
  redirect_uris: ["http://127.0.0.1:43123/callback"],
  token_endpoint_auth_method: "none",
  resource: companyResource
};

const companyClient = (scope: string): Client => ({
  id: `client_${scope.replaceAll(".", "_")}`,
  tenantId: "tenant_company",
  clientId: `company-${scope}`,
  clientName: scope,
  applicationType: "native",
  grantTypes: ["authorization_code"],
  redirectUris: ["http://127.0.0.1:43123/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: "none",
  clientSecretHash: null,
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "native",
  accessTokenAudience: companyResource,
  allowedScopes: [scope],
  initiateLoginUri: null,
  claimHookUrl: null,
  claimHookAuthHeaderName: null,
  claimHookAuthHeaderValue: null
});

describe("AC-4 t/company 三场景 ManagedResourcePolicy", () => {
  it("discovery 精确公布 company.self_upgrade / product.iterate / product.ops，并保留 company.work", async () => {
    const app = createCompanyApp();
    const response = await app.request(
      "https://idp.example.test/t/company/.well-known/openid-configuration"
    );
    expect(response.status).toBe(200);
    const metadata = (await response.json()) as {
      mcp_resource: string;
      scopes_supported: string[];
    };
    expect(metadata.mcp_resource).toBe(companyResource);
    for (const scope of companyScopes) {
      expect(metadata.scopes_supported).toContain(scope);
    }
    expect(metadata.scopes_supported).not.toContain("content.read");
  });

  it("三个场景各自可显式授权；未批准范围拒绝；省略 scope 仅保留旧 company.work 默认", async () => {
    for (const scope of ["company.self_upgrade", "product.iterate", "product.ops"] as const) {
      const clientRepository = new MemoryClientRepository();
      const app = createCompanyApp(clientRepository);
      const response = await register(app, {
        ...baseRegistration,
        scope: `openid ${scope}`
      });
      expect(response.status).toBe(201);
      const body = (await response.json()) as { client_id: string; scope: string };
      const stored = await clientRepository.findByClientId(body.client_id);
      expect(body.scope).toBe(`openid ${scope}`);
      expect(stored?.allowedScopes).toEqual([scope]);
    }

    const defaultRepository = new MemoryClientRepository();
    const defaultApp = createCompanyApp(defaultRepository);
    const omitted = await register(defaultApp, { ...baseRegistration });
    expect(omitted.status).toBe(201);
    const omittedBody = (await omitted.json()) as { client_id: string };
    const omittedClient = await defaultRepository.findByClientId(omittedBody.client_id);
    expect(omittedClient?.allowedScopes).toEqual(["company.work"]);

    const unapproved = await register(createCompanyApp(), {
      ...baseRegistration,
      scope: "openid company.unknown"
    });
    expect(unapproved.status).toBe(400);
    const globalScope = await register(createCompanyApp(), {
      ...baseRegistration,
      scope: "openid content.read"
    });
    expect(globalScope.status).toBe(400);
  });

  it("resource / audience / 租户不匹配拒绝，且不修改旧 company.work 授权", async () => {
    const wrongResource = await register(createCompanyApp(), {
      ...baseRegistration,
      resource: globalResource,
      scope: "openid company.work"
    });
    expect(wrongResource.status).toBe(400);

    const wrongTenant = await register(
      createCompanyApp(),
      { ...baseRegistration, scope: "openid company.work" },
      "acme"
    );
    expect(wrongTenant.status).toBe(400);

    // 旧 company.work 客户端照旧可完成 authorize；范围没有自动扩展。
    const oldClient = companyClient("company.work");
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createCompanyApp(
      new MemoryClientRepository([oldClient]),
      authorizationCodeRepository
    );
    const response = await app.request(
      `https://idp.example.test/t/company/authorize?client_id=${encodeURIComponent(oldClient.clientId)}` +
        `&redirect_uri=${encodeURIComponent("http://127.0.0.1:43123/callback")}` +
        `&response_type=code&scope=${encodeURIComponent("openid company.work")}` +
        `&resource=${encodeURIComponent(companyResource)}&state=state-1` +
        `&code_challenge=challenge&code_challenge_method=S256`
    );
    expect(response.status).toBe(302);
    const code = authorizationCodeRepository.listAuthorizationCodes()[0];
    expect(code?.scope).toBe("openid company.work");
    expect(code?.resource).toBe(companyResource);
  });

  it("每个场景各自授权，scope 不会自动生成项目/代码权限 claim", async () => {
    for (const scope of ["company.self_upgrade", "product.iterate", "product.ops"] as const) {
      const client = companyClient(scope);
      const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
      const app = createCompanyApp(new MemoryClientRepository([client]), authorizationCodeRepository);
      const response = await app.request(
        `https://idp.example.test/t/company/authorize?client_id=${encodeURIComponent(client.clientId)}` +
          `&redirect_uri=${encodeURIComponent("http://127.0.0.1:43123/callback")}` +
          `&response_type=code&scope=${encodeURIComponent(`openid ${scope}`)}` +
          `&resource=${encodeURIComponent(companyResource)}&state=state-1` +
          `&code_challenge=challenge&code_challenge_method=S256`
      );
      expect(response.status).toBe(302);
      const stored = authorizationCodeRepository.listAuthorizationCodes()[0];
      expect(stored?.scope).toBe(`openid ${scope}`);
      // 授权码只记录 scope/resource；不存在 project/code 等领域授权字段。
      expect(Object.keys(stored ?? {})).not.toContain("project");
      expect(Object.keys(stored ?? {})).not.toContain("code_scope");
    }
  });
});