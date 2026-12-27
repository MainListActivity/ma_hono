import { describe, expect, it, vi } from "vitest";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import { dynamicClientRegistrationSchema } from "../../src/domain/clients/registration-schema";
import type { Client } from "../../src/domain/clients/types";
import { sha256Base64Url } from "../../src/lib/hash";

const tenantRepository = new MemoryTenantRepository([
  {
    id: "tenant_acme",
    slug: "acme",
    displayName: "Acme",
    status: "active",
    issuers: [
      {
        id: "issuer_platform_acme",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/acme",
        domain: null,
        isPrimary: true,
        verificationStatus: "verified"
      },
      {
        id: "issuer_custom_acme",
        issuerType: "custom_domain",
        issuerUrl: "https://login.acme.test",
        domain: "login.acme.test",
        isPrimary: false,
        verificationStatus: "verified"
      }
    ]
  },
  {
    id: "tenant_disabled",
    slug: "disabled",
    displayName: "Disabled",
    status: "disabled",
    issuers: [
      {
        id: "issuer_platform_disabled",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/disabled",
        domain: null,
        isPrimary: true,
        verificationStatus: "verified"
      }
    ]
  },
  {
    id: "tenant_beta",
    slug: "beta",
    displayName: "Beta",
    status: "active",
    issuers: [
      {
        id: "issuer_platform_beta",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/beta",
        domain: null,
        isPrimary: true,
        verificationStatus: "verified"
      }
    ]
  }
]);

const clients: Client[] = [
  {
    id: "client_record_acme_first_party",
    tenantId: "tenant_acme",
    clientId: "client_acme_first_party",
    clientName: "Acme Web",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://app.acme.test/callback"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "skip",
    clientProfile: "web",
    accessTokenAudience: null
  },
  {
    id: "client_record_acme_consent_review",
    tenantId: "tenant_acme",
    clientId: "client_acme_consent_review",
    clientName: "Acme Consent Review",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://review.acme.test/callback"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "require",
    clientProfile: "web",
    accessTokenAudience: null
  },
  {
    id: "client_record_acme_no_code_grant",
    tenantId: "tenant_acme",
    clientId: "client_acme_no_code_grant",
    clientName: "Acme No Code Grant",
    applicationType: "web",
    grantTypes: ["client_credentials"],
    redirectUris: ["https://app.acme.test/no-code"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "skip",
    clientProfile: "web",
    accessTokenAudience: null
  },
  {
    id: "client_record_acme_no_code_response",
    tenantId: "tenant_acme",
    clientId: "client_acme_no_code_response",
    clientName: "Acme No Code Response",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://app.acme.test/no-response"],
    responseTypes: ["token"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "skip",
    clientProfile: "web",
    accessTokenAudience: null
  },
  {
    id: "client_record_beta",
    tenantId: "tenant_beta",
    clientId: "client_beta",
    clientName: "Beta Web",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://app.beta.test/callback"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "skip",
    clientProfile: "web",
    accessTokenAudience: null
  }
];

const authorizeQuery =
  "client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=code&scope=openid%20profile&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256";

describe("/authorize", () => {
  it("creates a login challenge and redirects an unauthenticated platform-path request to login", async () => {
    const loginChallengeRepository = new MemoryLoginChallengeRepository();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository,
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}`
    );

    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toMatch(
      /^https:\/\/auth\.example\.test\/login\/acme\?login_challenge=/
    );

    const location = new URL(response.headers.get("location") ?? "");
    const loginChallengeToken = location.searchParams.get("login_challenge");

    expect(loginChallengeToken).not.toBeNull();
    expect(loginChallengeRepository.listChallenges()).toHaveLength(1);
    expect(loginChallengeRepository.listChallenges()[0]).toMatchObject({
      issuer: "https://idp.example.test/t/acme",
      tenantId: "tenant_acme",
      clientId: "client_acme_first_party",
      redirectUri: "https://app.acme.test/callback",
      scope: "openid profile",
      state: "opaque-state",
      codeChallenge: "pkce-challenge",
      codeChallengeMethod: "S256",
      nonce: null
    });
    expect(loginChallengeRepository.listChallenges()[0]?.tokenHash).toBe(
      await sha256Base64Url(loginChallengeToken ?? "")
    );
    expect(auditRepository.listEvents()).toEqual([]);

    const loginEntryResponse = await app.request(location.toString());

    expect(loginEntryResponse.status).toBe(501);
    expect(await loginEntryResponse.json()).toEqual({
      error: "login_not_implemented",
      issuer: "https://idp.example.test/t/acme",
      login_challenge: loginChallengeToken
    });
  });

  it("uses the resolved custom-domain issuer when creating a login challenge", async () => {
    const loginChallengeRepository = new MemoryLoginChallengeRepository();
    const app = createApp({
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository,
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      `https://login.acme.test/authorize?${authorizeQuery}`
    );

    expect(response.status).toBe(302);
    const location = response.headers.get("location");

    expect(location).toMatch(
      /^https:\/\/login\.acme\.test\/login\?login_challenge=/
    );
    expect(loginChallengeRepository.listChallenges()[0]?.issuer).toBe("https://login.acme.test");

    const loginEntryResponse = await app.request(location ?? "");

    expect(loginEntryResponse.status).toBe(501);
    expect(await loginEntryResponse.json()).toEqual({
      error: "login_not_implemented",
      issuer: "https://login.acme.test",
      login_challenge: new URL(location ?? "").searchParams.get("login_challenge")
    });
  });

  it("rejects authorization for a disabled tenant issuer", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/t/disabled/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(response.status).toBe(404);
  });

  it("rejects a client that does not belong to the resolved tenant and audits the failure", async () => {
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_beta&redirect_uri=https%3A%2F%2Fapp.beta.test%2Fcallback&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_client" });
    expect(auditRepository.listEvents()).toHaveLength(1);
    expect(auditRepository.listEvents()[0]).toMatchObject({
      tenantId: "tenant_acme",
      eventType: "oidc.authorization.failed",
      payload: {
        client_id: "client_beta",
        reason: "invalid_client"
      }
    });
  });

  it("requires an exact redirect uri match", async () => {
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback%2Fextra&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_redirect_uri" });
  });

  it("redirects validated-request authorization errors back to the client", async () => {
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const unsupportedResponseType = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=token&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(unsupportedResponseType.status).toBe(302);
    const unsupportedResponseTypeLocation = new URL(
      unsupportedResponseType.headers.get("location") ?? ""
    );

    expect(unsupportedResponseTypeLocation.origin + unsupportedResponseTypeLocation.pathname).toBe(
      "https://app.acme.test/callback"
    );
    expect(unsupportedResponseTypeLocation.searchParams.get("error")).toBe(
      "unsupported_response_type"
    );
    expect(unsupportedResponseTypeLocation.searchParams.get("state")).toBe("opaque-state");

    const missingOpenIdScope = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=code&scope=profile&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(missingOpenIdScope.status).toBe(302);
    const missingOpenIdScopeLocation = new URL(missingOpenIdScope.headers.get("location") ?? "");

    expect(missingOpenIdScopeLocation.searchParams.get("error")).toBe("invalid_scope");
    expect(missingOpenIdScopeLocation.searchParams.get("error_description")).toBe(
      "scope must include openid"
    );
    expect(missingOpenIdScopeLocation.searchParams.get("state")).toBe("opaque-state");

    const missingAuthorizationCodeGrant = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_no_code_grant&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fno-code&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(missingAuthorizationCodeGrant.status).toBe(302);
    const missingAuthorizationCodeGrantLocation = new URL(
      missingAuthorizationCodeGrant.headers.get("location") ?? ""
    );

    expect(
      missingAuthorizationCodeGrantLocation.origin + missingAuthorizationCodeGrantLocation.pathname
    ).toBe("https://app.acme.test/no-code");
    expect(missingAuthorizationCodeGrantLocation.searchParams.get("error")).toBe(
      "unauthorized_client"
    );
    expect(missingAuthorizationCodeGrantLocation.searchParams.get("state")).toBe("opaque-state");

    const missingCodeResponseType = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_no_code_response&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fno-response&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(missingCodeResponseType.status).toBe(302);
    const missingCodeResponseTypeLocation = new URL(
      missingCodeResponseType.headers.get("location") ?? ""
    );

    expect(missingCodeResponseTypeLocation.searchParams.get("error")).toBe(
      "unauthorized_client"
    );
    expect(missingCodeResponseTypeLocation.searchParams.get("state")).toBe("opaque-state");

    const missingPkce = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=code&scope=openid&state=opaque-state"
    );

    expect(missingPkce.status).toBe(302);
    const missingPkceLocation = new URL(missingPkce.headers.get("location") ?? "");

    expect(missingPkceLocation.searchParams.get("error")).toBe("invalid_request");
    expect(missingPkceLocation.searchParams.get("error_description")).toBe("PKCE is required");
    expect(missingPkceLocation.searchParams.get("state")).toBe("opaque-state");
  });

  it("auto-continues only trusted first-party clients with skip consent and persists the authorization code", async () => {
    const auditRepository = new MemoryAuditRepository();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository,
      authorizeSessionResolver: async (context) =>
        context.req.header("x-user-id") === "user_123"
          ? { tenantId: "tenant_acme", userId: "user_123" }
          : null,
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}`,
      {
        headers: {
          "x-user-id": "user_123"
        }
      }
    );

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location") ?? "");

    expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
    expect(location.searchParams.get("code")).toBeTruthy();
    expect(location.searchParams.get("state")).toBe("opaque-state");

    const authorizationCode = authorizationCodeRepository.listAuthorizationCodes()[0];

    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
    expect(authorizationCode).toMatchObject({
      issuer: "https://idp.example.test/t/acme",
      tenantId: "tenant_acme",
      clientId: "client_acme_first_party",
      userId: "user_123",
      redirectUri: "https://app.acme.test/callback",
      codeChallenge: "pkce-challenge",
      codeChallengeMethod: "S256",
      scope: "openid profile",
      nonce: null
    });
    expect(authorizationCode?.tokenHash).toBe(
      await sha256Base64Url(location.searchParams.get("code") ?? "")
    );
    expect(auditRepository.listEvents()).toHaveLength(1);
    expect(auditRepository.listEvents()[0]).toMatchObject({
      tenantId: "tenant_acme",
      eventType: "oidc.authorization.succeeded",
      targetType: "oidc_client",
      targetId: "client_acme_first_party",
      payload: {
        user_id: "user_123"
      }
    });

    const forced = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}&prompt=login`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(forced.headers.get("location")).toContain("/login/acme");
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
  });

  it("audits and defers when the client requires consent review", async () => {
    const auditRepository = new MemoryAuditRepository();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository,
      authorizeSessionResolver: async () => ({ tenantId: "tenant_acme", userId: "user_123" }),
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_consent_review&redirect_uri=https%3A%2F%2Freview.acme.test%2Fcallback&response_type=code&scope=openid&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256"
    );

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location") ?? "");

    expect(location.origin + location.pathname).toBe("https://review.acme.test/callback");
    expect(location.searchParams.get("error")).toBe("consent_required");
    expect(location.searchParams.get("state")).toBe("opaque-state");
    expect(authorizationCodeRepository.listAuthorizationCodes()).toEqual([]);
    expect(auditRepository.listEvents()).toHaveLength(1);
    expect(auditRepository.listEvents()[0]).toMatchObject({
      tenantId: "tenant_acme",
      eventType: "oidc.authorization.deferred",
      targetId: "client_acme_consent_review",
      payload: {
        reason: "consent_required"
      }
    });
  });

  it("preserves a provided nonce in the authorization code", async () => {
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createApp({
      authorizationCodeRepository,
      authorizeSessionResolver: async () => ({ tenantId: "tenant_acme", userId: "user_123" }),
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/t/acme/authorize?client_id=client_acme_first_party&redirect_uri=https%3A%2F%2Fapp.acme.test%2Fcallback&response_type=code&scope=openid%20profile&state=opaque-state&nonce=nonce-123&code_challenge=pkce-challenge&code_challenge_method=S256",
      {
        headers: {
          "x-user-id": "user_123"
        }
      }
    );

    expect(response.status).toBe(302);
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.nonce).toBe("nonce-123");
  });
});

describe("prompt=none 与 frame-ancestors（dot 要求 2026-12-11）", () => {
  const buildApp = (sessionResolver: "with" | "without", frameAncestors?: string) => createApp({
    auditRepository: new MemoryAuditRepository(),
    authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
    authorizeSessionResolver: async (context) =>
      sessionResolver === "with" && context.req.header("x-user-id") === "user_123"
        ? { tenantId: "tenant_acme", userId: "user_123" }
        : null,
    clientRepository: new MemoryClientRepository(clients),
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    loginChallengeRepository: new MemoryLoginChallengeRepository(),
    managementApiToken: "",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    tenantRepository,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0),
    ...(frameAncestors === undefined ? {} : { frameAncestors })
  });

  it("prompt=none 有会话：照常签发授权码（静默续期正路）", async () => {
    const app = buildApp("with");
    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}&prompt=none`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location") ?? "");
    expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
    expect(location.searchParams.get("code")).toBeTruthy();
  });

  it("prompt=none 无会话：错误重定向 login_required 回客户端，不跳登录页、不落 login challenge", async () => {
    const loginChallengeRepository = new MemoryLoginChallengeRepository();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      authorizeSessionResolver: async () => null,
      clientRepository: new MemoryClientRepository(clients),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository,
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}&prompt=none`
    );
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location") ?? "");
    // 必须回客户端回调带 error——绝不能去 /login（iframe 里不能出现登录页）
    expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
    expect(location.searchParams.get("error")).toBe("login_required");
    expect(location.searchParams.get("state")).toBe("opaque-state");
    expect(location.searchParams.get("code")).toBeNull();
    // 不产生登录挑战行（无需交互的静默请求不应留下挑战垃圾）
    expect(loginChallengeRepository.listChallenges()).toEqual([]);
  });

  it("无 prompt=none 无会话：维持原行为跳登录页（回归对照）", async () => {
    const app = buildApp("without");
    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}`
    );
    expect(response.status).toBe(302);
    expect(response.headers.get("location") ?? "").toContain("/login");
  });

  it("frame-ancestors：三元成立且回调属于内嵌方自己的源才放开；缺省为 none", async () => {
    // 网页客户端形态：静默回调登记在内嵌方（l.maplayer.top）自己的源下
    const webClient: Client = {
      ...clients[0],
      id: "client_record_web",
      clientId: "client_web_silent",
      redirectUris: ["https://l.maplayer.top/silent-callback.html"]
    };
    const buildWebApp = (frameAncestors?: string) => createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      authorizeSessionResolver: async (context) =>
        context.req.header("x-user-id") === "user_123"
          ? { tenantId: "tenant_acme", userId: "user_123" }
          : null,
      clientRepository: new MemoryClientRepository([webClient]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0),
      ...(frameAncestors === undefined ? {} : { frameAncestors })
    });
    const webQuery =
      "client_id=client_web_silent&redirect_uri=https%3A%2F%2Fl.maplayer.top%2Fsilent-callback.html&response_type=code&scope=openid%20profile&state=opaque-state&code_challenge=pkce-challenge&code_challenge_method=S256&prompt=none";
    const configured = buildWebApp("https://l.maplayer.top");
    const response = await configured.request(
      `https://idp.example.test/t/acme/authorize?${webQuery}`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(response.headers.get("content-security-policy") ?? "").toContain("frame-ancestors https://l.maplayer.top");

    const unconfigured = buildWebApp();
    const response2 = await unconfigured.request(
      `https://idp.example.test/t/acme/authorize?${webQuery}`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(response2.headers.get("content-security-policy") ?? "").toContain("frame-ancestors 'none'");
  });

  it("回调不属于内嵌方自己的源：即使客户端+精确回调+prompt=none 三元成立也不放开（防 XSS 跨客户端收割授权码）", async () => {
    // app.acme.test 是登记在册的精确回调、prompt=none 也在——但回调源 ≠ l.maplayer.top，
    // 若放开则 l.maplayer.top 被 XSS 后可静默收割该客户端授权码
    const configured = buildApp("with", "https://l.maplayer.top");
    const response = await configured.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}&prompt=none`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(response.headers.get("content-security-policy") ?? "").toContain("frame-ancestors 'none'");
    expect(response.headers.get("content-security-policy") ?? "").not.toContain("l.maplayer.top");
  });

  it("无 prompt=none 的授权响应一律 frame-ancestors 'none'（交互路径不得内嵌）", async () => {
    const configured = buildApp("with", "https://l.maplayer.top");
    const response = await configured.request(
      `https://idp.example.test/t/acme/authorize?${authorizeQuery}`,
      { headers: { "x-user-id": "user_123" } }
    );
    expect(response.headers.get("content-security-policy") ?? "").toContain("frame-ancestors 'none'");
    expect(response.headers.get("content-security-policy") ?? "").not.toContain("l.maplayer.top");
  });

  it("regex 登记的回调不享受例外：精确命中才放开（dot 复核）", async () => {
    const regexClient: Client = {
      ...clients[0],
      id: "client_record_regex",
      clientId: "client_regex_redirect",
      redirectUris: ["regex:https://app[.]acme[.]test/.*"]
    };
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      authorizeSessionResolver: async () => ({ tenantId: "tenant_acme", userId: "user_123" }),
      clientRepository: new MemoryClientRepository([regexClient]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      loginChallengeRepository: new MemoryLoginChallengeRepository(),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0),
      frameAncestors: "https://l.maplayer.top"
    });
    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?client_id=client_regex_redirect&redirect_uri=${encodeURIComponent("https://app.acme.test/callback")}&response_type=code&scope=openid&state=s&code_challenge=pkce-challenge&code_challenge_method=S256&prompt=none`
    );
    // regex 命中但非精确登记——例外不生效
    expect(response.headers.get("content-security-policy") ?? "").toContain("frame-ancestors 'none'");
  });
});

describe("dynamicClientRegistrationSchema", () => {
  it("defaults v1 clients to trusted first-party skip-consent semantics", () => {
    const result = dynamicClientRegistrationSchema.parse({
      client_name: "Acme Web",
      application_type: "web",
      grant_types: ["authorization_code"],
      redirect_uris: ["https://app.acme.test/callback"],
      response_types: ["code"],
      token_endpoint_auth_method: "client_secret_basic"
    });

    expect(result.trust_level).toBe("first_party_trusted");
    expect(result.consent_policy).toBe("skip");
  });

  it("rejects non-v1 trust or consent settings", () => {
    expect(() =>
      dynamicClientRegistrationSchema.parse({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        trust_level: "third_party",
        token_endpoint_auth_method: "client_secret_basic"
      })
    ).toThrow();

    expect(() =>
      dynamicClientRegistrationSchema.parse({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        consent_policy: "require",
        token_endpoint_auth_method: "client_secret_basic"
      })
    ).toThrow();
  });
});

describe("worker entrypoint wiring", () => {
  it("injects D1-backed authorize repositories into createApp", async () => {
    vi.resetModules();

    const authorizationCodeRepository = {
      create: vi.fn()
    };
    const loginChallengeRepository = {
      create: vi.fn()
    };
    const close = vi.fn(async () => undefined);
    const appFetch = vi.fn(async () => new Response(null, { status: 204 }));
    const createApp = vi.fn(() => ({
      fetch: appFetch
    }));
    const createRuntimeRepositories = vi.fn(async () => ({
      adminRepository: {},
      auditRepository: {},
      authorizationCodeRepository,
      clientRepository: {},
      close,
      keyRepository: {},
      loginChallengeRepository,
      registrationAccessTokenRepository: {},
      tenantRepository: {},
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository()
    }));
    const totpKeyBytes = new Uint8Array(32).fill(0);
    const readRuntimeConfig = vi.fn(() => ({
      adminSessionsKv: {} as KVNamespace,
      db: {} as D1Database,
      keyMaterialBucket: {
        get: vi.fn(async (key: string) =>
          key === "totp-encryption-key"
            ? { arrayBuffer: async () => totpKeyBytes.buffer }
            : null
        )
      } as unknown as R2Bucket,
      registrationTokensKv: {} as KVNamespace,
      userSessionsKv: {} as KVNamespace
    }));
    const loadPlatformConfig = vi.fn(async () => ({
      adminBootstrapPasswordHash: "bootstrap",
      adminWhitelist: [],
      managementApiToken: "manage-token",
      rootDomain: "example.test"
    }));
    const loadContentReaderIssuancePolicy = vi.fn(async () => null);

    vi.doMock("../../src/app/app", () => ({
      createApp
    }));
    vi.doMock("../../src/adapters/db/drizzle/runtime", () => ({
      createRuntimeRepositories
    }));
    vi.doMock("../../src/config/env", () => ({
      readRuntimeConfig
    }));
    vi.doMock("../../src/config/platform-config", () => ({
      loadPlatformConfig,
      loadContentReaderIssuancePolicy
    }));

    try {
      const worker = (await import("../../src/index")).default;

      await worker.fetch(
        new Request("https://o.example.test/t/acme/jwks.json"),
        {} as Record<string, unknown>,
        {} as ExecutionContext
      );

      // 接线经 Server-Timing 计时代理包装，对象身份不再相同；
      // 用委托行为断言验证注入的确实是 D1-backed 仓储。
      expect(createApp).toHaveBeenCalled();
      const createAppOptions = (createApp.mock.calls as unknown[][])[0][0] as {
        authorizationCodeRepository: { create: (...args: unknown[]) => unknown };
        loginChallengeRepository: { create: (...args: unknown[]) => unknown };
      };
      await createAppOptions.authorizationCodeRepository.create("probe-code");
      await createAppOptions.loginChallengeRepository.create("probe-challenge");
      expect(authorizationCodeRepository.create).toHaveBeenCalledWith("probe-code");
      expect(loginChallengeRepository.create).toHaveBeenCalledWith("probe-challenge");
      expect(appFetch).toHaveBeenCalled();
      expect(close).toHaveBeenCalled();
    } finally {
      vi.doUnmock("../../src/app/app");
      vi.doUnmock("../../src/adapters/db/drizzle/runtime");
      vi.doUnmock("../../src/config/env");
      vi.doUnmock("../../src/config/platform-config");
      vi.resetModules();
    }
  });

  it("resolves an existing USER_SESSIONS_KV browser session for the authenticated authorize fast-path", async () => {
    vi.resetModules();

    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const loginChallengeRepository = new MemoryLoginChallengeRepository();
    const clientRepository = new MemoryClientRepository(clients);
    const auditRepository = new MemoryAuditRepository();
    const tenantRepositoryForRuntime = new MemoryTenantRepository([
      {
        id: "tenant_acme",
        slug: "acme",
        displayName: "Acme",
        status: "active",
        issuers: [
          {
            id: "issuer_platform_acme",
            issuerType: "platform_path",
            issuerUrl: "https://o.example.test/t/acme",
            domain: null,
            isPrimary: true,
            verificationStatus: "verified"
          }
        ]
      }
    ]);
    const browserSessionToken = "browser-session-token";
    const hashedSessionToken = await sha256Base64Url(browserSessionToken);
    const close = vi.fn(async () => undefined);
    const userSessionsKv = {
      get: vi.fn(async (key: string) =>
        key === `user_session:${hashedSessionToken}`
          ? JSON.stringify({
              id: "session_123",
              tenantId: "tenant_acme",
              userId: "user_123",
              createdAt: new Date(Date.now() - 60_000).toISOString(),
              expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString()
            })
          : null
      )
    } as unknown as KVNamespace;
    const createRuntimeRepositories = vi.fn(async () => ({
      adminRepository: {},
      auditRepository,
      authorizationCodeRepository,
      clientRepository,
      close,
      keyRepository: {},
      loginChallengeRepository,
      registrationAccessTokenRepository: {},
      tenantRepository: tenantRepositoryForRuntime,
      userRepository: new MemoryUserRepository({
        users: [{
          id: "user_123",
          tenantId: "tenant_acme",
          email: "user123@acme.test",
          emailVerified: true,
          username: null,
          displayName: "User 123",
          status: "active",
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z"
        }]
      }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository()
    }));
    const totpKeyBytes2 = new Uint8Array(32).fill(0);
    const cutoff = vi.fn(async () => null as {cutoff_at:string} | null);
    const sessionDb = { prepare: vi.fn(() => ({bind: () => ({ first: cutoff })})) } as unknown as D1Database;
    const readRuntimeConfig = vi.fn(() => ({
      adminSessionsKv: {} as KVNamespace,
      db: sessionDb,
      keyMaterialBucket: {
        get: vi.fn(async (key: string) =>
          key === "totp-encryption-key"
            ? { arrayBuffer: async () => totpKeyBytes2.buffer }
            : null
        )
      } as unknown as R2Bucket,
      registrationTokensKv: {} as KVNamespace,
      userSessionsKv
    }));
    const loadPlatformConfig = vi.fn(async () => ({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-token",
      rootDomain: "example.test"
    }));
    const loadContentReaderIssuancePolicy = vi.fn(async () => null);

    vi.doMock("../../src/adapters/db/drizzle/runtime", () => ({
      createRuntimeRepositories
    }));
    vi.doMock("../../src/config/env", () => ({
      readRuntimeConfig
    }));
    vi.doMock("../../src/config/platform-config", () => ({
      loadPlatformConfig,
      loadContentReaderIssuancePolicy
    }));

    try {
      const worker = (await import("../../src/index")).default;

      const response = await worker.fetch(
        new Request(
          `https://auth.example.test/api/t/acme/authorize?${authorizeQuery}`,
          {
            headers: {
              cookie: `user_session=${browserSessionToken}`
            }
          }
        ),
        {} as Record<string, unknown>,
        {} as ExecutionContext
      );

      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location") ?? "");

      expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
      expect(location.searchParams.get("code")).toBeTruthy();
      expect(location.searchParams.get("state")).toBe("opaque-state");
      expect(loginChallengeRepository.listChallenges()).toEqual([]);
      expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
      expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.userId).toBe("user_123");
      // Deleting a mail secret must not restore older KV sessions after a password reset.
      cutoff.mockResolvedValueOnce({cutoff_at: new Date().toISOString()});
      const stale = await worker.fetch(
        new Request(`https://auth.example.test/api/t/acme/authorize?${authorizeQuery}`, {
          headers: {cookie: `user_session=${browserSessionToken}`}
        }), {}, {} as ExecutionContext
      );
      expect(stale.headers.get("location")).toContain("login");
      expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
      expect(close).toHaveBeenCalled();
    } finally {
      vi.doUnmock("../../src/adapters/db/drizzle/runtime");
      vi.doUnmock("../../src/config/env");
      vi.doUnmock("../../src/config/platform-config");
      vi.resetModules();
    }
  });

  it("rejects cross-tenant browser session reuse on the authorize fast-path", async () => {
    vi.resetModules();

    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const loginChallengeRepository = new MemoryLoginChallengeRepository();
    const clientRepository = new MemoryClientRepository(clients);
    const auditRepository = new MemoryAuditRepository();
    const tenantRepositoryForRuntime = new MemoryTenantRepository([
      {
        id: "tenant_acme",
        slug: "acme",
        displayName: "Acme",
        status: "active",
        issuers: [
          {
            id: "issuer_platform_acme",
            issuerType: "platform_path",
            issuerUrl: "https://o.example.test/t/acme",
            domain: null,
            isPrimary: true,
            verificationStatus: "verified"
          }
        ]
      },
      {
        id: "tenant_beta",
        slug: "beta",
        displayName: "Beta",
        status: "active",
        issuers: [
          {
            id: "issuer_platform_beta",
            issuerType: "platform_path",
            issuerUrl: "https://o.example.test/t/beta",
            domain: null,
            isPrimary: true,
            verificationStatus: "verified"
          }
        ]
      }
    ]);
    const browserSessionToken = "browser-session-token-foreign";
    const hashedSessionToken = await sha256Base64Url(browserSessionToken);
    const close = vi.fn(async () => undefined);
    const userSessionsKv = {
      get: vi.fn(async (key: string) =>
        key === `user_session:${hashedSessionToken}`
          ? JSON.stringify({
              id: "session_beta_123",
              tenantId: "tenant_beta",
              userId: "user_123",
              expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString()
            })
          : null
      )
    } as unknown as KVNamespace;
    const createRuntimeRepositories = vi.fn(async () => ({
      adminRepository: {},
      auditRepository,
      authorizationCodeRepository,
      authenticationLoginChallengeRepository: loginChallengeRepository,
      clientRepository,
      close,
      keyRepository: {},
      loginChallengeRepository,
      registrationAccessTokenRepository: {},
      tenantRepository: tenantRepositoryForRuntime,
      userRepository: new MemoryUserRepository({
        users: [{
          id: "user_123",
          tenantId: "tenant_acme",
          email: "user123@acme.test",
          emailVerified: true,
          username: null,
          displayName: "User 123",
          status: "active",
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z"
        }]
      }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository()
    }));
    const totpKeyBytes3 = new Uint8Array(32).fill(0);
    const sessionDb = { prepare: vi.fn(() => ({bind: () => ({ first: async () => null })})) } as unknown as D1Database;
    const readRuntimeConfig = vi.fn(() => ({
      adminSessionsKv: {} as KVNamespace,
      db: sessionDb,
      keyMaterialBucket: {
        get: vi.fn(async (key: string) =>
          key === "totp-encryption-key"
            ? { arrayBuffer: async () => totpKeyBytes3.buffer }
            : null
        )
      } as unknown as R2Bucket,
      registrationTokensKv: {} as KVNamespace,
      userSessionsKv
    }));
    const loadPlatformConfig = vi.fn(async () => ({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-token",
      rootDomain: "example.test"
    }));
    const loadContentReaderIssuancePolicy = vi.fn(async () => null);

    vi.doMock("../../src/adapters/db/drizzle/runtime", () => ({
      createRuntimeRepositories
    }));
    vi.doMock("../../src/config/env", () => ({
      readRuntimeConfig
    }));
    vi.doMock("../../src/config/platform-config", () => ({
      loadPlatformConfig,
      loadContentReaderIssuancePolicy
    }));

    try {
      const worker = (await import("../../src/index")).default;

      const response = await worker.fetch(
        new Request(
          `https://auth.example.test/api/t/acme/authorize?${authorizeQuery}`,
          {
            headers: {
              cookie: `user_session=${browserSessionToken}`
            }
          }
        ),
        {} as Record<string, unknown>,
        {} as ExecutionContext
      );

      expect(response.status).toBe(302);
      expect(response.headers.get("location")).toMatch(
        /^https:\/\/auth\.example\.test\/login\/acme\?login_challenge=/
      );
      expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(0);
      expect(loginChallengeRepository.listChallenges()).toHaveLength(1);
      expect(close).toHaveBeenCalled();
    } finally {
      vi.doUnmock("../../src/adapters/db/drizzle/runtime");
      vi.doUnmock("../../src/config/env");
      vi.doUnmock("../../src/config/platform-config");
      vi.resetModules();
    }
  });

  it("routes to the setup wizard when loadPlatformConfig returns null", async () => {
    vi.resetModules();

    const setupAppFetch = vi.fn(async () => new Response("Setup", { status: 200 }));
    const createSetupApp = vi.fn(() => ({ fetch: setupAppFetch }));
    const createApp = vi.fn(() => ({ fetch: vi.fn() }));
    const readRuntimeConfig = vi.fn(() => ({
      adminSessionsKv: {} as KVNamespace,
      db: {} as D1Database,
      keyMaterialBucket: {} as R2Bucket,
      registrationTokensKv: {} as KVNamespace,
      userSessionsKv: {} as KVNamespace
    }));
    const loadPlatformConfig = vi.fn(async () => null);

    vi.doMock("../../src/app/app", () => ({ createApp }));
    vi.doMock("../../src/app/setup-app", () => ({ createSetupApp }));
    vi.doMock("../../src/config/env", () => ({ readRuntimeConfig }));
    vi.doMock("../../src/config/platform-config", () => ({ loadPlatformConfig }));

    try {
      const worker = (await import("../../src/index")).default;

      const response = await worker.fetch(
        new Request("https://idp.example.test/"),
        {} as Record<string, unknown>,
        {} as ExecutionContext
      );

      expect(response.status).toBe(200);
      expect(await response.text()).toBe("Setup");
      expect(createSetupApp).toHaveBeenCalled();
      expect(createApp).not.toHaveBeenCalled();
    } finally {
      vi.doUnmock("../../src/app/app");
      vi.doUnmock("../../src/app/setup-app");
      vi.doUnmock("../../src/config/env");
      vi.doUnmock("../../src/config/platform-config");
      vi.resetModules();
    }
  });
});

describe("owner subject admission before code issuance",()=>{
  it.each(["","&prompt=none"])("denies a signed-in unlisted subject without issuing a code (%s)",async(mode)=>{
    const app=createApp({
      authorizationCodeRepository:new MemoryAuthorizationCodeRepository(),ownerPolicy:{tenant:"tenant_acme",client:"client_acme_first_party",subjects:new Set(["another-person"])},
      authorizeSessionResolver:async()=>({tenantId:"tenant_acme",userId:"user_123"}),clientRepository:new MemoryClientRepository(clients),
      adminBootstrapPasswordHash:"",adminWhitelist:[],loginChallengeRepository:new MemoryLoginChallengeRepository(),managementApiToken:"",
      oidcHost:"idp.example.test",authDomain:"auth.example.test",tenantRepository,totpRepository:new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository:new MemoryMfaPasskeyChallengeRepository(),totpEncryptionKey:new Uint8Array(32)
    });
    const r=await app.request("https://idp.example.test/t/acme/authorize?"+authorizeQuery+mode);
    const dest=new URL(r.headers.get("location")!);
    expect(dest.searchParams.get("error")).toBe("access_denied");expect(dest.searchParams.has("code")).toBe(false);
  });
});
