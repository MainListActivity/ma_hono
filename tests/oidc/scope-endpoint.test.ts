import { exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT, type JWK } from "jose";
import { describe, expect, it } from "vitest";

import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { createApp } from "../../src/app/app";
import type { AuthorizationCode } from "../../src/domain/authorization/types";
import type { Client } from "../../src/domain/clients/types";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import type { User } from "../../src/domain/users/types";
import { sha256Base64Url } from "../../src/lib/hash";

const baseUser: User = {
  id: "user_123",
  tenantId: "tenant_acme",
  email: "alice@example.com",
  emailVerified: true,
  username: "alice",
  displayName: "Alice",
  status: "active",
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z"
};

/** dot 失败即拒配套：token 签发链路现在要求用户存在且 active——
 * 这些测试不关心用户态，统一供一个 active 的 user_123。 */
const tokenTestUsers = new MemoryUserRepository({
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
});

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

const createSigner = async (): Promise<{
  material: SigningKeyMaterial;
  signer: SigningKeySigner;
}> => {
  const { privateKey, publicKey } = await generateKeyPair("RS256", {
    extractable: true
  });
  const privateJwk = await exportJWK(privateKey);
  const publicJwk = await exportJWK(publicKey);
  const material: SigningKeyMaterial = {
    key: {
      id: "key_acme",
      tenantId: "tenant_acme",
      kid: "kid-acme",
      alg: "RS256",
      kty: "RSA",
      status: "active",
      publicJwk: {
        ...publicJwk,
        alg: "RS256",
        kid: "kid-acme",
        use: "sig"
      }
    },
    privateJwk: {
      ...privateJwk,
      alg: "RS256",
      kid: "kid-acme"
    }
  };

  return {
    material,
    signer: {
      async ensureActiveSigningKeyMaterial() {
        return material;
      },
      async loadActiveSigningKeyMaterial() {
        return material;
      }
    }
  };
};

const scopeClientSecret = "scope-client-secret";
const scopeClientSecretHash = "kF_RNoyORN3mloG3XP-dalKI9OelNtyPRdRGykDItgM";

const createClient = ({
  clientId = "scope_client",
  tenantId = "tenant_acme"
}: {
  clientId?: string;
  tenantId?: string;
} = {}): Client => ({
  id: `record_${clientId}`,
  tenantId,
  clientId,
  clientName: clientId,
  applicationType: "web",
  grantTypes: ["authorization_code"],
  redirectUris: ["https://app.acme.test/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: "client_secret_basic",
  clientSecretHash: scopeClientSecretHash,
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "spa",
  accessTokenAudience: "https://auth.example.test"
});

const seedAuthorizationCode = async ({
  clientId,
  code,
  codeRepository,
  issuer,
  tenantId = "tenant_acme",
  userId = baseUser.id
}: {
  clientId: string;
  code: string;
  codeRepository: MemoryAuthorizationCodeRepository;
  issuer: string;
  tenantId?: string;
  userId?: string;
}) => {
  const authorizationCode: AuthorizationCode = {
    id: `authorization_code_${code}`,
    tenantId,
    issuer,
    clientId,
    userId,
    redirectUri: "https://app.acme.test/callback",
    scope: "openid profile",
    nonce: "nonce_123",
    codeChallenge: await sha256Base64Url("verifier-123456"),
    codeChallengeMethod: "S256",
    tokenHash: await sha256Base64Url(code),
    expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
    consumedAt: null,
    createdAt: new Date().toISOString()
  };

  await codeRepository.create(authorizationCode);
};

const exchangeCode = async ({
  app,
  clientId,
  code,
  clientSecret = scopeClientSecret,
  requestUrl
}: {
  app: ReturnType<typeof createApp>;
  clientId: string;
  code: string;
  clientSecret?: string | null;
  requestUrl: string;
}) => {
  const body = new URLSearchParams({
    code,
    code_verifier: "verifier-123456",
    grant_type: "authorization_code",
    redirect_uri: "https://app.acme.test/callback"
  });

  const headers = new Headers({
    "content-type": "application/x-www-form-urlencoded"
  });

  if (clientSecret === null) {
    body.set("client_id", clientId);
  } else {
    headers.set("authorization", `Basic ${btoa(`${clientId}:${clientSecret}`)}`);
  }

  const response = await app.request(requestUrl, {
    method: "POST",
    headers,
    body: body.toString()
  });

  expect(response.status).toBe(200);
  return (await response.json()) as { access_token: string };
};

const callScopeEndpoint = async ({
  app,
  claims,
  clientId = "scope_client",
  clientSecret = scopeClientSecret,
  requestUrl = "https://idp.example.test/t/acme/scope",
  subjectToken
}: {
  app: ReturnType<typeof createApp>;
  claims: Record<string, unknown>;
  clientId?: string;
  clientSecret?: string | null;
  requestUrl?: string;
  subjectToken: string;
}) => {
  const headers = new Headers({
    "content-type": "application/json"
  });
  const body: Record<string, unknown> = {
    subject_token: subjectToken,
    claims
  };

  if (clientSecret === null) {
    body.client_id = clientId;
  } else {
    headers.set("authorization", `Basic ${btoa(`${clientId}:${clientSecret}`)}`);
  }

  return app.request(requestUrl, {
    method: "POST",
    headers,
    body: JSON.stringify(body)
  });
};

const createScopeTestApp = async ({
  clients = [createClient()],
  users = [baseUser],
  claimHookFetcher,
  accessTokenClaimsRepository = new MemoryAccessTokenClaimsRepository()
}: {
  clients?: Client[];
  users?: User[];
  accessTokenClaimsRepository?: MemoryAccessTokenClaimsRepository;
  claimHookFetcher?: Parameters<typeof createApp>[0]["claimHookFetcher"];
} = {}) => {
  const { material, signer } = await createSigner();
  const auditRepository = new MemoryAuditRepository();
  const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
  const app = createApp({
    claimHookFetcher, accessTokenClaimsRepository,
    contentReaderPolicy: { allowedClientIds: [], allowedTenantIds: [], allowedContentDatabases: ["synthetic_content"], maxTtlSeconds: 60 },
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    auditRepository,
    authorizationCodeRepository,
    clientRepository: new MemoryClientRepository(clients),
    managementApiToken: "",
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    signer,
    tenantRepository,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0),
    userRepository: new MemoryUserRepository({ users })
  });

  return { app, auditRepository, authorizationCodeRepository, material };
};

describe("Scope endpoint", () => {
  it("applies the trusted read-only decision only to the bound administrator workspace on switch", async () => {
    const client = { ...createClient(), claimHookUrl: "https://fixture.example.test/default-scope" };
    const repo = new MemoryAccessTokenClaimsRepository();
    const timestamp = new Date().toISOString();
    await repo.createMany(["db", "ac"].map(field => ({ id: field, clientId: client.id, tenantId: client.tenantId,
      claimName: field, sourceType: "hook", fixedValue: null, userField: null, hookField: field,
      createdAt: timestamp, updatedAt: timestamp })));
    const { app, authorizationCodeRepository, material } = await createScopeTestApp({
      clients: [client], accessTokenClaimsRepository: repo,
      claimHookFetcher: async () => ({ db: "ws_read", ac: "admin", workspace_read_only: true }),
    });
    const issuer = "https://idp.example.test/t/acme", code = "fixture-switch-viewer";
    await seedAuthorizationCode({ clientId: client.clientId, code, codeRepository: authorizationCodeRepository, issuer });
    const original = await exchangeCode({ app, clientId: client.clientId, code, requestUrl: issuer + "/token" });
    const key = await importJWK(material.key.publicJwk as JWK, "RS256");
    for (const [db, ac, requested, expected] of [
      ["ws_read", "admin", "Owner", "Viewer"], ["ws_other", "admin", "Owner", "Owner"],
      ["ws_read", "participant", "Editor", "Editor"], ["ws_other", "admin", "Viewer", "Viewer"],
    ]) {
      const response = await callScopeEndpoint({ app, subjectToken: original.access_token, claims: { db, ac, RL: [requested] } });
      expect(response.status).toBe(200);
      const { access_token } = await response.json() as { access_token: string };
      const { payload } = await jwtVerify(access_token, key, { issuer });
      expect(payload).toMatchObject({ db, ac, RL: [expected], sub: baseUser.id });
    }
  });

  it.each([
    ["db", "ws_default", "_system", 400],
    ["db", "ws_default", "PLATFORM_CONTENT", 400],
    ["db", "ws_default", "Synthetic_Content", 400],
    ["db", "_system", null, 400],
    ["db", "_system", "ws_alpha", 200],
    ["DB", "_system", "ws_alpha", 400],
    // The resolver canonicalizes the short prefixed db; the long form is guarded here.
    ["https://surrealdb.com/db", "_system", "ws_alpha", 200],
    ["https://surrealdb.com/database", "_system", "ws_alpha", 400]
  ] as const)("validates effective workspace DB (%#)", async (key, fixed, target, status) => {
    const client = createClient();
    const repo = new MemoryAccessTokenClaimsRepository();
    const { app, authorizationCodeRepository, material } = await createScopeTestApp({
      clients: [client], accessTokenClaimsRepository: repo
    });
    const code = "synthetic-workspace-scope";
    await seedAuthorizationCode({ clientId: client.clientId, code, codeRepository: authorizationCodeRepository, issuer: "https://idp.example.test/t/acme" });
    const token = await exchangeCode({ app, clientId: client.clientId, code, requestUrl: "https://idp.example.test/t/acme/token" });
    // Configure the exchange independently of the initial grant.
    await repo.createMany([{
      id: "test-claim", clientId: client.id, tenantId: client.tenantId, claimName: key,
      sourceType: "fixed", fixedValue: fixed, userField: null, hookField: null,
      createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z"
    }]);
    const response = await callScopeEndpoint({ app, subjectToken: token.access_token,
      claims: { ac: "admin", ...(target === null ? {} : { db: target }) }
    });
    expect(response.status).toBe(status);
    if (status === 400) {
      expect(await response.json()).toEqual({ error: "invalid_scope" });
    } else {
      const body = await response.json() as { access_token: string };
      const verifyKey = await importJWK(material.key.publicJwk as JWK, "RS256");
      const { payload } = await jwtVerify(body.access_token, verifyKey);
      expect(payload.db).toBe(target);
      expect(payload).not.toHaveProperty("DB");
      expect(Object.keys(payload)).not.toContain("https://surrealdb.com/db");
      expect(Object.keys(payload)).not.toContain("https://surrealdb.com/database");
    }
  });

  it("returns a fresh access token with updated SurrealDB claims", async () => {
    const client = createClient();
    const { app, auditRepository, authorizationCodeRepository, material } =
      await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-platform",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-platform",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        db: "ws_alpha",
        ac: "admin",
        email: baseUser.email,
        RL: ["Viewer", "Editor"]
      }
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
      expires_in: number;
      id_token?: string;
      scope: string;
      token_type: string;
    };
    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBeGreaterThan(0);
    expect(body.scope).toBe("openid profile");
    expect(body.id_token).toBeUndefined();

    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const { payload } = await jwtVerify(body.access_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme"
    });

    expect(payload.sub).toBe(baseUser.id);
    expect(payload.client_id).toBe(client.clientId);
    expect(payload.db).toBe("ws_alpha");
    expect(payload.ac).toBe("admin");
    expect(payload.email).toBe(baseUser.email);
    expect(payload["https://surrealdb.com/db"]).toBeUndefined();
    expect(payload["https://surrealdb.com/ac"]).toBeUndefined();
    expect(payload["https://surrealdb.com/email"]).toBeUndefined();
    expect(payload.RL).toEqual(["Viewer", "Editor"]);
    expect(auditRepository.listEvents().some((event) => event.eventType === "oidc.scope.switch.succeeded")).toBe(true);
  });

  it("supports custom-domain issuers and signs the returned token for that issuer", async () => {
    const client = createClient({ clientId: "scope_custom_client" });
    const { app, authorizationCodeRepository, material } =
      await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-custom",
      codeRepository: authorizationCodeRepository,
      issuer: "https://login.acme.test"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-custom",
      requestUrl: "https://login.acme.test/token"
    });

    const response = await callScopeEndpoint({
      app,
      clientId: client.clientId,
      requestUrl: "https://login.acme.test/scope",
      subjectToken: tokenBody.access_token,
      claims: {
        db: "ws_custom",
        ac: "participant"
      }
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { access_token: string };
    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const { payload } = await jwtVerify(body.access_token, verificationKey, {
      issuer: "https://login.acme.test"
    });

    expect(payload.iss).toBe("https://login.acme.test");
    expect(payload.db).toBe("ws_custom");
    expect(payload.ac).toBe("participant");
  });

  it("rejects invalid client secret authentication", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-unauthorized",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-unauthorized",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      clientSecret: "wrong-secret",
      subjectToken: tokenBody.access_token,
      claims: {
        db: "ws_alpha"
      }
    });

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ error: "invalid_client" });
  });

  it("rejects unsupported claim names", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-forbidden-claim",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-forbidden-claim",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        can_create_workspace: true
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("rejects prefixed SurrealDB claim names", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-prefixed-claim",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-prefixed-claim",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        "https://surrealdb.com/db": "ws_alpha"
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("rejects invalid SurrealDB access values", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-invalid-ac",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-invalid-ac",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        ac: "owner"
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("rejects SurrealDB email claims that do not match the token subject", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-invalid-email",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-invalid-email",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        email: "mallory@example.com"
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("rejects invalid SurrealDB RL values", async () => {
    const client = createClient();
    const { app, authorizationCodeRepository } = await createScopeTestApp({ clients: [client] });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-invalid-rl",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-invalid-rl",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      subjectToken: tokenBody.access_token,
      claims: {
        RL: ["Owner", "Admin"]
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
  });

  it("accepts subject tokens issued to a different same-audience client", async () => {
    const tokenClient = createClient({ clientId: "scope_token_client" });
    const callerClient = createClient({ clientId: "scope_caller_client" });
    const { app, authorizationCodeRepository } = await createScopeTestApp({
      clients: [tokenClient, callerClient]
    });
    await seedAuthorizationCode({
      clientId: tokenClient.clientId,
      code: "code-scope-client-mismatch",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/acme"
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: tokenClient.clientId,
      code: "code-scope-client-mismatch",
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    const response = await callScopeEndpoint({
      app,
      clientId: callerClient.clientId,
      subjectToken: tokenBody.access_token,
      claims: {
        db: "ws_alpha"
      }
    });

    expect(response.status).toBe(200);
  });

  it("rejects subject tokens from another issuer context", async () => {
    const acmeClient = createClient();
    const client = createClient({ clientId: "scope_cross_tenant_client", tenantId: "tenant_beta" });
    const betaUser = { ...baseUser, tenantId: "tenant_beta" };
    const { app, authorizationCodeRepository } = await createScopeTestApp({
      clients: [acmeClient, client],
      users: [betaUser]
    });
    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-scope-beta",
      codeRepository: authorizationCodeRepository,
      issuer: "https://idp.example.test/t/beta",
      tenantId: "tenant_beta",
      userId: betaUser.id
    });
    const tokenBody = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-scope-beta",
      requestUrl: "https://idp.example.test/t/beta/token"
    });

    const response = await callScopeEndpoint({
      app,
      requestUrl: "https://idp.example.test/t/acme/scope",
      subjectToken: tokenBody.access_token,
      claims: {
        db: "ws_alpha"
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_grant" });
  });

  it("rejects malformed subject tokens", async () => {
    const { app } = await createScopeTestApp();

    const response = await callScopeEndpoint({
      app,
      subjectToken: "not-a-jwt",
      claims: {
        db: "ws_alpha"
      }
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_grant" });
  });
});


describe("scope switch with a different subject client", () => {
  const mintSubjectToken = async (
    material: Awaited<ReturnType<typeof createSigner>>["material"],
    overrides: Record<string, unknown> = {},
  ) => {
    const key = await importJWK(material.privateJwk as JWK, "RS256");
    return await new SignJWT({
      ac: "madocs",
      client_id: "remote_client",
      db: "_system",
      email: baseUser.email,
      ns: "main",
      scope: "openid profile",
      ...overrides,
    })
      .setProtectedHeader({ alg: "RS256", kid: material.privateJwk.kid as string })
      .setIssuer("https://idp.example.test/t/acme")
      .setAudience("https://auth.example.test")
      .setSubject(baseUser.id)
      .setIssuedAt()
      .setExpirationTime("1h")
      .sign(key);
  };

  it("same tenant + same audience different client succeeds, minted token keeps the authenticated client id", async () => {
    const scopeClient = createClient();
    const remoteClient = createClient({ clientId: "remote_client" });
    const { app, material } = await createScopeTestApp({ clients: [scopeClient, remoteClient] });
    const subjectToken = await mintSubjectToken(material);
    const response = await callScopeEndpoint({
      app,
      subjectToken,
      claims: { db: "ws_alpha", ac: "admin", email: baseUser.email },
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { access_token: string };
    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const { payload } = await jwtVerify(body.access_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
    });
    // 签出的 token 仍属已认证 client，不归 remote client
    expect(payload.client_id).toBe(scopeClient.clientId);
    expect(payload.client_id).not.toBe(remoteClient.clientId);
  });

  it("subject client with a different accessTokenAudience is rejected", async () => {
    const scopeClient = createClient();
    const foreignAudienceClient = { ...createClient({ clientId: "foreign_client" }), accessTokenAudience: "https://other.example.test" };
    const { app, material } = await createScopeTestApp({ clients: [scopeClient, foreignAudienceClient] });
    const subjectToken = await mintSubjectToken(material, { client_id: "foreign_client" });
    const response = await callScopeEndpoint({
      app,
      subjectToken,
      claims: { db: "ws_alpha", ac: "admin", email: baseUser.email },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_grant" });
  });

  it("subject client not registered is rejected", async () => {
    const scopeClient = createClient();
    const { app, material } = await createScopeTestApp({ clients: [scopeClient] });
    const subjectToken = await mintSubjectToken(material, { client_id: "ghost_client" });
    const response = await callScopeEndpoint({
      app,
      subjectToken,
      claims: { db: "ws_alpha", ac: "admin", email: baseUser.email },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_grant" });
  });

  it("subject client from another tenant is rejected", async () => {
    const scopeClient = createClient();
    const otherTenantClient = createClient({ clientId: "beta_client", tenantId: "tenant_beta" });
    const { app, material } = await createScopeTestApp({ clients: [scopeClient, otherTenantClient] });
    const subjectToken = await mintSubjectToken(material, { client_id: "beta_client" });
    const response = await callScopeEndpoint({
      app,
      subjectToken,
      claims: { db: "ws_alpha", ac: "admin", email: baseUser.email },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_grant" });
  });
});
