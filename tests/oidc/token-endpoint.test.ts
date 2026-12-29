import { exportJWK, generateKeyPair, importJWK, jwtVerify, type JWK } from "jose";
import { describe, expect, it } from "vitest";
import { Hono } from "hono";
import { createServer } from "node:http";
import { once } from "node:events";
import { MemoryConsentChallengeRepository } from "../../src/adapters/db/memory/memory-consent-challenge-repository";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryRegistrationAccessTokenRepository } from "../../src/adapters/db/memory/memory-registration-access-token-repository";
import { MemoryRefreshTokenRepository } from "../../src/adapters/db/memory/memory-refresh-token-repository";
import { MemoryAccessTokenRevocationRepository } from "../../src/adapters/db/memory/memory-access-token-revocation-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import type { AuthorizationCode } from "../../src/domain/authorization/types";
import type { Client } from "../../src/domain/clients/types";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import { sha256Base64Url } from "../../src/lib/hash";

/** dot 失败即拒配套：token 签发链路现在要求用户存在且 active——
 * 这些测试不关心用户态，统一供一个 active 的 user_123。 */
const tokenTestUsers = new MemoryUserRepository({
  users: [{
    id: "user_123",
    kind: "human",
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
  }
]);

const createSigner = async (): Promise<{ signer: SigningKeySigner; material: SigningKeyMaterial }> => {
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

const createClient = async ({
  authMethod,
  clientId,
  secret
}: {
  authMethod: Client["tokenEndpointAuthMethod"];
  clientId: string;
  secret: string | null;
}): Promise<Client> => ({
  id: `record_${clientId}`,
  tenantId: "tenant_acme",
  clientId,
  clientName: clientId,
  applicationType: "web",
  // 连接器形态客户端：登记 refresh_token 授权（网页形态客户端不登记——见门禁负例）
  grantTypes: ["authorization_code", "refresh_token"],
  redirectUris: ["https://app.acme.test/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: authMethod,
  clientSecretHash: secret === null ? null : await sha256Base64Url(secret),
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "web",
  accessTokenAudience: null
});

const seedAuthorizationCode = async ({
  code,
  clientId,
  codeRepository,
  expiresAt,
  issuer,
  resource: codeResource
}: {
  code: string;
  clientId: string;
  codeRepository: MemoryAuthorizationCodeRepository;
  expiresAt: string;
  issuer: string;
  resource?: string | null;
}) => {
  const authorizationCode: AuthorizationCode = {
    id: `authorization_code_${code}`,
    tenantId: "tenant_acme",
    issuer,
    clientId,
    userId: "user_123",
    redirectUri: "https://app.acme.test/callback",
    scope: "openid profile",
    resource: codeResource ?? null,
    nonce: "nonce_123",
    codeChallenge: await sha256Base64Url("verifier-123456"),
    codeChallengeMethod: "S256",
    tokenHash: await sha256Base64Url(code),
    expiresAt,
    consumedAt: null,
    createdAt: new Date().toISOString()
  };

  await codeRepository.create(authorizationCode);
};

const exchangeCode = async ({
  app,
  clientId,
  code,
  codeVerifier,
  includeBodyCredentials,
  includeClientIdInBody = true,
  includeClientSecretInBody = true,
  basicAuthScheme = "Basic",
  redirectUri,
  secret,
  skipGrantType = false,
  useBasicAuth,
  requestUrl,
  resource
}: {
  app: ReturnType<typeof createApp>;
  clientId: string;
  code: string;
  codeVerifier: string;
  includeBodyCredentials?: boolean;
  includeClientIdInBody?: boolean;
  includeClientSecretInBody?: boolean;
  basicAuthScheme?: string;
  redirectUri: string;
  secret: string | null;
  skipGrantType?: boolean;
  useBasicAuth: boolean;
  requestUrl: string;
  resource?: string;
}) => {
  const body = new URLSearchParams({
    code,
    redirect_uri: redirectUri,
    code_verifier: codeVerifier
  });

  if (!skipGrantType) {
    body.set("grant_type", "authorization_code");
  }

  if (resource !== undefined) {
    body.set("resource", resource);
  }

  const shouldIncludeBodyCredentials = includeBodyCredentials ?? !useBasicAuth;

  if (shouldIncludeBodyCredentials && includeClientIdInBody) {
    body.set("client_id", clientId);
  }

  if (shouldIncludeBodyCredentials && includeClientSecretInBody && secret !== null) {
    body.set("client_secret", secret);
  }

  const headers = new Headers({
    "content-type": "application/x-www-form-urlencoded"
  });

  if (useBasicAuth && secret !== null) {
    const credential = btoa(`${clientId}:${secret}`);

    headers.set("authorization", `${basicAuthScheme} ${credential}`);
  }

  return app.request(requestUrl, {
    method: "POST",
    headers,
    body: body.toString()
  });
};

const exchangeRefreshToken = async ({
  app,
  clientId,
  refreshToken,
  requestUrl,
  secret,
  useBasicAuth,
  resource
}: {
  app: ReturnType<typeof createApp>;
  clientId: string;
  refreshToken: string;
  requestUrl: string;
  secret: string | null;
  useBasicAuth: boolean;
  resource?: string;
}) => {
  const body = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: refreshToken
  });

  if (resource !== undefined) {
    body.set("resource", resource);
  }

  if (!useBasicAuth) {
    body.set("client_id", clientId);
    if (secret !== null) {
      body.set("client_secret", secret);
    }
  }

  const headers = new Headers({
    "content-type": "application/x-www-form-urlencoded"
  });

  if (useBasicAuth && secret !== null) {
    headers.set("authorization", `Basic ${btoa(`${clientId}:${secret}`)}`);
  }

  return app.request(requestUrl, {
    method: "POST",
    headers,
    body: body.toString()
  });
};

describe("/token", () => {
  it("returns id_token and signed jwt access_token for valid code + PKCE exchange", async () => {
    const { material, signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_basic",
      secret: "basic-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-valid-basic",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-valid-basic",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "basic-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
      id_token: string;
      refresh_token?: string;
      token_type: string;
      expires_in: number;
    };

    expect(body.token_type).toBe("Bearer");
    expect(body.expires_in).toBeGreaterThan(0);
    expect(body.id_token).toBeTypeOf("string");
    expect(body.access_token).toBeTypeOf("string");
    expect(body.refresh_token).toBeTypeOf("string");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("pragma")).toBe("no-cache");

    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const idToken = await jwtVerify(body.id_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
      audience: client.clientId
    });
    const accessToken = await jwtVerify(body.access_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
      audience: client.clientId
    });

    expect(idToken.payload.sub).toBe("user_123");
    expect(idToken.payload.nonce).toBe("nonce_123");
    expect(idToken.payload.auth_time).toBeUndefined();
    expect(accessToken.payload.sub).toBe("user_123");
    expect(accessToken.payload.scope).toBe("openid profile");
  });

  it("uses the auth-method token TTL for expires_in and JWT exp", async () => {
    const { material, signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_ttl_basic",
      secret: "ttl-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const policyRepository = new MemoryClientAuthMethodPolicyRepository();

    await policyRepository.create({
      clientId: client.id,
      tenantId: client.tenantId,
      password: {
        enabled: true,
        allowRegistration: false,
        tokenTtlSeconds: 1800
      },
      emailMagicLink: {
        enabled: false,
        allowRegistration: false,
        tokenTtlSeconds: 3600
      },
      passkey: {
        enabled: false,
        allowRegistration: false,
        tokenTtlSeconds: 3600
      },
      google: { enabled: false, tokenTtlSeconds: 3600 },
      apple: { enabled: false, tokenTtlSeconds: 3600 },
      facebook: { enabled: false, tokenTtlSeconds: 3600 },
      wechat: { enabled: false, tokenTtlSeconds: 3600 },
      mfaRequired: false
    } as any);

    await codeRepository.create({
      id: "authorization_code_ttl_password",
      tenantId: "tenant_acme",
      issuer: "https://idp.example.test/t/acme",
      clientId: client.clientId,
      userId: "user_123",
      redirectUri: "https://app.acme.test/callback",
      scope: "openid profile",
      nonce: "nonce_ttl",
      codeChallenge: await sha256Base64Url("verifier-123456"),
      codeChallengeMethod: "S256",
      tokenHash: await sha256Base64Url("code-ttl-password"),
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      consumedAt: null,
      createdAt: new Date().toISOString(),
      authMethod: "password"
    } as any);

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientAuthMethodPolicyRepository: policyRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-ttl-password",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "ttl-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
      id_token: string;
      expires_in: number;
    };
    expect(body.expires_in).toBe(1800);

    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const idToken = await jwtVerify(body.id_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
      audience: client.clientId
    });
    const accessToken = await jwtVerify(body.access_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
      audience: client.clientId
    });

    expect(idToken.payload.exp! - idToken.payload.iat!).toBe(1800);
    expect(accessToken.payload.exp! - accessToken.payload.iat!).toBe(1800);
  });

  it("rotates refresh tokens and rejects refresh token reuse", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_refresh_rotation",
      secret: "post-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();

    await seedAuthorizationCode({
      code: "code-refresh-rotation",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const initialResponse = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-refresh-rotation",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(initialResponse.status).toBe(200);
    const initialBody = (await initialResponse.json()) as {
      refresh_token?: string;
      access_token: string;
      id_token: string;
    };
    expect(initialBody.refresh_token).toBeTypeOf("string");

    const rotatedResponse = await exchangeRefreshToken({
      app,
      clientId: client.clientId,
      refreshToken: initialBody.refresh_token!,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: "post-secret",
      useBasicAuth: false
    });

    expect(rotatedResponse.status).toBe(200);
    const rotatedBody = (await rotatedResponse.json()) as {
      refresh_token?: string;
      access_token: string;
      id_token: string;
    };
    expect(rotatedBody.refresh_token).toBeTypeOf("string");
    expect(rotatedBody.refresh_token).not.toBe(initialBody.refresh_token);
    expect(rotatedBody.access_token).not.toBe(initialBody.access_token);
    expect(rotatedBody.id_token).not.toBe(initialBody.id_token);

    const reusedResponse = await exchangeRefreshToken({
      app,
      clientId: client.clientId,
      refreshToken: initialBody.refresh_token!,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: "post-secret",
      useBasicAuth: false
    });

    expect(reusedResponse.status).toBe(400);
    await expect(reusedResponse.json()).resolves.toEqual({ error: "invalid_grant" });
  });

  it("停发名单（老板裁决 2026-12-11）：名单内客户端不签发、不接受兑换（即便登记了 refresh_token）", async () => {
    const { signer } = await createSigner();
    const webClient = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_web_denied",
      secret: "web-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();
    await seedAuthorizationCode({
      code: "code-web-denied",
      clientId: webClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([webClient]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      noRefreshTokenClientIds: ["client_web_denied"],
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    // 签发侧：授权码兑换成功但响应无 refresh_token，库中零落盘
    const exchangeResponse = await exchangeCode({
      app,
      clientId: webClient.clientId,
      code: "code-web-denied",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "web-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(exchangeResponse.status).toBe(200);
    const exchangeBody = (await exchangeResponse.json()) as { refresh_token?: string };
    expect(exchangeBody.refresh_token).toBeUndefined();
    expect(refreshTokenRepository.listRefreshTokens()).toEqual([]);

    // 兑换侧：名单内客户端的 refresh 请求直接 unauthorized_client——旧票一并失效
    const refreshResponse = await exchangeRefreshToken({
      app,
      clientId: webClient.clientId,
      refreshToken: "any-token-shape",
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: "web-secret",
      useBasicAuth: true
    });
    expect(refreshResponse.status).toBe(400);
    expect(await refreshResponse.json()).toMatchObject({ error: "unauthorized_client" });
  });

  it("停发名单外：未登记 refresh_token 授权的客户端照旧签发与兑换（生产控制台形态回归）", async () => {
    const { signer } = await createSigner();
    // 生产公司控制台同款形态：grant_types 只有 authorization_code、不在停发名单——
    // 管理接口登记不了 refresh_token，但它确实在用 refresh 续期，行为必须一字不变
    const consoleLike = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_console_unlisted",
      secret: "console-secret"
    });
    const consoleClient = { ...consoleLike, grantTypes: ["authorization_code"] };
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();
    await seedAuthorizationCode({
      code: "code-console-unlisted",
      clientId: consoleClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([consoleClient]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      noRefreshTokenClientIds: ["some_other_client"],
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    // 签发侧：照旧签发 refresh_token 并落库
    const exchangeResponse = await exchangeCode({
      app,
      clientId: consoleClient.clientId,
      code: "code-console-unlisted",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "console-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(exchangeResponse.status).toBe(200);
    const exchangeBody = (await exchangeResponse.json()) as { refresh_token?: string };
    expect(typeof exchangeBody.refresh_token).toBe("string");
    expect(refreshTokenRepository.listRefreshTokens()).toHaveLength(1);

    // 兑换侧：照旧可续期
    const refreshResponse = await exchangeRefreshToken({
      app,
      clientId: consoleClient.clientId,
      refreshToken: exchangeBody.refresh_token!,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: "console-secret",
      useBasicAuth: true
    });
    expect(refreshResponse.status).toBe(200);
  });

  it("失败即拒（dot 2026-12-11）：refresh 时用户缺行或已停用 → invalid_grant，不续票", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_refresh_failclosed",
      secret: "post-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();

    await seedAuthorizationCode({
      code: "code-refresh-failclosed",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    // 仓库里先放 active 用户完成兑换；随后用「无该用户」的仓库续期——缺行即拒
    const usersWithActive = tokenTestUsers;
    const usersMissing = new MemoryUserRepository({ users: [] });

    const buildApp = (userRepository: typeof tokenTestUsers) => createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const initialResponse = await exchangeCode({
      app: buildApp(usersWithActive),
      clientId: client.clientId,
      code: "code-refresh-failclosed",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(initialResponse.status).toBe(200);
    const initialBody = (await initialResponse.json()) as { refresh_token?: string };
    expect(initialBody.refresh_token).toBeTypeOf("string");

    // 负例一：用户行缺失（如被物理删除）——续期即拒
    const missingResponse = await exchangeRefreshToken({
      app: buildApp(usersMissing),
      clientId: client.clientId,
      refreshToken: initialBody.refresh_token!,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: "post-secret",
      useBasicAuth: false
    });
    expect(missingResponse.status).toBe(400);
    expect(await missingResponse.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("失败即拒（dot 2026-12-11）：授权码兑换时用户缺行 → invalid_grant，不签票", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_exchange_failclosed",
      secret: "post-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    await seedAuthorizationCode({
      code: "code-exchange-failclosed",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      refreshTokenRepository: new MemoryRefreshTokenRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      // 空仓库：user_123 缺行——兑换必须拒
      userRepository: new MemoryUserRepository({ users: [] }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/token", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code: "code-exchange-failclosed",
        redirect_uri: "https://app.acme.test/callback",
        code_verifier: "verifier-123456",
        client_id: client.clientId,
        client_secret: "post-secret"
      }).toString()
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid_grant" });
  });

  it("rejects reused and expired authorization codes", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_post",
      secret: "post-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-one-time",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-expired",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const firstExchange = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-one-time",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(firstExchange.status).toBe(200);

    const reused = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-one-time",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(reused.status).toBe(400);
    await expect(reused.json()).resolves.toEqual({ error: "invalid_grant" });

    const expired = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-expired",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(expired.status).toBe(400);
    await expect(expired.json()).resolves.toEqual({ error: "invalid_grant" });
  });

  it("supports client_secret_basic, client_secret_post, and none client auth methods", async () => {
    const { signer } = await createSigner();
    const basicClient = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_basic_auth",
      secret: "basic-secret"
    });
    const postClient = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_post_auth",
      secret: "post-secret"
    });
    const noneClient = await createClient({
      authMethod: "none",
      clientId: "client_public",
      secret: null
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-basic-auth",
      clientId: basicClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-post-auth",
      clientId: postClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-public-auth",
      clientId: noneClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-public-with-secret",
      clientId: noneClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([basicClient, postClient, noneClient]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const basicSuccess = await exchangeCode({
      app,
      clientId: basicClient.clientId,
      code: "code-basic-auth",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "basic-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(basicSuccess.status).toBe(200);

    const postSuccess = await exchangeCode({
      app,
      clientId: postClient.clientId,
      code: "code-post-auth",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(postSuccess.status).toBe(200);

    const noneSuccess = await exchangeCode({
      app,
      clientId: noneClient.clientId,
      code: "code-public-auth",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: null,
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(noneSuccess.status).toBe(200);

    const noneWithSecretRejected = await exchangeCode({
      app,
      clientId: noneClient.clientId,
      code: "code-public-with-secret",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "should-not-be-sent",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(noneWithSecretRejected.status).toBe(401);
    await expect(noneWithSecretRejected.json()).resolves.toEqual({ error: "invalid_client" });
  });

  it.each([
    ["client_secret_basic", "same-id"],
    ["none", "empty-secret"]
  ] as const)("accepts compatible %s representation (%s), not a different credential", async (method, representation) => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: method, clientId: "synthetic_token_compat",
      secret: method === "none" ? null : "fixture-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const code = "fixture-client-compat";
    await seedAuthorizationCode({
      code, clientId: client.clientId, codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test", signer,
      tenantRepository, userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const headers = new Headers({ "content-type": "application/x-www-form-urlencoded; charset=UTF-8" });
    if (method === "client_secret_basic") {
      headers.set("authorization", "Basic " + btoa(client.clientId + ":fixture-secret"));
    }
    const exchange = (clientId: string, secret: string | undefined, repeated?: "client_id" | "client_secret") => {
      const body = new URLSearchParams({
        client_id: clientId, code, grant_type: "authorization_code",
        redirect_uri: "https://app.acme.test/callback", code_verifier: "verifier-123456"
      });
      if (secret !== undefined) body.set("client_secret", secret);
      if (repeated !== undefined) body.append(repeated, "extra-field");
      return app.request("https://idp.example.test/t/acme/token", {
        method: "POST", headers, body: body.toString()
      });
    };
    const conflicting = await exchange(
      representation === "same-id" ? "other_registered_id" : client.clientId,
      representation === "same-id" ? undefined : "not-empty"
    );
    expect(conflicting.status).toBe(401);
    await expect(conflicting.json()).resolves.toEqual({error:"invalid_client"});
    if (method === "client_secret_basic") {
      const dualCredential = await exchange(client.clientId, "fixture-secret");
      expect(dualCredential.status).toBe(401);
    }
    const compatibleSecret = representation === "empty-secret" ? "" : undefined;
    const repeatedId = await exchange(client.clientId, compatibleSecret, "client_id");
    expect(repeatedId.status).toBe(400);
    await expect(repeatedId.json()).resolves.toEqual({ error: "invalid_request" });
    const repeatedSecret = await exchange(client.clientId, "", "client_secret");
    expect(repeatedSecret.status).toBe(400);
    await expect(repeatedSecret.json()).resolves.toEqual({ error: "invalid_request" });
    const response = await exchange(client.clientId, compatibleSecret);
    expect(response.status).toBe(200);
    expect(await response.json()).toHaveProperty("access_token");
  });

  it.each([
    ["none", "https://app.acme.test/callback", "https://app.acme.test/callback"],
    ["client_secret_post", "https://app.acme.test/callback", "https://app.acme.test/callback"],
    ["client_secret_basic", "https://app.acme.test/callback", "https://app.acme.test/callback"],
    ["none", "http://127.0.0.1:1234/callback?x=%61", "http://127.0.0.1:5678/callback?x=%61"],
    ["client_secret_post", "http://localhost:1234/callback?x=%61", "http://localhost:5678/callback?x=%61"],
    ["client_secret_basic", "http://[::1]:1234/callback?x=%61", "http://[::1]:5678/callback?x=%61"],
    ["none", "cursor://anysphere.cursor-mcp/oauth/callback?x=%61", "cursor://anysphere.cursor-mcp/oauth/callback?x=%61"],
    ["none", "com.vendor.app:/callback?x=%61", "com.vendor.app:/callback?x=%61"]
  ] as const)(
    "DCR %s registration %s authorizes %s only with correct auth, redirect URI, and PKCE",
    async (method, registeredUri, redirectUri) => {
      const { signer } = await createSigner();
      const clientRepository = new MemoryClientRepository();
      const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
      const refreshTokenRepository = new MemoryRefreshTokenRepository();
      const resource = "https://auth.example.test/api/ops/mcp";
      const issuer = "https://idp.example.test/t/acme";
      const consentChallengeRepository = new MemoryConsentChallengeRepository();
      const idpApp = createApp({
        authorizationCodeRepository,
        consentChallengeRepository,
        authorizeSessionResolver: () => ({ tenantId: "tenant_acme", userId: "user_123" }),
        clientRepository,
        registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
        refreshTokenRepository,
        adminBootstrapPasswordHash: "",
        adminWhitelist: [],
        managementApiToken: "",
        mcpResource: resource,
        oidcHost: "idp.example.test",
        authDomain: "auth.example.test",
        signer,
        tenantRepository,
        userRepository: tokenTestUsers,
        totpRepository: new MemoryTotpRepository(),
        mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
        totpEncryptionKey: new Uint8Array(32).fill(0)
      });
      // Same mount structure as the worker; bridge Fetch requests over a real
      // loopback HTTP connection, preserving only the two synthetic origin names.
      // No DNS, production credentials, or preseeded authorization code.
      const mounted = new Hono().route("/api", idpApp).route("/", idpApp);
      const server = createServer(async (req, res) => {
        const origin = req.headers["x-fixture-origin"];
        if (origin !== "https://idp.example.test" && origin !== "https://auth.example.test") {
          res.writeHead(400).end(); return;
        }
        try {
          const chunks: Buffer[] = [];
          for await (const chunk of req) chunks.push(Buffer.from(chunk));
          const headers = new Headers();
          for (const [key, value] of Object.entries(req.headers)) {
            if (typeof value === "string") headers.set(key, value);
          }
          const forwarded = await mounted.fetch(new Request(origin + req.url, {
            method: req.method, headers,
            ...(req.method !== "GET" && req.method !== "HEAD" ? { body: Buffer.concat(chunks) } : {})
          }));
          const responseHeaders: Record<string, string> = {};
          forwarded.headers.forEach((value, key) => { responseHeaders[key] = value; });
          res.writeHead(forwarded.status, responseHeaders);
          res.end(Buffer.from(await forwarded.arrayBuffer()));
        } catch {
          res.writeHead(500).end();
        }
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const port = (server.address() as { port: number }).port;
      // The exchange helpers accept an app request adapter; route every request
      // through real HTTP, with redirects held for assertions.
      const app = {
        request: (url: string, init?: RequestInit) => {
          const target = new URL(url);
          const headers = new Headers(init?.headers);
          headers.set("x-fixture-origin", target.origin);
          return fetch(`http://127.0.0.1:${port}${target.pathname}${target.search}`, {
            ...init, headers, redirect: "manual"
          });
        }
      } as unknown as ReturnType<typeof createApp>;
      try {
        const registration = await app.request(`${issuer}/connect/mcp/register`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            redirect_uris: [registeredUri], scope: "openid content.read", token_endpoint_auth_method: method
          })
        });
        expect(registration.status).toBe(201);
        const { client_id: clientId, client_secret: issuedSecret } =
          await registration.json() as { client_id: string; client_secret?: string };
        const secret = issuedSecret ?? null;
        const useBasicAuth = method === "client_secret_basic";
        const authParams = new URLSearchParams({
          client_id: clientId, redirect_uri: redirectUri, response_type: "code",
          resource, scope: "openid content.read"
        });
        // A path/query change is never excused by the native loopback port rule.
        authParams.set("redirect_uri", redirectUri.replace("/callback", "/other-callback"));
        const wrongRedirect = await app.request(`${issuer}/authorize?${authParams}`);
        expect(wrongRedirect.status).toBe(400);
        expect(await wrongRedirect.json()).toMatchObject({ error: "invalid_redirect_uri" });
        authParams.set("redirect_uri", redirectUri);
        const missingPkce = await app.request(`${issuer}/authorize?${authParams}`);
        expect(missingPkce.status).toBe(302);
        expect(new URL(missingPkce.headers.get("location")!).searchParams.get("error")).toBe("invalid_request");
        authParams.set("code_challenge", "plain");
        authParams.set("code_challenge_method", "plain");
        const plainPkce = await app.request(`${issuer}/authorize?${authParams}`);
        expect(plainPkce.status).toBe(302);
        expect(new URL(plainPkce.headers.get("location")!).searchParams.get("error")).toBe("invalid_request");
        expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(0);

        authParams.set("scope", "openid content.publish");
        const expandedScope = await app.request(`${issuer}/authorize?${authParams}`);
        expect(new URL(expandedScope.headers.get("location")!).searchParams.get("error")).toBe("invalid_scope");
        authParams.set("scope", "openid content.read");
        authParams.set("code_challenge", await sha256Base64Url("verifier-123456"));
        authParams.set("code_challenge_method", "S256");
        authParams.set("state", "synthetic-callback-state");
        const authorize = await app.request(`${issuer}/authorize?${authParams}`);
        expect(authorize.status).toBe(302);
        const consentLocation = new URL(authorize.headers.get("location")!);
        expect(consentLocation.origin).toBe("https://auth.example.test");
        expect(consentLocation.pathname).toBe("/api/consent/acme");
        expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(0);
        const consent = await app.request(consentLocation.toString());
        expect(consent.status).toBe(200);
        const page = await consent.text();
        expect(page).toContain("MCP client");
        const approval = await app.request(consentLocation.toString(), {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            consent_challenge: consentLocation.searchParams.get("consent_challenge")!,
            decision: "approve"
          }).toString()
        });
        expect(approval.status).toBe(302);
        const callback = new URL(approval.headers.get("location")!);
        expect(callback.searchParams.get("state")).toBe("synthetic-callback-state");
        const code = callback.searchParams.get("code")!;
        expect(code).toBeTruthy();
        expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
        expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.redirectUri).toBe(redirectUri);
        const common = { app, clientId, code, redirectUri, requestUrl: `${issuer}/token`, resource };
        const wrongRedirectExchange = await exchangeCode({
          ...common, redirectUri: registeredUri === redirectUri ? redirectUri + "invalid" : registeredUri,
          secret, useBasicAuth, codeVerifier: "verifier-123456"
        });
        expect(wrongRedirectExchange.status).toBe(400);
        expect(await wrongRedirectExchange.json()).toMatchObject({ error: "invalid_grant" });
        const wrongMethod = await exchangeCode({
          ...common, codeVerifier: "verifier-123456",
          secret: secret ?? "not-registered",
          useBasicAuth: method !== "client_secret_basic"
        });
        expect(wrongMethod.status).toBe(401);
        if (secret !== null) {
          const wrongSecret = await exchangeCode({
            ...common, secret: "incorrect", useBasicAuth, codeVerifier: "verifier-123456"
          });
          expect(wrongSecret.status).toBe(401);
          if (useBasicAuth) {
            const mixed = await exchangeCode({
              ...common, secret, useBasicAuth, codeVerifier: "verifier-123456",
              includeBodyCredentials: true, includeClientIdInBody: false
            });
            expect(mixed.status).toBe(401);
          }
        }
        const wrongVerifier = await exchangeCode({
          ...common, secret, useBasicAuth, codeVerifier: "incorrect"
        });
        expect(wrongVerifier.status).toBe(400);
        const success = await exchangeCode({
          ...common, secret, useBasicAuth, codeVerifier: "verifier-123456"
        });
        expect(success.status).toBe(200);
        const tokenSet = await success.json() as { access_token: string; refresh_token: string };
        expect(tokenSet.access_token).toBeTypeOf("string");
        expect(tokenSet.refresh_token).toBeTypeOf("string");
        const refresh = {
          app, clientId, refreshToken: tokenSet.refresh_token,
          requestUrl: common.requestUrl, resource
        };
        const wrongRefreshMethod = await exchangeRefreshToken({
          ...refresh, secret: secret ?? "not-registered", useBasicAuth: method !== "client_secret_basic"
        });
        expect(wrongRefreshMethod.status).toBe(401);
        if (secret !== null) {
          expect((await exchangeRefreshToken({ ...refresh, secret: "incorrect", useBasicAuth })).status).toBe(401);
        }
        const refreshed = await exchangeRefreshToken({ ...refresh, secret, useBasicAuth });
        expect(refreshed.status).toBe(200);
        expect(await refreshed.json()).toHaveProperty("access_token");
      } finally {
        server.closeAllConnections();
        await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
      }
    }
  );

  it("rejects mismatched client auth transport and mixed auth without consuming a valid code", async () => {
    const { signer } = await createSigner();
    const basicClient = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_basic_negative",
      secret: "basic-secret"
    });
    const postClient = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_post_negative",
      secret: "post-secret"
    });
    const mixedClient = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_mixed_negative",
      secret: "mixed-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const validCode = "code-still-usable";

    await seedAuthorizationCode({
      code: "code-basic-wrong-transport",
      clientId: basicClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-post-wrong-transport",
      clientId: postClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: validCode,
      clientId: mixedClient.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([basicClient, postClient, mixedClient]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const basicSentInBody = await exchangeCode({
      app,
      clientId: basicClient.clientId,
      code: "code-basic-wrong-transport",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "basic-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(basicSentInBody.status).toBe(401);
    await expect(basicSentInBody.json()).resolves.toEqual({ error: "invalid_client" });

    const postSentInBasic = await exchangeCode({
      app,
      clientId: postClient.clientId,
      code: "code-post-wrong-transport",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "post-secret",
      useBasicAuth: true,
      includeBodyCredentials: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(postSentInBasic.status).toBe(401);
    await expect(postSentInBasic.json()).resolves.toEqual({ error: "invalid_client" });
    expect(postSentInBasic.headers.get("www-authenticate")).toBe(
      'Basic realm="token", error="invalid_client"'
    );

    const mixedAuth = await exchangeCode({
      app,
      clientId: mixedClient.clientId,
      code: validCode,
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "mixed-secret",
      useBasicAuth: true,
      includeBodyCredentials: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(mixedAuth.status).toBe(401);
    await expect(mixedAuth.json()).resolves.toEqual({ error: "invalid_client" });

    const validAfterFailedMixed = await exchangeCode({
      app,
      clientId: mixedClient.clientId,
      code: validCode,
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "mixed-secret",
      useBasicAuth: true,
      includeBodyCredentials: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(validAfterFailedMixed.status).toBe(200);
  });

  it("does not burn authorization code when grant validation fails before exchange", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_binding_negative",
      secret: "binding-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const code = "code-binding-retryable";

    await seedAuthorizationCode({
      code,
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const wrongRedirect = await exchangeCode({
      app,
      clientId: client.clientId,
      code,
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/wrong",
      secret: "binding-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(wrongRedirect.status).toBe(400);
    await expect(wrongRedirect.json()).resolves.toEqual({ error: "invalid_grant" });

    const validAfterWrongRedirect = await exchangeCode({
      app,
      clientId: client.clientId,
      code,
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "binding-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(validAfterWrongRedirect.status).toBe(200);
  });

  it("issues tokens with issuer-correct iss and aud for platform-path and custom-domain issuers", async () => {
    const { material, signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_issuer_claims",
      secret: "issuer-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-platform",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-custom",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://login.acme.test"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");

    const platformResponse = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-platform",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "issuer-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(platformResponse.status).toBe(200);
    const platformBody = (await platformResponse.json()) as { id_token: string; access_token: string };
    const platformIdToken = await jwtVerify(platformBody.id_token, verificationKey);
    const platformAccessToken = await jwtVerify(platformBody.access_token, verificationKey);

    expect(platformIdToken.payload.iss).toBe("https://idp.example.test/t/acme");
    expect(platformIdToken.payload.aud).toBe(client.clientId);
    expect(platformAccessToken.payload.iss).toBe("https://idp.example.test/t/acme");
    expect(platformAccessToken.payload.aud).toBe(client.clientId);

    const customResponse = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-custom",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "issuer-secret",
      useBasicAuth: false,
      requestUrl: "https://login.acme.test/token"
    });
    expect(customResponse.status).toBe(200);
    const customBody = (await customResponse.json()) as { id_token: string; access_token: string };
    const customIdToken = await jwtVerify(customBody.id_token, verificationKey);
    const customAccessToken = await jwtVerify(customBody.access_token, verificationKey);

    expect(customIdToken.payload.iss).toBe("https://login.acme.test");
    expect(customIdToken.payload.aud).toBe(client.clientId);
    expect(customAccessToken.payload.iss).toBe("https://login.acme.test");
    expect(customAccessToken.payload.aud).toBe(client.clientId);
  });

  it("emits a token exchange audit failure event on failed exchange", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_audited_failure",
      secret: "failure-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const auditRepository = new MemoryAuditRepository();

    await seedAuthorizationCode({
      code: "code-failure",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository,
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-failure",
      codeVerifier: "wrong-verifier",
      redirectUri: "https://app.acme.test/callback",
      secret: "failure-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({ error: "invalid_grant" });
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("pragma")).toBe("no-cache");
    expect(auditRepository.listEvents()).toHaveLength(1);
    expect(auditRepository.listEvents()[0]).toMatchObject({
      tenantId: "tenant_acme",
      eventType: "oidc.token.exchange.failed",
      targetType: "oidc_client",
      targetId: client.clientId,
      payload: {
        reason: "invalid_grant"
      }
    });
  });

  it("returns OAuth-compliant server_error when token signing cannot proceed", async () => {
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_server_error",
      secret: "server-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-server-error",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-server-error",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "server-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toEqual({ error: "server_error" });
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("pragma")).toBe("no-cache");
  });

  it("emits a token exchange audit success event on successful exchange", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_audited_success",
      secret: "success-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const auditRepository = new MemoryAuditRepository();

    await seedAuthorizationCode({
      code: "code-success-audit",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository,
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });
    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-success-audit",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "success-secret",
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });

    expect(response.status).toBe(200);
    expect(auditRepository.listEvents()).toHaveLength(1);
    expect(auditRepository.listEvents()[0]).toMatchObject({
      tenantId: "tenant_acme",
      eventType: "oidc.token.exchange.succeeded",
      targetType: "oidc_client",
      targetId: client.clientId,
      payload: {
        user_id: "user_123"
      }
    });
  });

  it("allows only one winner for near-concurrent code exchanges", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_post",
      clientId: "client_concurrent",
      secret: "concurrent-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-concurrent",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const [first, second] = await Promise.all([
      exchangeCode({
        app,
        clientId: client.clientId,
        code: "code-concurrent",
        codeVerifier: "verifier-123456",
        redirectUri: "https://app.acme.test/callback",
        secret: "concurrent-secret",
        useBasicAuth: false,
        requestUrl: "https://idp.example.test/t/acme/token"
      }),
      exchangeCode({
        app,
        clientId: client.clientId,
        code: "code-concurrent",
        codeVerifier: "verifier-123456",
        redirectUri: "https://app.acme.test/callback",
        secret: "concurrent-secret",
        useBasicAuth: false,
        requestUrl: "https://idp.example.test/t/acme/token"
      })
    ]);

    const statuses = [first.status, second.status].sort();

    expect(statuses).toEqual([200, 400]);
  });

  it("accepts case-insensitive basic scheme and preserves challenge behavior", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_basic_case",
      secret: "case-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();

    await seedAuthorizationCode({
      code: "code-basic-lowercase",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    await seedAuthorizationCode({
      code: "code-basic-mixed-invalid",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const lowercaseSuccess = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-basic-lowercase",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "case-secret",
      useBasicAuth: true,
      basicAuthScheme: "basic",
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(lowercaseSuccess.status).toBe(200);

    const mixedCaseInvalid = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-basic-mixed-invalid",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "wrong-secret",
      useBasicAuth: true,
      basicAuthScheme: "bAsIc",
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(mixedCaseInvalid.status).toBe(401);
    await expect(mixedCaseInvalid.json()).resolves.toEqual({ error: "invalid_client" });
    expect(mixedCaseInvalid.headers.get("www-authenticate")).toBe(
      'Basic realm="token", error="invalid_client"'
    );
  });

  it("keeps the managed resource as the access-token audience and rejects resource changes", async () => {
    const { material, signer } = await createSigner();
    const mcpResource = "https://auth.example.test/ops";
    const client = {
      ...(await createClient({
        authMethod: "none",
        clientId: "client_mcp_resource",
        secret: null
      })),
      applicationType: "native" as const,
      clientProfile: "native" as const,
      accessTokenAudience: mcpResource,
      allowedScopes: ["content.read"]
    };
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();

    await seedAuthorizationCode({
      code: "code-mcp-resource",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme",
      resource: mcpResource
    });

    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const success = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-mcp-resource",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: null,
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token",
      resource: mcpResource
    });

    expect(success.status).toBe(200);
    const tokenSet = (await success.json()) as { access_token: string; refresh_token: string };
    const verificationKey = await importJWK(material.key.publicJwk as JWK, "RS256");
    const accessToken = await jwtVerify(tokenSet.access_token, verificationKey, {
      issuer: "https://idp.example.test/t/acme",
      audience: mcpResource
    });
    expect(accessToken.payload.aud).toBe(mcpResource);

    const changedResource = await exchangeRefreshToken({
      app,
      clientId: client.clientId,
      refreshToken: tokenSet.refresh_token,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: null,
      useBasicAuth: false,
      resource: "https://other.example.test/ops"
    });
    expect(changedResource.status).toBe(400);
    await expect(changedResource.json()).resolves.toEqual({ error: "invalid_grant" });
  });

  it("revokes a refresh token and prevents a subsequent refresh", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "none",
      clientId: "client_revoke",
      secret: null
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const refreshTokenRepository = new MemoryRefreshTokenRepository();
    await seedAuthorizationCode({
      code: "code-revoke",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });
    const app = createApp({
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      refreshTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const exchanged = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-revoke",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: null,
      useBasicAuth: false,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    expect(exchanged.status).toBe(200);
    const tokenSet = (await exchanged.json()) as { refresh_token: string };

    const revoked = await app.request("https://idp.example.test/t/acme/revoke", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: client.clientId,
        token: tokenSet.refresh_token
      }).toString()
    });
    expect(revoked.status).toBe(200);
    expect(revoked.headers.get("cache-control")).toBe("no-store");

    const refresh = await exchangeRefreshToken({
      app,
      clientId: client.clientId,
      refreshToken: tokenSet.refresh_token,
      requestUrl: "https://idp.example.test/t/acme/token",
      secret: null,
      useBasicAuth: false
    });
    expect(refresh.status).toBe(400);
    await expect(refresh.json()).resolves.toEqual({ error: "invalid_grant" });
  });

  it("marks a revoked access token inactive for an authenticated resource server", async () => {
    const { signer } = await createSigner();
    const client = await createClient({
      authMethod: "client_secret_basic",
      clientId: "client_access_revoke",
      secret: "access-revoke-secret"
    });
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const accessTokenRevocationRepository = new MemoryAccessTokenRevocationRepository();
    await seedAuthorizationCode({
      code: "code-access-revoke",
      clientId: client.clientId,
      codeRepository,
      expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
      issuer: "https://idp.example.test/t/acme"
    });

    const app = createApp({
      accessTokenRevocationRepository,
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository,
      clientRepository: new MemoryClientRepository([client]),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      userRepository: tokenTestUsers,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const exchanged = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-access-revoke",
      codeVerifier: "verifier-123456",
      redirectUri: "https://app.acme.test/callback",
      secret: "access-revoke-secret",
      useBasicAuth: true,
      requestUrl: "https://idp.example.test/t/acme/token"
    });
    const tokenSet = (await exchanged.json()) as { access_token: string };
    const authorization = `Basic ${btoa(`${client.clientId}:access-revoke-secret`)}`;
    const introspect = async () =>
      await app.request("https://idp.example.test/t/acme/introspect", {
        method: "POST",
        headers: {
          authorization,
          "content-type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams({ token: tokenSet.access_token }).toString()
      });

    await expect(introspect()).resolves.toMatchObject({ status: 200 });
    await expect((await introspect()).json()).resolves.toEqual({ active: true });

    const revoked = await app.request("https://idp.example.test/t/acme/revoke", {
      method: "POST",
      headers: {
        authorization,
        "content-type": "application/x-www-form-urlencoded"
      },
      body: new URLSearchParams({ token: tokenSet.access_token }).toString()
    });
    expect(revoked.status).toBe(200);
    await expect((await introspect()).json()).resolves.toEqual({ active: false });
  });
});


describe("self-host installation audience compatibility", () => {
  it("issues standard tokens to stored profiles, retains legacy and hosted claims, and refuses another installation", async () => {
    const { material, signer } = await createSigner();
    const codeRepository = new MemoryAuthorizationCodeRepository();
    const origin = "https://idp.example.test";
    const slug = (part: string) => "byoc-" + part.repeat(40);
    const installation = (part: string) => "byoc-i1-" + part.repeat(48);
    const installationAudience = (key: string) => "urn:surreal-ck:installation:" + key;
    const specs = [
      { tenant: "ck", application: "https://hosted.example.test", audience: "surreal-ck" },
      { tenant: slug("a"), application: "https://legacy.example.test", audience: "https://legacy.example.test" },
      { tenant: installation("b"), application: "https://one.example.test", audience: installationAudience(installation("b")) },
      { tenant: installation("c"), application: "https://two.example.test", audience: installationAudience(installation("c")) }
    ].map(spec => ({
      ...spec, issuer: origin + "/t/" + spec.tenant, callback: spec.application + "/auth/callback",
      clientId: spec.tenant + "-web", userId: spec.tenant + "-admin",
    }));
    const secret = "test-only-client-credential";
    const secretHash = await sha256Base64Url(secret);
    const fixtures = new MemoryTenantRepository(specs.map(spec => ({
      id: spec.tenant, slug: spec.tenant, displayName: spec.tenant, status: "active",
      issuers: [{
        id: "issuer-" + spec.tenant, issuerType: "platform_path", issuerUrl: spec.issuer,
        domain: null, isPrimary: true, verificationStatus: "verified"
      }]
    })));
    const records: Client[] = specs.map(spec => ({
      id: "record-" + spec.tenant, tenantId: spec.tenant, clientId: spec.clientId,
      clientName: spec.clientId, applicationType: "web", grantTypes: ["authorization_code"],
      redirectUris: [spec.callback], responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic",
      clientSecretHash: secretHash, trustLevel: "first_party_trusted", consentPolicy: "skip",
      clientProfile: "web", accessTokenAudience: spec.audience
    }));
    const start = "2026-01-01T00:00:00.000Z";
    const users = new MemoryUserRepository({ users: specs.map(spec => ({
      id: spec.userId, kind: "human", tenantId: spec.tenant, email: spec.tenant + "@example.test",
      emailVerified: true, username: null, displayName: "Fixture owner", status: "active", createdAt: start, updatedAt: start
    })) });
    // The old release can read these same client rows. Exercise the actual app token
    // and introspection routes; the only signing material is an ephemeral test key.
    const app = createApp({
      signer, tenantRepository: fixtures, userRepository: users, auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: codeRepository, clientRepository: new MemoryClientRepository(records),
      accessTokenRevocationRepository: new MemoryAccessTokenRevocationRepository(),
      oidcHost: "idp.example.test", authDomain: "auth.example.test", adminBootstrapPasswordHash: "",
      adminWhitelist: [], managementApiToken: "", totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(), totpEncryptionKey: new Uint8Array(32)
    });
    const verifier = "verifier-123456";
    const exchange = async (spec: typeof specs[number], redirectUri: string) => {
      const code = crypto.randomUUID();
      await codeRepository.create({
        id: "code-" + code, tenantId: spec.tenant, issuer: spec.issuer, clientId: spec.clientId, userId: spec.userId,
        redirectUri: spec.callback, scope: "openid profile", resource: null, nonce: "fixture-nonce",
        codeChallenge: await sha256Base64Url(verifier), codeChallengeMethod: "S256", tokenHash: await sha256Base64Url(code),
        expiresAt: new Date(Date.now() + 120_000).toISOString(), consumedAt: null, createdAt: new Date().toISOString()
      });
      return exchangeCode({ app, clientId: spec.clientId, code, codeVerifier: verifier,
        redirectUri, secret, useBasicAuth: true, requestUrl: spec.issuer + "/token" });
    };
    const key = await importJWK(material.key.publicJwk as JWK, "RS256");
    const signed: string[] = [];
    const lifetimes: number[] = [];
    for (const spec of specs) {
      const rejected = await exchange(spec, new URL(spec.callback).origin + "/auth/callback/another");
      expect(rejected.status).toBe(400);
      const accepted = await exchange(spec, spec.callback);
      expect(accepted.status).toBe(200);
      const body = await accepted.json() as { access_token: string; id_token: string; expires_in: number; token_type: string };
      const id = (await jwtVerify(body.id_token, key, { issuer: spec.issuer, audience: spec.clientId })).payload;
      const access = (await jwtVerify(body.access_token, key, { issuer: spec.issuer, audience: spec.audience })).payload;
      expect(body.token_type).toBe("Bearer");
      expect(body.expires_in).toBe(3600);
      expect(id.exp! - id.iat!).toBe(body.expires_in);
      expect(access.exp! - access.iat!).toBe(body.expires_in);
      expect(id).toMatchObject({ iss: spec.issuer, aud: spec.clientId, sub: spec.userId, nonce: "fixture-nonce" });
      expect(access).toMatchObject({ iss: spec.issuer, aud: spec.audience, client_id: spec.clientId, sub: spec.userId, scope: "openid profile" });
      expect(Object.keys(id).sort()).toEqual(["aud", "exp", "iat", "iss", "jti", "nonce", "sub"]);
      expect(Object.keys(access).sort()).toEqual(["aud", "client_id", "exp", "iat", "iss", "jti", "scope", "sub"]);
      signed.push(body.access_token);
      lifetimes.push(body.expires_in);
    }
    expect(new Set(lifetimes).size).toBe(1);

    const one = specs[2]!, two = specs[3]!;
    // Even when the verification key is shared in the fixture, the registered
    // issuer and audience each independently exclude the other installation.
    await expect(jwtVerify(signed[2]!, key, { issuer: two.issuer, audience: two.audience })).rejects.toThrow();
    await expect(jwtVerify(signed[2]!, key, { issuer: one.issuer, audience: two.audience })).rejects.toThrow();
    await expect(jwtVerify(signed[2]!, key, { issuer: two.issuer, audience: one.audience })).rejects.toThrow();

    const introspect = async (target: typeof specs[number], token: string) => {
      const r = await app.request(target.issuer + "/introspect", {
        method: "POST", headers: { authorization: "Basic " + btoa(target.clientId + ":" + secret),
          "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ token }).toString()
      });
      expect(r.status).toBe(200);
      return r.json();
    };
    await expect(introspect(one, signed[2]!)).resolves.toEqual({ active: true });
    await expect(introspect(two, signed[3]!)).resolves.toEqual({ active: true });
    await expect(introspect(two, signed[2]!)).resolves.toEqual({ active: false });
    await expect(introspect(one, signed[3]!)).resolves.toEqual({ active: false });
  });
});

describe("deployment protected owner client (synthetic)", () => {
  it("re-evaluates stored userId on code/refresh, refuses wrong tuple and missing configuration before returning any tokens", async () => {
    const { MemoryAccessTokenClaimsRepository } = await import("../../src/adapters/db/memory/memory-access-token-claims-repository");
    const { readOwnerPolicy } = await import("../../src/domain/tokens/owner-policy");
    const claims = new MemoryAccessTokenClaimsRepository();
    const {signer} = await createSigner();
    const client = await createClient({authMethod:"client_secret_basic",clientId:"test_owner_console",secret:"fixture-secret"});
    const ordinary = await createClient({authMethod:"client_secret_basic",clientId:"test_other",secret:"fixture-secret"});
    const issuer="https://idp.example.test/t/acme", requestUrl=issuer+"/token";
    const codes=new MemoryAuthorizationCodeRepository(), refresh=new MemoryRefreshTokenRepository();
    const bind=(subjects:string[], clientId=client.clientId)=>readOwnerPolicy({COMPANY_OWNER_POLICY:JSON.stringify({tenant:client.tenantId,client:clientId,subjects})});
    const app=(ownerPolicy: ReturnType<typeof bind>,users=tokenTestUsers)=>createApp({
      ownerPolicy, signer,tenantRepository,userRepository:users,auditRepository:new MemoryAuditRepository(),
      authorizationCodeRepository:codes,accessTokenClaimsRepository:claims,refreshTokenRepository:refresh,
      clientRepository:new MemoryClientRepository([client,ordinary]),adminBootstrapPasswordHash:"",adminWhitelist:[],managementApiToken:"",
      oidcHost:"idp.example.test",authDomain:"auth.example.test",totpRepository:new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository:new MemoryMfaPasskeyChallengeRepository(),totpEncryptionKey:new Uint8Array(32)
    });
    const grant=async (clientId:string,ownerPolicy:ReturnType<typeof bind>, resource?:string,users=tokenTestUsers)=>{
      const code=crypto.randomUUID();
      await seedAuthorizationCode({code,clientId,resource,codeRepository:codes,expiresAt:new Date(Date.now()+60_000).toISOString(),issuer});
      return exchangeCode({app:app(ownerPolicy,users),clientId,code,codeVerifier:"verifier-123456",redirectUri:"https://app.acme.test/callback",secret:"fixture-secret",useBasicAuth:true,requestUrl});
    };
    await claims.createMany(Object.entries({ns:"company",db:"main",ac:"owner",rl:'["Owner"]'}).map(([name,value])=>({
      id:"fixture-"+name,clientId:client.id,tenantId:client.tenantId,claimName:name,sourceType:"fixed",fixedValue:value,
      valueType:name==="rl"?"json":"string",userField:null,hookField:null,createdAt:new Date().toISOString(),updatedAt:new Date().toISOString()
    })));
    const allowed=bind(["user_123"]), denied=bind(["unrelated"]);
    for(const policy of [denied,bind([]),bind(["user_123"],"wrong"),readOwnerPolicy({}),readOwnerPolicy({COMPANY_OWNER_POLICY:"{"})]){
      const response=await grant(client.clientId,policy); expect(response.status).toBe(400);
      expect(await response.json()).toEqual({error:"invalid_grant"});
    }
    const otherAudience = await grant(client.clientId, allowed, "https://alternate.example.test");
    expect(await otherAudience.json()).toEqual({error:"invalid_grant"});
    const unavailable = new MemoryUserRepository({users:[]});
    unavailable.findUserById = async () => { throw new Error("unavailable"); };
    const unavailableGrant = await grant(client.clientId, allowed, undefined, unavailable);
    expect(await unavailableGrant.json()).toEqual({error:"invalid_grant"});
    const first=await grant(client.clientId,allowed); expect(first.status).toBe(200);
    const token=(await first.json() as {refresh_token:string}).refresh_token;
    const renew=(policy:ReturnType<typeof bind>)=>exchangeRefreshToken({app:app(policy),clientId:client.clientId,secret:"fixture-secret",refreshToken:token,useBasicAuth:true,requestUrl});
    const stale=await renew(denied); expect(stale.status).toBe(400);expect(await stale.json()).toEqual({error:"invalid_grant"});
    expect((await renew(allowed)).status).toBe(200);
    const unrelated=await grant(ordinary.clientId,denied);expect(unrelated.status).toBe(200);
    expect((await unrelated.json() as {refresh_token?:string}).refresh_token).toBeTruthy();
  });
});
