import { decodeJwt, exportJWK, generateKeyPair } from "jose";
import { describe, expect, it } from "vitest";

import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryRefreshTokenRepository } from "../../src/adapters/db/memory/memory-refresh-token-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { createApp } from "../../src/app/app";
import type { AuthorizationCode } from "../../src/domain/authorization/types";
import type { AccessTokenCustomClaim } from "../../src/domain/clients/access-token-claims-types";
import { resolveCustomClaims } from "../../src/domain/clients/resolve-custom-claims";
import type { ClaimHookConfig, ClaimHookFetcher } from "../../src/domain/clients/claim-hook-client";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import type { Client } from "../../src/domain/clients/types";
import type { User } from "../../src/domain/users/types";
import { sha256Base64Url } from "../../src/lib/hash";

const baseUser: User = {
  id: "user_1",
  tenantId: "tenant_1",
  email: "alice@example.com",
  emailVerified: true,
  username: "alice",
  displayName: "Alice Smith",
  status: "active",
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z"
};

const makeClaim = (
  overrides: Partial<AccessTokenCustomClaim>
): AccessTokenCustomClaim => ({
  id: "claim_1",
  clientId: "client_1",
  tenantId: "tenant_1",
  claimName: "custom",
  sourceType: "fixed",
  fixedValue: null,
  userField: null,
  hookField: null,
  createdAt: "2026-01-01T00:00:00Z",
  updatedAt: "2026-01-01T00:00:00Z",
  ...overrides
});

describe("resolveCustomClaims", () => {
  it("resolves fixed claims", async () => {
    const claims = [
      makeClaim({ claimName: "ns", sourceType: "fixed", fixedValue: "my_ns" })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ ns: "my_ns" });
  });

  it("resolves json fixed claims to their parsed value", async () => {
    const claims = [
      makeClaim({
        claimName: "rl",
        sourceType: "fixed",
        fixedValue: '["Editor"]',
        valueType: "json"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ rl: ["Editor"] });
  });

  it("keeps string fixed claims verbatim even when their text is JSON", async () => {
    const claims = [
      makeClaim({
        claimName: "ns",
        sourceType: "fixed",
        fixedValue: '["not_parsed"]',
        valueType: "string"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ ns: '["not_parsed"]' });
  });

  it("fails closed when a stored json fixed claim is malformed", async () => {
    const claims = [
      makeClaim({
        claimName: "rl",
        sourceType: "fixed",
        fixedValue: "[Editor",
        valueType: "json"
      })
    ];

    await expect(resolveCustomClaims(claims, baseUser)).rejects.toThrow();
  });

  it("resolves user_field id", async () => {
    const claims = [
      makeClaim({ claimName: "uid", sourceType: "user_field", userField: "id" })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ uid: "user_1" });
  });

  it("resolves user_field email", async () => {
    const claims = [
      makeClaim({
        claimName: "user_email",
        sourceType: "user_field",
        userField: "email"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ user_email: "alice@example.com" });
  });

  it("normalizes SurrealDB claim aliases", async () => {
    const claims = [
      makeClaim({
        id: "c1",
        claimName: "https://surrealdb.com/db",
        sourceType: "fixed",
        fixedValue: "ws_abc"
      }),
      makeClaim({
        id: "c2",
        claimName: "https://surrealdb.com/ac",
        sourceType: "fixed",
        fixedValue: "admin"
      }),
      makeClaim({
        id: "c3",
        claimName: "https://surrealdb.com/email",
        sourceType: "user_field",
        userField: "email"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({
      ac: "admin",
      db: "ws_abc",
      email: "alice@example.com"
    });
  });

  it("resolves user_field email_verified", async () => {
    const claims = [
      makeClaim({
        claimName: "ev",
        sourceType: "user_field",
        userField: "email_verified"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ ev: true });
  });

  it("resolves user_field username", async () => {
    const claims = [
      makeClaim({
        claimName: "uname",
        sourceType: "user_field",
        userField: "username"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ uname: "alice" });
  });

  it("resolves user_field display_name", async () => {
    const claims = [
      makeClaim({
        claimName: "name",
        sourceType: "user_field",
        userField: "display_name"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ name: "Alice Smith" });
  });

  it("omits user_field claim when value is null", async () => {
    const user = { ...baseUser, username: null };
    const claims = [
      makeClaim({
        claimName: "uname",
        sourceType: "user_field",
        userField: "username"
      })
    ];

    const result = await resolveCustomClaims(claims, user);

    expect(result).toEqual({});
  });

  it("resolves multiple claims", async () => {
    const claims = [
      makeClaim({
        id: "c1",
        claimName: "ns",
        sourceType: "fixed",
        fixedValue: "my_ns"
      }),
      makeClaim({
        id: "c2",
        claimName: "user_email",
        sourceType: "user_field",
        userField: "email"
      })
    ];

    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ ns: "my_ns", user_email: "alice@example.com" });
  });

  it("returns empty object when no claims", async () => {
    const result = await resolveCustomClaims([], baseUser);

    expect(result).toEqual({});
  });

  const hookConfig: ClaimHookConfig = {
    url: "https://hook.example.test/scope",
    authHeaderName: "authorization",
    authHeaderValue: "Bearer s3cret"
  };

  it("maps hook fields onto claims from a single hook response", async () => {
    const claims = [
      makeClaim({ id: "c1", claimName: "https://surrealdb.com/db", sourceType: "hook", hookField: "db" }),
      makeClaim({ id: "c2", claimName: "https://surrealdb.com/ac", sourceType: "hook", hookField: "ac" }),
      makeClaim({ id: "c3", claimName: "can_create_workspace", sourceType: "hook", hookField: "can_create_workspace" })
    ];
    const fetcher = async () => ({ db: "ws_abc", ac: "admin", can_create_workspace: true });

    const result = await resolveCustomClaims(claims, baseUser, { config: hookConfig, fetcher });

    expect(result).toEqual({
      db: "ws_abc",
      ac: "admin",
      can_create_workspace: true
    });
  });

  it("rejects malformed read-only decisions and never turns an empty role set into a grant", async () => {
    const claims = ["db", "ac"].map(field => makeClaim({ id: field, claimName: field, sourceType: "hook", hookField: field }));
    const deps = (flag: unknown) => ({ config: hookConfig, fetcher: async () => ({
      db: "ws_fixture", ac: "admin", workspace_read_only: flag,
    }) });
    await expect(resolveCustomClaims(claims, baseUser, deps("true"))).rejects.toThrow("read-only decision");
    await expect(resolveCustomClaims(claims, baseUser, deps(true), { RL: [] })).rejects.toThrow("role configuration");
    expect(await resolveCustomClaims(claims, baseUser, deps(true))).toEqual({ ac: "admin", db: "ws_fixture", RL: ["Viewer"] });
    expect(await resolveCustomClaims(claims, baseUser, deps(false))).toEqual({ ac: "admin", db: "ws_fixture" });
  });

  it("calls the hook at most once for multiple hook claims", async () => {
    let calls = 0;
    const fetcher = async () => {
      calls += 1;
      return { db: "ws_abc", ac: "admin" };
    };
    const claims = [
      makeClaim({ id: "c1", claimName: "db_claim", sourceType: "hook", hookField: "db" }),
      makeClaim({ id: "c2", claimName: "ac_claim", sourceType: "hook", hookField: "ac" })
    ];

    await resolveCustomClaims(claims, baseUser, { config: hookConfig, fetcher });

    expect(calls).toBe(1);
  });

  it("passes subject and email to the hook fetcher", async () => {
    let received: { subject: string; email: string | null } | null = null;
    const fetcher = async (_config: ClaimHookConfig, ctx: { subject: string; email: string | null }) => {
      received = ctx;
      return { db: "ws_abc" };
    };
    const claims = [makeClaim({ claimName: "db_claim", sourceType: "hook", hookField: "db" })];

    await resolveCustomClaims(claims, baseUser, { config: hookConfig, fetcher });

    expect(received).toEqual({ subject: "user_1", email: "alice@example.com" });
  });

  it("omits a hook claim when its field is missing from the response", async () => {
    const fetcher = async () => ({ db: "ws_abc" });
    const claims = [
      makeClaim({ id: "c1", claimName: "db_claim", sourceType: "hook", hookField: "db" }),
      makeClaim({ id: "c2", claimName: "missing_claim", sourceType: "hook", hookField: "not_there" })
    ];

    const result = await resolveCustomClaims(claims, baseUser, { config: hookConfig, fetcher });

    expect(result).toEqual({ db_claim: "ws_abc" });
  });

  it("omits hook claims and does not call the hook when hookDeps is absent", async () => {
    let calls = 0;
    const fetcher = async () => {
      calls += 1;
      return { db: "ws_abc" };
    };
    const claims = [
      makeClaim({ id: "c1", claimName: "ns", sourceType: "fixed", fixedValue: "my_ns" }),
      makeClaim({ id: "c2", claimName: "db_claim", sourceType: "hook", hookField: "db" })
    ];

    // hookDeps omitted entirely; fetcher above is never wired in
    const result = await resolveCustomClaims(claims, baseUser);

    expect(result).toEqual({ ns: "my_ns" });
    expect(calls).toBe(0);
  });
});

const tenantRepository = new MemoryTenantRepository([
  {
    id: "tenant_1",
    slug: "tenant-1",
    displayName: "Tenant 1",
    status: "active",
    issuers: [
      {
        id: "issuer_tenant_1",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/tenant-1",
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
      id: "key_tenant_1",
      tenantId: "tenant_1",
      kid: "kid-tenant-1",
      alg: "RS256",
      kty: "RSA",
      status: "active",
      publicJwk: {
        ...publicJwk,
        alg: "RS256",
        kid: "kid-tenant-1",
        use: "sig"
      }
    },
    privateJwk: {
      ...privateJwk,
      alg: "RS256",
      kid: "kid-tenant-1"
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
  accessTokenAudience,
  clientId,
  internalId = `record_${clientId}`,
  claimHookUrl = null,
  claimHookAuthHeaderName = null,
  claimHookAuthHeaderValue = null,
  tokenEndpointAuthMethod = "none"
}: {
  accessTokenAudience: string | null;
  clientId: string;
  internalId?: string;
  claimHookUrl?: string | null;
  claimHookAuthHeaderName?: string | null;
  claimHookAuthHeaderValue?: string | null;
  tokenEndpointAuthMethod?: Client["tokenEndpointAuthMethod"];
}): Promise<Client> => ({
  id: internalId,
  tenantId: "tenant_1",
  clientId,
  clientName: clientId,
  applicationType: "web",
  grantTypes: ["authorization_code"],
  redirectUris: ["https://app.example.com/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod,
  clientSecretHash: null,
  trustLevel: "first_party_trusted",
  consentPolicy: "skip",
  clientProfile: "spa",
  accessTokenAudience,
  claimHookUrl,
  claimHookAuthHeaderName,
  claimHookAuthHeaderValue
});

const seedAuthorizationCode = async ({
  clientId,
  code,
  codeRepository,
  userId
}: {
  clientId: string;
  code: string;
  codeRepository: MemoryAuthorizationCodeRepository;
  userId: string;
}) => {
  const authorizationCode: AuthorizationCode = {
    id: `authorization_code_${code}`,
    tenantId: "tenant_1",
    issuer: "https://idp.example.test/t/tenant-1",
    clientId,
    userId,
    redirectUri: "https://app.example.com/callback",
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
  code
}: {
  app: ReturnType<typeof createApp>;
  clientId: string;
  code: string;
}) => {
  const body = new URLSearchParams({
    client_id: clientId,
    code,
    code_verifier: "verifier-123456",
    grant_type: "authorization_code",
    redirect_uri: "https://app.example.com/callback"
  });

  return app.request("https://idp.example.test/t/tenant-1/token", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded"
    },
    body: body.toString()
  });
};

const createTokenTestApp = async ({
  client,
  claimHookFetcher,
  claims = [],
  user = baseUser
}: {
  client: Client;
  claimHookFetcher?: ClaimHookFetcher;
  claims?: AccessTokenCustomClaim[];
  user?: User;
}) => {
  const { signer } = await createSigner();
  const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
  const accessTokenClaimsRepository = new MemoryAccessTokenClaimsRepository();

  if (claims.length > 0) {
    await accessTokenClaimsRepository.createMany(claims);
  }

  return {
    app: createApp({
      accessTokenClaimsRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository,
      refreshTokenRepository: new MemoryRefreshTokenRepository(),
      clientRepository: new MemoryClientRepository([client]),
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      signer,
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0),
      userRepository: new MemoryUserRepository({ users: [user] }),
      claimHookFetcher
    }),
    authorizationCodeRepository
  };
};

describe("Token endpoint with custom claims", () => {
  it("keeps the business administrator and lifetime; trusted read-only mode is reapplied on login and refresh", async () => {
    const client = await createClient({ clientId: "workspace_viewer_fixture", accessTokenAudience: "https://app.example.test",
      claimHookUrl: "https://fixture.example.test/default-scope" });
    let readOnly = false;
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client, claims: [
        ...["db", "ac"].map(field => makeClaim({ id: field, clientId: client.id, claimName: field, sourceType: "hook", hookField: field })),
        makeClaim({ id: "role", clientId: client.id, claimName: "RL", sourceType: "fixed", fixedValue: '["Owner"]', valueType: "json" }),
      ],
      claimHookFetcher: async () => ({ db: "ws_fixture", ac: "admin", ...(readOnly ? { workspace_read_only: true } : {}) }),
    });
    const login = async (code: string) => {
      await seedAuthorizationCode({ clientId: client.clientId, code, codeRepository: authorizationCodeRepository, userId: baseUser.id });
      const res = await exchangeCode({ app, clientId: client.clientId, code });
      expect(res.status).toBe(200);
      return await res.json() as { access_token: string; id_token: string; refresh_token: string };
    };
    const refresh = async (token: string) => {
      const res = await app.request("https://idp.example.test/t/tenant-1/token", {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: client.clientId, grant_type: "refresh_token", refresh_token: token }),
      });
      expect(res.status).toBe(200);
      return await res.json() as { access_token: string; refresh_token: string };
    };
    const ordinary = decodeJwt((await login("baseline")).access_token);
    expect(ordinary).toMatchObject({ ac: "admin", db: "ws_fixture", RL: ["Owner"] });
    readOnly = true;
    const restricted = await login("viewing");
    const assertTicket = (value: string, role: string) => {
      const jwt = decodeJwt(value);
      expect(Object.keys(jwt).sort()).toEqual(Object.keys(ordinary).sort());
      expect(jwt).toMatchObject({ sub: ordinary.sub, aud: ordinary.aud, iss: ordinary.iss, db: ordinary.db,
        ac: "admin", scope: ordinary.scope, client_id: ordinary.client_id, RL: [role] });
      expect(jwt.exp! - jwt.iat!).toBe(ordinary.exp! - ordinary.iat!);
    };
    expect(decodeJwt(restricted.id_token)).not.toHaveProperty("RL");
    assertTicket(restricted.access_token, "Viewer");
    const renewed = await refresh(restricted.refresh_token);
    assertTicket(renewed.access_token, "Viewer");
    readOnly = false;
    assertTicket((await refresh(renewed.refresh_token)).access_token, "Owner");
  });

  it("includes configured audience in access token", async () => {
    const client = await createClient({
      clientId: "spa_client_aud",
      accessTokenAudience: "https://api.example.com"
    });
    const { app, authorizationCodeRepository } = await createTokenTestApp({ client });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-audience",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-audience"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
    };
    const accessToken = decodeJwt(body.access_token);

    expect(accessToken.aud).toBe("https://api.example.com");
    expect(accessToken.client_id).toBe(client.clientId);
  });

  it("includes fixed custom claims in access token", async () => {
    const client = await createClient({
      clientId: "spa_client_fixed",
      accessTokenAudience: "https://api.example.com"
    });
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client,
      claims: [
        makeClaim({
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "ns",
          sourceType: "fixed",
          fixedValue: "my_namespace"
        })
      ]
    });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-fixed-claim",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-fixed-claim"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
    };
    const accessToken = decodeJwt(body.access_token);

    expect(accessToken.ns).toBe("my_namespace");
  });

  it("includes json fixed claims as arrays and keeps string claims as strings", async () => {
    const client = await createClient({
      clientId: "spa_client_json_claim",
      accessTokenAudience: "https://api.example.com"
    });
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client,
      claims: [
        makeClaim({
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "rl",
          sourceType: "fixed",
          fixedValue: '["Editor"]',
          valueType: "json"
        }),
        makeClaim({
          id: "claim_2",
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "ns",
          sourceType: "fixed",
          fixedValue: "company"
        })
      ]
    });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-json-claim",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-json-claim"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
    };
    const accessToken = decodeJwt(body.access_token);

    expect(accessToken.rl).toEqual(["Editor"]);
    expect(accessToken.ns).toBe("company");
  });

  it("includes user-field mapped claims in access token", async () => {
    const client = await createClient({
      clientId: "spa_client_user_fields",
      accessTokenAudience: "https://api.example.com"
    });
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client,
      claims: [
        makeClaim({
          id: "claim_email",
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "user_email",
          sourceType: "user_field",
          userField: "email"
        }),
        makeClaim({
          id: "claim_email_verified",
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "email_verified_flag",
          sourceType: "user_field",
          userField: "email_verified"
        }),
        makeClaim({
          id: "claim_surreal_email",
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "https://surrealdb.com/email",
          sourceType: "user_field",
          userField: "email"
        })
      ]
    });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-user-claims",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-user-claims"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
    };
    const accessToken = decodeJwt(body.access_token);

    expect(accessToken.user_email).toBe(baseUser.email);
    expect(accessToken.email_verified_flag).toBe(true);
    expect(accessToken.email).toBe(baseUser.email);
    expect(accessToken["https://surrealdb.com/email"]).toBeUndefined();
  });

  it("resolves hook claims with the current client's hook config", async () => {
    const client = await createClient({
      clientId: "spa_client_hook",
      accessTokenAudience: "https://api.example.com",
      claimHookUrl: "https://app.example.test/api/idp/claims",
      claimHookAuthHeaderName: "x-idp-secret",
      claimHookAuthHeaderValue: "tenant-secret"
    });
    let receivedConfig: ClaimHookConfig | null = null;
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client,
      claimHookFetcher: async (config) => {
        receivedConfig = config;
        return { db: "workspace_1" };
      },
      claims: [
        makeClaim({
          id: "claim_hook_db",
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "db_claim",
          sourceType: "hook",
          hookField: "db"
        })
      ]
    });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-hook-claim",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-hook-claim"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
    };
    const accessToken = decodeJwt(body.access_token);

    expect(accessToken.db_claim).toBe("workspace_1");
    expect(receivedConfig).toEqual({
      url: "https://app.example.test/api/idp/claims",
      authHeaderName: "x-idp-secret",
      authHeaderValue: "tenant-secret"
    });
  });

  it("does NOT include custom claims in ID token", async () => {
    const client = await createClient({
      clientId: "spa_client_id_token",
      accessTokenAudience: "https://api.example.com"
    });
    const { app, authorizationCodeRepository } = await createTokenTestApp({
      client,
      claims: [
        makeClaim({
          clientId: client.id,
          tenantId: client.tenantId,
          claimName: "user_email",
          sourceType: "user_field",
          userField: "email"
        })
      ]
    });

    await seedAuthorizationCode({
      clientId: client.clientId,
      code: "code-id-token",
      codeRepository: authorizationCodeRepository,
      userId: baseUser.id
    });

    const response = await exchangeCode({
      app,
      clientId: client.clientId,
      code: "code-id-token"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      access_token: string;
      id_token: string;
    };
    const accessToken = decodeJwt(body.access_token);
    const idToken = decodeJwt(body.id_token);

    expect(accessToken.user_email).toBe(baseUser.email);
    expect(idToken.user_email).toBeUndefined();
  });
});
