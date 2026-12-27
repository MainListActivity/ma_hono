import { describe, expect, it } from "vitest";
import { getCookie } from "hono/cookie";
import { authenticateBrowserSession, browserSessionCookieName } from "../../src/domain/authentication/session-service";
import { BrowserSessionUnavailable } from "../../src/domain/authentication/repository";
import { provisionUser } from "../../src/domain/users/provision-user";
import { activateUser } from "../../src/domain/users/activate-user";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import type { AuthenticationLoginChallengeRepository } from "../../src/domain/authentication/login-challenge-repository";
import type { LoginChallengeRepository } from "../../src/domain/authorization/repository";
import type { LoginChallenge } from "../../src/domain/authorization/types";
import type { Client } from "../../src/domain/clients/types";
import { hashPassword } from "../../src/domain/users/passwords";
import { sha256Base64Url } from "../../src/lib/hash";

class TestLoginChallengeRepository
  implements LoginChallengeRepository, AuthenticationLoginChallengeRepository
{
  private readonly challenges: LoginChallenge[];
  private readonly staleReads: boolean;

  constructor(
    initialChallenges: LoginChallenge[] = [],
    options: {
      staleReads?: boolean;
    } = {}
  ) {
    this.challenges = [...initialChallenges];
    this.staleReads = options.staleReads ?? false;
  }

  async create(challenge: LoginChallenge): Promise<void> {
    this.challenges.push(challenge);
  }

  async consume(challengeId: string, consumedAt: string): Promise<boolean> {
    const challenge = this.challenges.find(
      (candidate) => candidate.id === challengeId && candidate.consumedAt === null
    );

    if (challenge !== undefined) {
      challenge.consumedAt = consumedAt;
      return true;
    }

    return false;
  }

  async findByTokenHash(tokenHash: string): Promise<LoginChallenge | null> {
    return (
      this.challenges.find(
        (challenge) =>
          challenge.tokenHash === tokenHash &&
          (this.staleReads || challenge.consumedAt === null)
      ) ?? null
    );
  }

  listChallenges() {
    return [...this.challenges];
  }

  async setMfaState(challengeId: string, authenticatedUserId: string, mfaState: LoginChallenge["mfaState"]): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) { c.authenticatedUserId = authenticatedUserId; c.mfaState = mfaState; }
  }

  async incrementMfaAttemptCount(challengeId: string): Promise<number> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (!c) return 0;
    c.mfaAttemptCount = (c.mfaAttemptCount ?? 0) + 1;
    return c.mfaAttemptCount;
  }

  async incrementEnrollmentAttemptCount(challengeId: string): Promise<number> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (!c) return 0;
    c.enrollmentAttemptCount = (c.enrollmentAttemptCount ?? 0) + 1;
    return c.enrollmentAttemptCount;
  }

  async satisfyMfa(challengeId: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) c.mfaState = "satisfied";
  }

  async setTotpEnrollmentSecret(challengeId: string, secretEncrypted: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) c.totpEnrollmentSecretEncrypted = secretEncrypted;
  }

  async completeEnrollment(challengeId: string): Promise<void> {
    const c = this.challenges.find(c => c.id === challengeId);
    if (c) { c.mfaState = "satisfied"; c.totpEnrollmentSecretEncrypted = null; }
  }
}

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
    id: "client_record_acme_consent_required",
    tenantId: "tenant_acme",
    clientId: "client_acme_consent_required",
    clientName: "Acme Consent Required",
    applicationType: "web",
    grantTypes: ["authorization_code"],
    redirectUris: ["https://app.acme.test/consent"],
    responseTypes: ["code"],
    tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: "hashed-secret",
    trustLevel: "first_party_trusted",
    consentPolicy: "require",
    clientProfile: "web",
    accessTokenAudience: null
  }
];

const buildChallenge = async ({
  consumedAt = null,
  tenantId = "tenant_acme",
  token
}: {
  consumedAt?: string | null;
  tenantId?: string;
  token: string;
}): Promise<LoginChallenge> => ({
  id: `challenge_${token}`,
  tenantId,
  issuer: `https://idp.example.test/t/${tenantId === "tenant_acme" ? "acme" : "disabled"}`,
  clientId: "client_acme_first_party",
  redirectUri: "https://app.acme.test/callback",
  scope: "openid profile",
  state: "opaque-state",
  codeChallenge: "pkce-challenge",
  codeChallengeMethod: "S256",
  nonce: "nonce_123",
  tokenHash: await sha256Base64Url(token),
  expiresAt: new Date(Date.now() + 5 * 60 * 1000).toISOString(),
  consumedAt,
  authenticatedUserId: null,
  mfaState: "none" as const,
  mfaAttemptCount: 0,
  enrollmentAttemptCount: 0,
  totpEnrollmentSecretEncrypted: null,
  createdAt: new Date().toISOString()
});

describe("password login", () => {
  it("valid username/password login consumes the login challenge and redirects back with code", async () => {
    const loginChallengeToken = "challenge-valid-password";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const sessionRepository = new MemoryUserSessionRepository();
    const auditRepository = new MemoryAuditRepository();
    const userRepository = new MemoryUserRepository({
      policies: [
        {
          tenantId: "tenant_acme",
          password: { enabled: true },
          emailMagicLink: { enabled: true },
          passkey: { enabled: true }
        }
      ],
      users: [
        {
          id: "user_123",
          tenantId: "tenant_acme",
          email: "user@acme.test",
          emailVerified: true,
          username: "alice",
          displayName: "Alice",
          status: "active",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ],
      passwordCredentials: [
        {
          id: "credential_123",
          tenantId: "tenant_acme",
          userId: "user_123",
          passwordHash: await hashPassword("correct-horse-battery-staple"),
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ]
    });
    const app = createApp({
      auditRepository,
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "correct-horse-battery-staple"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { redirect_uri: string };
    const location = new URL(body.redirect_uri);

    expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
    expect(location.searchParams.get("state")).toBe("opaque-state");
    expect(location.searchParams.get("code")).toEqual(expect.any(String));
    expect(response.headers.get("set-cookie")).toMatch(/^user_session=/);
    expect(
      loginChallengeRepository.listChallenges().find((challenge) => challenge.id === `challenge_${loginChallengeToken}`)
        ?.consumedAt
    ).not.toBeNull();
    expect(sessionRepository.listSessions()).toHaveLength(1);
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]).toMatchObject({
      tenantId: "tenant_acme",
      clientId: "client_acme_first_party",
      userId: "user_123",
      redirectUri: "https://app.acme.test/callback",
      codeChallenge: "pkce-challenge",
      codeChallengeMethod: "S256"
    });
    expect(auditRepository.listEvents().map((event) => event.eventType)).toContain(
      "user.password_login.succeeded"
    );
  });

  it("invalid password returns a login failure without leaking tenant state", async () => {
    const loginChallengeToken = "challenge-invalid-password";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const auditRepository = new MemoryAuditRepository();
    const userRepository = new MemoryUserRepository({
      policies: [
        {
          tenantId: "tenant_acme",
          password: { enabled: true },
          emailMagicLink: { enabled: true },
          passkey: { enabled: true }
        }
      ],
      users: [
        {
          id: "user_123",
          tenantId: "tenant_acme",
          email: "user@acme.test",
          emailVerified: true,
          username: "alice",
          displayName: "Alice",
          status: "active",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ],
      passwordCredentials: [
        {
          id: "credential_123",
          tenantId: "tenant_acme",
          userId: "user_123",
          passwordHash: await hashPassword("correct-password"),
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ]
    });
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "wrong-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({
      error: "invalid_credentials"
    });
    expect(auditRepository.listEvents().map((event) => event.eventType)).toContain(
      "user.password_login.failed"
    );
  });

  it("consent-required client does not receive a code after password login resume", async () => {
    const loginChallengeToken = "challenge-consent-required";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      {
        ...(await buildChallenge({ token: loginChallengeToken })),
        clientId: "client_acme_consent_required",
        redirectUri: "https://app.acme.test/consent"
      }
    ]);
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const sessionRepository = new MemoryUserSessionRepository();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: true },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_123",
            tenantId: "tenant_acme",
            email: "user@acme.test",
            emailVerified: true,
            username: "alice",
            displayName: "Alice",
            status: "active",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ],
        passwordCredentials: [
          {
            id: "credential_123",
            tenantId: "tenant_acme",
            userId: "user_123",
            passwordHash: await hashPassword("correct-password"),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "correct-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { redirect_uri: string };
    const location = new URL(body.redirect_uri);

    expect(location.origin + location.pathname).toBe("https://app.acme.test/consent");
    expect(location.searchParams.get("error")).toBe("consent_required");
    expect(location.searchParams.get("code")).toBeNull();
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(0);
    expect(sessionRepository.listSessions()).toHaveLength(1);
  });

  it("rejects second submit when challenge consume claim is lost", async () => {
    const loginChallengeToken = "challenge-racy-double-submit";
    const loginChallengeRepository = new TestLoginChallengeRepository(
      [await buildChallenge({ token: loginChallengeToken })],
      {
        staleReads: true
      }
    );
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const sessionRepository = new MemoryUserSessionRepository();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: true },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_123",
            tenantId: "tenant_acme",
            email: "user@acme.test",
            emailVerified: true,
            username: "alice",
            displayName: "Alice",
            status: "active",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ],
        passwordCredentials: [
          {
            id: "credential_123",
            tenantId: "tenant_acme",
            userId: "user_123",
            passwordHash: await hashPassword("correct-password"),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const firstResponse = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "correct-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });
    expect(firstResponse.status).toBe(200);

    const secondResponse = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "correct-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(secondResponse.status).toBe(400);
    expect(await secondResponse.json()).toEqual({
      error: "invalid_request"
    });
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
    expect(sessionRepository.listSessions()).toHaveLength(1);
  });

  it("rejects mixed-issuer challenge redemption", async () => {
    const loginChallengeToken = "challenge-wrong-issuer";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      {
        ...(await buildChallenge({ token: loginChallengeToken })),
        issuer: "https://login.acme.test"
      }
    ]);
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: true },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_123",
            tenantId: "tenant_acme",
            email: "user@acme.test",
            emailVerified: true,
            username: "alice",
            displayName: "Alice",
            status: "active",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ],
        passwordCredentials: [
          {
            id: "credential_123",
            tenantId: "tenant_acme",
            userId: "user_123",
            passwordHash: await hashPassword("correct-password"),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "correct-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({
      error: "invalid_request"
    });
  });

  it("disabled tenant or disabled user is rejected", async () => {
    const disabledUserChallengeToken = "challenge-disabled-user";
    const disabledUserChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: disabledUserChallengeToken })
    ]);
    const appWithDisabledUser = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: disabledUserChallengeRepository,
      loginChallengeRepository: disabledUserChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: true },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_disabled",
            tenantId: "tenant_acme",
            email: "disabled@acme.test",
            emailVerified: true,
            username: "disabled-user",
            displayName: "Disabled User",
            status: "disabled",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ],
        passwordCredentials: [
          {
            id: "credential_disabled",
            tenantId: "tenant_acme",
            userId: "user_disabled",
            passwordHash: await hashPassword("password"),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const disabledUserResponse = await appWithDisabledUser.request(
      "https://idp.example.test/login/acme/password",
      {
        body: new URLSearchParams({
          login_challenge: disabledUserChallengeToken,
          username: "disabled-user",
          password: "password"
        }),
        headers: {
          "content-type": "application/x-www-form-urlencoded"
        },
        method: "POST"
      }
    );

    expect(disabledUserResponse.status).toBe(401);
    expect(await disabledUserResponse.json()).toEqual({
      error: "invalid_credentials"
    });

    const appWithDisabledTenant = createApp({
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: new TestLoginChallengeRepository(),
      loginChallengeRepository: new TestLoginChallengeRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository()
    });

    const disabledTenantResponse = await appWithDisabledTenant.request(
      "https://idp.example.test/t/disabled/login/password",
      {
        body: new URLSearchParams({
          login_challenge: "challenge-disabled-tenant",
          username: "alice",
          password: "password"
        }),
        headers: {
          "content-type": "application/x-www-form-urlencoded"
        },
        method: "POST"
      }
    );

    expect(disabledTenantResponse.status).toBe(404);
  });

  it("tenant password policy disables the flow when configured off", async () => {
    const loginChallengeToken = "challenge-policy-disabled";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: false },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ]
      })
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "alice",
        password: "password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({
      error: "password_login_disabled"
    });
  });

  it("login success and failure emit audit events", async () => {
    const successChallengeToken = "challenge-audit-success";
    const failureChallengeToken = "challenge-audit-failure";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: successChallengeToken }),
      await buildChallenge({ token: failureChallengeToken })
    ]);
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: new MemoryUserRepository({
        policies: [
          {
            tenantId: "tenant_acme",
            password: { enabled: true },
            emailMagicLink: { enabled: true },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_123",
            tenantId: "tenant_acme",
            email: "user@acme.test",
            emailVerified: true,
            username: "alice",
            displayName: "Alice",
            status: "active",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ],
        passwordCredentials: [
          {
            id: "credential_123",
            tenantId: "tenant_acme",
            userId: "user_123",
            passwordHash: await hashPassword("correct-password"),
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const successResponse = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: successChallengeToken,
        username: "alice",
        password: "correct-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });
    expect(successResponse.status).toBe(200);

    const failureResponse = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: failureChallengeToken,
        username: "alice",
        password: "wrong-password"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });
    expect(failureResponse.status).toBe(401);

    const eventTypes = auditRepository.listEvents().map((event) => event.eventType);

    expect(eventTypes).toContain("user.password_login.succeeded");
    expect(eventTypes).toContain("user.password_login.failed");
  });

  it("resolves an email identifier for invited users who never chose a username", async () => {
    const loginChallengeToken = "challenge-email-identifier";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const sessionRepository = new MemoryUserSessionRepository();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const userRepository = new MemoryUserRepository({
      policies: [
        {
          tenantId: "tenant_acme",
          password: { enabled: true },
          emailMagicLink: { enabled: true },
          passkey: { enabled: true }
        }
      ],
      users: [
        {
          id: "user_invited",
          tenantId: "tenant_acme",
          email: "invitee@acme.test",
          emailVerified: true,
          username: null,
          displayName: "Invited User",
          status: "active",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ],
      passwordCredentials: [
        {
          id: "credential_invited",
          tenantId: "tenant_acme",
          userId: "user_invited",
          passwordHash: await hashPassword("invitee-password-123"),
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ]
    });
    const app = createApp({
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository
    });

    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "invitee@acme.test",
        password: "invitee-password-123"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(200);
    const body = (await response.json()) as { redirect_uri: string };
    expect(new URL(body.redirect_uri).origin + new URL(body.redirect_uri).pathname).toBe(
      "https://app.acme.test/callback"
    );
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]).toMatchObject({
      userId: "user_invited"
    });
  });

  it("keeps username resolution authoritative when both username and email could match", async () => {
    const loginChallengeToken = "challenge-identifier-precedence";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const userRepository = new MemoryUserRepository({
      policies: [
        {
          tenantId: "tenant_acme",
          password: { enabled: true },
          emailMagicLink: { enabled: true },
          passkey: { enabled: true }
        }
      ],
      users: [
        {
          id: "user_named",
          tenantId: "tenant_acme",
          email: "named@acme.test",
          emailVerified: true,
          username: "someone@other.test",
          displayName: "Named",
          status: "active",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        },
        {
          id: "user_owner_of_email",
          tenantId: "tenant_acme",
          email: "someone@other.test",
          emailVerified: true,
          username: "otheruser",
          displayName: "Other",
          status: "active",
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ],
      passwordCredentials: [
        {
          id: "credential_named",
          tenantId: "tenant_acme",
          userId: "user_named",
          passwordHash: await hashPassword("named-password-123"),
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        },
        {
          id: "credential_email_owner",
          tenantId: "tenant_acme",
          userId: "user_owner_of_email",
          passwordHash: await hashPassword("emailowner-password-123"),
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString()
        }
      ]
    });
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createApp({
      authorizationCodeRepository,
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository
    });

    // username "someone@other.test" 命中 user_named——标识符先按 username 精确解析，
    // 邮箱兜底只在 username 未命中时启用，不会抢占既有 username 归属。
    const response = await app.request("https://idp.example.test/login/acme/password", {
      body: new URLSearchParams({
        login_challenge: loginChallengeToken,
        username: "someone@other.test",
        password: "named-password-123"
      }),
      headers: {
        "content-type": "application/x-www-form-urlencoded"
      },
      method: "POST"
    });

    expect(response.status).toBe(200);
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]).toMatchObject({
      userId: "user_named"
    });
  });
});

describe("normal browser-session replacement", () => {
  it("keeps the unrelated browser and the newly signed-in account", async () => {
    const now = new Date().toISOString();
    const exampleUsers = ["example-a", "example-b"].map(username => ({
      id: username, tenantId: "tenant_acme", email: username + "@example.invalid",
      emailVerified: true, username, displayName: username, status: "active" as const,
      createdAt: now, updatedAt: now,
    }));
    const examplePasswords = exampleUsers.map(() => "Example fixture only " + crypto.randomUUID());
    const sessionRepository = new MemoryUserSessionRepository();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const loginChallengeRepository = new TestLoginChallengeRepository(
      await Promise.all(["example-other", "example-first", "example-next"].map(token => buildChallenge({ token })))
    );
    const userRepository = new MemoryUserRepository({
      policies: [{ tenantId: "tenant_acme", password: { enabled: true },
        emailMagicLink: { enabled: true }, passkey: { enabled: true } }],
      users: exampleUsers,
      passwordCredentials: await Promise.all(exampleUsers.map(async (user, i) => ({
        id: "example-credential-" + i, tenantId: user.tenantId, userId: user.id,
        passwordHash: await hashPassword(examplePasswords[i]), createdAt: now, updatedAt: now,
      }))),
    });
    const app = createApp({
      authorizationCodeRepository, browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository, loginChallengeRepository,
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test", tenantRepository,
      totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32), userRepository,
    });

    // The isolated browser transport accepts the normal Set-Cookie response
    // and sends only its current cookie on the next ordinary sign-in. No
    // cookie value is returned to the test or retained after replacement.
    function browser() {
      let currentCookie: string | undefined;
      return async (index: number, challenge: string) => {
        const response = await app.request("https://idp.example.test/login/acme/password", {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded",
            ...(currentCookie ? { cookie: currentCookie } : {}) },
          body: new URLSearchParams({
            login_challenge: challenge, username: exampleUsers[index].username,
            password: examplePasswords[index],
          }),
        });
        expect(response.status).toBe(200);
        const cookie = response.headers.get("set-cookie");
        expect(Boolean(cookie)).toBe(true);
        currentCookie = cookie?.split(";", 1)[0];
      };
    }
    const otherBrowser = browser();
    const currentBrowser = browser();
    await otherBrowser(0, "example-other");
    const other = sessionRepository.listSessions().map(({ id, userId }) => ({ id, userId }));
    expect(other).toHaveLength(1);
    await currentBrowser(0, "example-first");
    expect(sessionRepository.listSessions()).toHaveLength(2);
    await currentBrowser(1, "example-next");
    const summaries = sessionRepository.listSessions().map(({ id, userId }) => ({ id, userId }));
    // Report only counts and boolean metadata, never old credentials.
    expect(summaries.some(row => row.id === other[0].id)).toBe(true);
    expect(summaries.filter(row => row.userId === "example-a").length).toBe(1);
    expect(summaries.filter(row => row.userId === "example-b").length).toBe(1);
    expect(summaries.length).toBe(2);
  });
});

describe("normal client sign-in and sign-out contracts", () => {
  it.each(["native", "operations", "owner"] as const)("preserves the registered %s client's normal lifecycle", async profile => {
    const userRepository = new MemoryUserRepository({
      policies: [{ tenantId: "tenant_acme", password: { enabled: true },
        emailMagicLink: { enabled: true }, passkey: { enabled: true } }],
    });
    const provision = (label: string) => provisionUser({
      tenantId: "tenant_acme", email: label + "@example.invalid", username: label,
      displayName: "Example account", userRepository
    });
    const first = await provision("example-first");
    const next = await provision("example-next");
    const password = "Example fixture only " + crypto.randomUUID();
    const activate = async (entry: typeof first) => {
      const result = await activateUser({
        email: entry.user.email, invitationToken: entry.invitationToken, password, userRepository
      });
      expect(result.ok).toBe(true);
    };
    await activate(first);

    const callback = profile === "native" ? "http://127.0.0.1:43123/callback"
      : "https://" + profile + ".example.invalid/auth/callback";
    const client: Client = {
      ...clients[0], id: "example-client-record", clientId: "example-client",
      clientName: "Example client", applicationType: profile === "native" ? "native" : "web",
      clientProfile: profile === "native" ? "native" : "web", redirectUris: [callback],
      tokenEndpointAuthMethod: "none", clientSecretHash: null,
    };
    const sessions = new MemoryUserSessionRepository();
    const authorizationCodes = new MemoryAuthorizationCodeRepository();
    const challengeRepository = new TestLoginChallengeRepository();
    const origin = "https://auth.example.test";
    let unavailable = false;
    const app = createApp({
      browserSessionRepository: sessions, authorizationCodeRepository: authorizationCodes,
      clientRepository: new MemoryClientRepository([client]), loginChallengeLookupRepository: challengeRepository,
      loginChallengeRepository: challengeRepository, userRepository, tenantRepository,
      ownerPolicy: profile === "owner"
        ? { tenant: "tenant_acme", client: client.clientId, subjects: new Set([first.user.id, next.user.id]) }
        : undefined,
      authorizeSessionResolver: async context => {
        if (unavailable) throw new BrowserSessionUnavailable();
        const session = await authenticateBrowserSession({
          sessionRepository: sessions, sessionToken: getCookie(context, browserSessionCookieName) ?? ""
        });
        return session ? { tenantId: session.tenantId, userId: session.userId } : null;
      },
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32),
    });

    // The normal synthetic browser transport keeps only the current cookie.
    // No previous cookie or authorization code is returned to assertions.
    function browser() {
      let current: string | undefined;
      async function request(path: string, init: RequestInit = {}) {
        const headers = new Headers(init.headers);
        if (current) headers.set("cookie", current);
        const response = await app.request(origin + path, { ...init, headers });
        const cookie = response.headers.get("set-cookie");
        if (cookie) current = cookie.includes("Max-Age=0") ? undefined : cookie.split(";", 1)[0];
        return response;
      }
      const auth = (prompt?: string) => request("/t/acme/authorize?" + new URLSearchParams({
        client_id: client.clientId, redirect_uri: callback, response_type: "code",
        scope: "openid", code_challenge: "a".repeat(43), code_challenge_method: "S256",
        ...(prompt ? { prompt } : {})
      }));
      async function begin() {
        const response = await auth("login");
        expect(response.status).toBe(302);
        const target = new URL(response.headers.get("location")!);
        expect(target.origin + target.pathname).toBe(origin + "/login/acme");
        return target.searchParams.get("login_challenge")!;
      }
      const finish = (challenge: string, entry: typeof first) => request("/login/acme/password", {
        method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ login_challenge: challenge, username: entry.user.username!, password }),
      });
      async function signIn(entry: typeof first) {
        const response = await finish(await begin(), entry);
        expect(response.status).toBe(200);
        const target = new URL((await response.json() as { redirect_uri: string }).redirect_uri);
        expect(target.origin + target.pathname).toBe(callback);
        expect(target.searchParams.has("code")).toBe(true);
      }
      async function confirm(entry: typeof first, prompt?: string) {
        const response = await auth(prompt);
        expect(response.status).toBe(302);
        const target = new URL(response.headers.get("location")!);
        expect(target.origin + target.pathname).toBe(callback);
        expect(target.searchParams.has("code")).toBe(true);
        expect(authorizationCodes.listAuthorizationCodes().at(-1)?.userId === entry.user.id).toBe(true);
      }
      const signOut = () => request("/t/acme/logout", { method: "POST",
        headers: { origin: profile === "native" ? origin : new URL(callback).origin } });
      return { request, auth, begin, finish, signIn, confirm, signOut };
    }

    const other = browser(), current = browser();
    await other.signIn(first);
    await current.signIn(first);
    expect(sessions.listSessions().length).toBe(2);
    await activate(next);
    expect(sessions.listSessions().length).toBe(2);

    // Two concurrently initiated normal sign-ins from this one browser.
    // Only the winning lifecycle operation may report success.
    const challenges = await Promise.all([current.begin(), current.begin()]);
    const results = await Promise.all(challenges.map(challenge => current.finish(challenge, next)));
    expect(results.map(response => response.status).sort()).toEqual([200, 503]);
    const retry = results.find(response => response.status === 503)!;
    expect(retry.headers.get("set-cookie")).toBeNull();
    expect(await retry.json()).toEqual({ error: "temporarily_unavailable" });
    expect(sessions.listSessions().filter(row => row.userId === first.user.id).length).toBe(1);
    expect(sessions.listSessions().filter(row => row.userId === next.user.id).length).toBe(1);

    await current.confirm(next); // normal new view
    await current.confirm(next); // ordinary refreshed entry
    await current.confirm(next, "none"); // normal silent authorization
    await other.confirm(first, "none");

    unavailable = true;
    const before = authorizationCodes.listAuthorizationCodes().length;
    const unavailableResponse = await current.auth();
    expect(unavailableResponse.status).toBe(503);
    expect(unavailableResponse.headers.get("location")).toBeNull();
    expect(await unavailableResponse.text()).toContain("Try again");
    expect(authorizationCodes.listAuthorizationCodes().length).toBe(before);
    unavailable = false;

    const signedOut = await current.signOut();
    if (profile === "native") {
      expect(signedOut.status).toBe(200);
      expect(signedOut.headers.get("location")).toBeNull();
    } else {
      expect(signedOut.status).toBe(303);
      expect(signedOut.headers.get("location")).toBe(new URL(callback).origin + "/auth/login?signedOut=1");
    }
    // Cancellation leaves a signed-out browser. Silent continuation may not
    // silently sign back in; a new ordinary sign-in remains available.
    const cancelled = await current.auth("none");
    expect(cancelled.status).toBe(302);
    const cancelledTarget = new URL(cancelled.headers.get("location")!);
    expect(cancelledTarget.searchParams.get("error")).toBe("login_required");
    expect(cancelledTarget.searchParams.has("code")).toBe(false);
    await current.signIn(next);
    await current.confirm(next, "none");
    await other.confirm(first, "none");
  });
});
