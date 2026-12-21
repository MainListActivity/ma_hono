import { describe, expect, it } from "vitest";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { MemoryMagicLinkRepository } from "../../src/adapters/db/memory/memory-magic-link-repository";
import { MemoryEmailSender } from "../../src/adapters/messaging/memory-email-sender";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import { createTestKitLoginRedeemer } from "../../src/app/test-kit-login-redeemer";
import type { AuthenticationLoginChallengeRepository } from "../../src/domain/authentication/login-challenge-repository";
import type { LoginChallengeRepository } from "../../src/domain/authorization/repository";
import type { LoginChallenge } from "../../src/domain/authorization/types";
import type { Client } from "../../src/domain/clients/types";
import { sha256Base64Url } from "../../src/lib/hash";

class TestLoginChallengeRepository
  implements LoginChallengeRepository, AuthenticationLoginChallengeRepository
{
  private readonly challenges: LoginChallenge[];

  constructor(initialChallenges: LoginChallenge[] = []) {
    this.challenges = [...initialChallenges];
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
        (challenge) => challenge.tokenHash === tokenHash && challenge.consumedAt === null
      ) ?? null
    );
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

const buildUserRepository = () =>
  new MemoryUserRepository({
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
        email: "alice@acme.test",
        emailVerified: true,
        username: "alice",
        displayName: "Alice",
        status: "active",
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      }
    ]
  });


const tokenFromLastEmail = (emailSender: MemoryEmailSender): string => {
  const message = emailSender.lastMessage();
  expect(message).toBeDefined();
  const link = new URL(message!.text.match(/https?:\/\/\S+/)![0]);
  const token = link.searchParams.get("token");
  expect(typeof token).toBe("string");
  return token!;
};

describe("magic link login", () => {
  it("existing tenant user can request a magic link", async () => {
    const loginChallengeToken = "challenge-magic-link-request";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    const response = await app.request("https://idp.example.test/login/acme/magic-link/request", {
      body: new URLSearchParams({
        email: "alice@acme.test",
        login_challenge: loginChallengeToken
      }),
      headers: { "content-type": "application/x-www-form-urlencoded" },
      method: "POST"
    });

    expect(response.status).toBe(200);
    const body = await response.json() as { delivered?: boolean; magic_link_token?: string };
    expect(body.delivered).toBe(true);
    expect(body.magic_link_token).toBeUndefined();
    const sentMessage = emailSender.lastMessage();
    expect(sentMessage).toBeDefined();
    expect(sentMessage!.to).toBe("alice@acme.test");
    expect(magicLinkRepository.listTokens()).toHaveLength(1);
    expect(auditRepository.listEvents().map((e) => e.eventType)).toContain(
      "user.magic_link.requested"
    );
  });

  it("consuming the magic link creates a session and resumes authorization", async () => {
    const loginChallengeToken = "challenge-magic-link-consume";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const sessionRepository = new MemoryUserSessionRepository();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    // Request magic link
    const requestResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    expect(requestResponse.status).toBe(200);
    const magicLinkToken = tokenFromLastEmail(emailSender);

    // Consume magic link
    const consumeResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/consume",
      {
        body: new URLSearchParams({ token: magicLinkToken }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );

    expect(consumeResponse.status).toBe(200);
    const consumeBody = (await consumeResponse.json()) as { redirect_uri: string };
    const location = new URL(consumeBody.redirect_uri);
    expect(location.origin + location.pathname).toBe("https://app.acme.test/callback");
    expect(location.searchParams.get("state")).toBe("opaque-state");
    expect(location.searchParams.get("code")).toEqual(expect.any(String));
    expect(consumeResponse.headers.get("set-cookie")).toMatch(/^user_session=/);
    expect(sessionRepository.listSessions()).toHaveLength(1);
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(1);
    expect(auditRepository.listEvents().map((e) => e.eventType)).toContain(
      "user.magic_link.consumed"
    );
  });

  it("rejects a magic link when its login challenge expired after issuance", async () => {
    const loginChallengeToken = "challenge-expires-after-magic-link-issued";
    const challenge = await buildChallenge({ token: loginChallengeToken });
    const loginChallengeRepository = new TestLoginChallengeRepository([challenge]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const sessionRepository = new MemoryUserSessionRepository();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository,
      browserSessionRepository: sessionRepository,
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    const requestResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    expect(requestResponse.status).toBe(200);
    const magicLinkToken = tokenFromLastEmail(emailSender);
    challenge.expiresAt = new Date(Date.now() - 1_000).toISOString();

    const consumeResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/consume",
      {
        body: new URLSearchParams({ token: magicLinkToken }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );

    expect(consumeResponse.status).toBe(400);
    expect(sessionRepository.listSessions()).toHaveLength(0);
    expect(authorizationCodeRepository.listAuthorizationCodes()).toHaveLength(0);
  });

  it("expired or previously consumed magic link is rejected", async () => {
    const loginChallengeToken = "challenge-magic-link-expired";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    // Request magic link
    const requestResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    const magicLinkToken = tokenFromLastEmail(emailSender);

    // Expire the token manually
    const tokenRecord = magicLinkRepository.listTokens()[0];
    if (tokenRecord !== undefined) {
      tokenRecord.expiresAt = new Date(Date.now() - 1000).toISOString();
    }

    const consumeResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/consume",
      {
        body: new URLSearchParams({ token: magicLinkToken }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );

    expect(consumeResponse.status).toBe(400);
    expect(await consumeResponse.json()).toEqual({ error: "invalid_or_expired_token" });
  });

  it("consuming twice is rejected", async () => {
    const loginChallengeToken = "challenge-magic-link-double";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    const requestResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    const magicLinkToken = tokenFromLastEmail(emailSender);

    const firstConsume = await app.request(
      "https://idp.example.test/login/acme/magic-link/consume",
      {
        body: new URLSearchParams({ token: magicLinkToken }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    expect(firstConsume.status).toBe(200);

    const secondConsume = await app.request(
      "https://idp.example.test/login/acme/magic-link/consume",
      {
        body: new URLSearchParams({ token: magicLinkToken }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    expect(secondConsume.status).toBe(400);
    expect(await secondConsume.json()).toEqual({ error: "invalid_or_expired_token" });
  });

  it("tenant magic-link policy disables the flow when configured off", async () => {
    const loginChallengeToken = "challenge-magic-link-policy-off";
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
      magicLinkRepository: new MemoryMagicLinkRepository(),
      emailSender: new MemoryEmailSender(),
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
            emailMagicLink: { enabled: false },
            passkey: { enabled: true }
          }
        ],
        users: [
          {
            id: "user_123",
            tenantId: "tenant_acme",
            email: "alice@acme.test",
            emailVerified: true,
            username: "alice",
            displayName: "Alice",
            status: "active",
            createdAt: new Date().toISOString(),
            updatedAt: new Date().toISOString()
          }
        ]
      })
    });

    const response = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "magic_link_login_disabled" });
  });

  it("magic-link request and consume emit audit events", async () => {
    const loginChallengeToken = "challenge-magic-link-audit";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      emailSender,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    const requestResponse = await app.request(
      "https://idp.example.test/login/acme/magic-link/request",
      {
        body: new URLSearchParams({
          email: "alice@acme.test",
          login_challenge: loginChallengeToken
        }),
        headers: { "content-type": "application/x-www-form-urlencoded" },
        method: "POST"
      }
    );
    expect(requestResponse.status).toBe(200);
    const magicLinkToken = tokenFromLastEmail(emailSender);

    await app.request("https://idp.example.test/login/acme/magic-link/consume", {
      body: new URLSearchParams({ token: magicLinkToken }),
      headers: { "content-type": "application/x-www-form-urlencoded" },
      method: "POST"
    });

    const eventTypes = auditRepository.listEvents().map((e) => e.eventType);
    expect(eventTypes).toContain("user.magic_link.requested");
    expect(eventTypes).toContain("user.magic_link.consumed");
  });
});

describe("magic link fail-closed without email delivery", () => {
  const buildAppNoSender = async (loginChallengeToken: string) => {
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      auditRepository,
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });
    return { app, magicLinkRepository };
  };

  it("request is rejected and never returns a token when no email sender is configured", async () => {
    const loginChallengeToken = "challenge-no-sender";
    const { app, magicLinkRepository } = await buildAppNoSender(loginChallengeToken);

    const response = await app.request("https://idp.example.test/login/acme/magic-link/request", {
      body: new URLSearchParams({
        email: "alice@acme.test",
        login_challenge: loginChallengeToken
      }),
      headers: { "content-type": "application/x-www-form-urlencoded" },
      method: "POST"
    });

    expect(response.status).toBe(403);
    const body = await response.json() as Record<string, unknown>;
    expect(body.error).toBe("email_delivery_unavailable");
    expect(body.magic_link_token).toBeUndefined();
    expect(magicLinkRepository.listTokens()).toHaveLength(0);
  });

  it("delivered flow does not expose the token in any response body", async () => {
    const loginChallengeToken = "challenge-no-token-leak";
    const loginChallengeRepository = new TestLoginChallengeRepository([
      await buildChallenge({ token: loginChallengeToken })
    ]);
    const magicLinkRepository = new MemoryMagicLinkRepository();
    const emailSender = new MemoryEmailSender();
    const app = createApp({
      auditRepository: new MemoryAuditRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      browserSessionRepository: new MemoryUserSessionRepository(),
      clientRepository: new MemoryClientRepository(clients),
      emailSender,
      loginChallengeLookupRepository: loginChallengeRepository,
      loginChallengeRepository,
      magicLinkRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(7),
      userRepository: buildUserRepository()
    });

    const response = await app.request("https://idp.example.test/login/acme/magic-link/request", {
      body: new URLSearchParams({
        email: "alice@acme.test",
        login_challenge: loginChallengeToken
      }),
      headers: { "content-type": "application/x-www-form-urlencoded" },
      method: "POST"
    });

    expect(response.status).toBe(200);
    const rawBody = await response.text();
    const sentMessage = emailSender.lastMessage()!;
    const link = new URL(sentMessage.text.match(/https?:\/\/\S+/)![0]);
    const token = link.searchParams.get("token")!;
    expect(token.length).toBeGreaterThan(0);
    // 响应体绝不含 token 或其片段
    expect(rawBody).not.toContain(token);
    expect(JSON.parse(rawBody)).toEqual({ delivered: true });
  });
});

describe("test-kit first factor preserves ck login challenge boundaries", () => {
  const ckId = "tenant_ck_fixture";
  const rawChallenge = "fixture_active_ck_challenge";
  const subject = "883e9d93-31dc-4578-8be0-cf833041fa31";
  const rawToken = "a".repeat(64);
  const issuer = "https://idp.example.test/t/ck";
  const requestHost = "https://auth.example.test";

  async function fixture(over: { marker?: string | null; authMethod?: LoginChallenge["authMethod"]; wrongHost?: boolean; mfa?: boolean; noBinding?: boolean } = {}) {
    let redeemed = 0;
    const ck = new MemoryTenantRepository([{
      id: ckId, slug: "ck", displayName: "CK fixture", status: "active",
      issuers: [{ id: "issuer_ck_fixture", issuerType: "platform_path", issuerUrl: issuer, domain: null,
        isPrimary: true, verificationStatus: "verified" }],
    }]);
    const redirectUri = over.wrongHost ? "https://outside.example.test/callback" : "https://l.example.test/callback";
    const challenge = {
      ...await buildChallenge({ token: rawChallenge }), tenantId: ckId, issuer, redirectUri,
      clientId: "fixture_ck_client", authMethod: over.authMethod, resource: null,
    };
    const challengeRepository = new TestLoginChallengeRepository([challenge]);
    const clientPolicies = new MemoryClientAuthMethodPolicyRepository();
    if (over.mfa) {
      await clientPolicies.create({
        clientId: "ck_fixture_client_row", tenantId: ckId,
        password: { enabled: true, allowRegistration: false },
        emailMagicLink: { enabled: false, allowRegistration: false },
        passkey: { enabled: true, allowRegistration: false },
        google: { enabled: false }, apple: { enabled: false },
        facebook: { enabled: false }, wechat: { enabled: false }, mfaRequired: true,
      });
    }
    const now = new Date().toISOString();
    const app = createApp({
      authDomain: "auth.example.test", oidcHost: "idp.example.test",
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      tenantRepository: ck,
      browserSessionRepository: new MemoryUserSessionRepository(),
      authorizationCodeRepository: new MemoryAuthorizationCodeRepository(),
      clientRepository: new MemoryClientRepository([{
        ...clients[0]!, id: "ck_fixture_client_row", tenantId: ckId, clientId: challenge.clientId,
        redirectUris: [redirectUri],
      }]),
      loginChallengeRepository: challengeRepository,
      loginChallengeLookupRepository: challengeRepository,
      clientAuthMethodPolicyRepository: clientPolicies,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32),
      userRepository: new MemoryUserRepository({
        users: [{ id: subject, tenantId: ckId, email: "qa-fixture@qa.maplayer.top", emailVerified: true,
          displayName: "Fixture", username: null, kind: "human", status: "active", createdAt: now, updatedAt: now,
          createdByPrincipal: "fixture_provisioner", testOrigin: over.marker === undefined ? "test-kit" : over.marker }],
      }),
      testUserDisableEmailPattern: "qa-[a-z0-9-]+@qa[.]maplayer[.]top",
      testKitLoginRedeemer: over.noBinding ? undefined : async ({ token, loginChallenge }) => {
        redeemed += 1;
        return token === rawToken && loginChallenge === rawChallenge
          ? { subject, expiresAt: new Date(Date.now() + 60_000).toISOString() }
          : null;
      },
    });
    return { app, redeemed: () => redeemed };
  }

  function submit(app: Awaited<ReturnType<typeof fixture>>["app"], challenge = rawChallenge) {
    return app.request(requestHost + "/login/ck/test-kit-link/consume", {
      method: "POST",
      body: new URLSearchParams({ login_challenge: challenge, token: rawToken }),
    });
  }

  it("requires the standard active challenge, then completes normal user session and OIDC redirect", async () => {
    const h = await fixture();
    expect((await submit(h.app, "different_fixture_challenge")).status).toBe(400);
    expect(h.redeemed()).toBe(0);
    const login = await submit(h.app);
    expect(login.status).toBe(200);
    expect(login.headers.has("set-cookie")).toBe(true);
    const result = await login.json() as { redirect_uri?: string };
    expect(typeof result.redirect_uri === "string" &&
      new URL(result.redirect_uri).origin === "https://l.example.test").toBe(true);
    expect((await submit(h.app)).status).toBe(400);
    expect(h.redeemed()).toBe(1);
  });

  it("no redemption for an unrelated client redirect or passkey-only challenge; no session for a non-test user", async () => {
    for (const testCase of [{ wrongHost: true }, { authMethod: "passkey" as const }]) {
      const h = await fixture(testCase);
      expect((await submit(h.app)).status).toBe(400);
      expect(h.redeemed()).toBe(0);
    }
    const ordinary = await fixture({ marker: null });
    const denied = await submit(ordinary.app);
    expect(denied.status).toBe(400);
    expect(denied.headers.has("set-cookie")).toBe(false);
  });

  it("test proof is only a first factor when the existing client requires MFA", async () => {
    const h = await fixture({ mfa: true });
    const response = await submit(h.app);
    expect(response.status).toBe(200);
    expect(response.headers.has("set-cookie")).toBe(false);
    const body = await response.json() as { mfa_state?: string; redirect_uri?: string };
    expect(body.mfa_state).toBe("pending_enrollment");
    expect(body.redirect_uri).toBeUndefined();
    expect(h.redeemed()).toBe(1);
  });

  it("unconfigured private binding is unavailable even with a valid challenge", async () => {
    const h = await fixture({ noBinding: true });
    const page = await h.app.request(requestHost + "/login/ck/test-kit-link/readiness?login_challenge=" + rawChallenge);
    expect(page.status).toBe(404);
    expect((await submit(h.app)).status).toBe(404);
    expect(h.redeemed()).toBe(0);
  });

  it("redeems at the fixed first-party authority, never follows redirects or retries a failed reply", async () => {
    let calls = 0;
    const sendFixture = async (request: Request) => {
      calls += 1;
      const url = new URL(request.url);
      expect(url.origin === "https://l.example.test" && url.pathname === "/api/test-kit/login/redeem" && !url.search).toBe(true);
      expect(request.method === "POST" && request.redirect === "error" && request.cache === "no-store").toBe(true);
      return new Response(null, { status: 503 });
    };
    const redeem = createTestKitLoginRedeemer("example.test", sendFixture);
    expect(await redeem({ token: rawToken, loginChallenge: rawChallenge })).toBeNull();
    expect(calls).toBe(1);
  });
});
