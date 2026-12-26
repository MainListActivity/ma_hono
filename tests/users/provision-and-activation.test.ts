import { describe, expect, it, vi } from "vitest";

import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { activationAppEntry, renderActivationDone } from "../../src/app/activation-page";
import type { Client } from "../../src/domain/clients/types";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { MemoryUserSessionRepository } from "../../src/adapters/db/memory/memory-user-session-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { createApp } from "../../src/app/app";
import { activateUser } from "../../src/domain/users/activate-user";
import { hashPassword, verifyPassword } from "../../src/domain/users/passwords";
import * as passwords from "../../src/domain/users/passwords";
import { provisionUser, reissueUserActivation } from "../../src/domain/users/provision-user";
import type { PasswordCredential, TenantAuthMethodPolicy } from "../../src/domain/users/types";
import {
  authenticateBrowserSession,
  createBrowserSession
} from "../../src/domain/authentication/session-service";
import { sha256Base64Url } from "../../src/lib/hash";

interface AdminLoginResponse {
  session_token: string;
}

class EventFailingAuditRepository extends MemoryAuditRepository {
  constructor(private readonly failOnEventType: string) {
    super();
  }

  override async record(event: Parameters<MemoryAuditRepository["record"]>[0]): Promise<void> {
    if (event.eventType === this.failOnEventType) {
      throw new Error(`simulated audit failure for ${event.eventType}`);
    }

    await super.record(event);
  }
}

const tenantPolicy: TenantAuthMethodPolicy = {
  tenantId: "tenant_acme",
  password: {
    enabled: true
  },
  emailMagicLink: {
    enabled: true
  },
  passkey: {
    enabled: false
  }
};

const activationClient = (overrides: Partial<Client> = {}): Client => ({
  id: "activation_app", tenantId: "tenant_acme", clientId: "activation-app",
  clientName: "Application", applicationType: "web", clientProfile: "web",
  grantTypes: ["authorization_code"], responseTypes: ["code"],
  redirectUris: ["https://app.example.test/auth/callback"],
  tokenEndpointAuthMethod: "none", clientSecretHash: null,
  trustLevel: "first_party_trusted", consentPolicy: "skip",
  accessTokenAudience: "https://app.example.test",
  ...overrides
});

describe("activation completion navigation", () => {
  it("uses only the unique registered browser application origin, not callback details", async () => {
    const clients = [activationClient(),
      activationClient({ redirectUris: ["https://other.example.test/auth/callback"], tenantId: "other" }),
      activationClient({ redirectUris: ["https://third-party.example.test/auth/callback"], trustLevel: "third_party" }),
      activationClient({ redirectUris: ["https://other.example.test/auth/callback"], clientProfile: "db" })];
    expect(activationAppEntry(clients, "tenant_acme", "zh")).toBe("https://app.example.test/auth/login?lang=zh");
    expect(activationAppEntry(clients, "tenant_acme", "en")).toBe("https://app.example.test/auth/login?lang=en");
    const body = String(await renderActivationDone("en", activationAppEntry(clients, "tenant_acme", "en")));
    expect(body).toContain('lang="en"');
    expect(body).toContain('href="https://app.example.test/auth/login?lang=en"');
    expect(body).toContain("Enter workspace");
  });

  it("does not guess when absent, ambiguous or not an HTTPS application callback", async () => {
    for (const clients of [
      [],
      [activationClient(), activationClient({ redirectUris: ["https://second.example.test/auth/callback"] })],
      [activationClient({ redirectUris: ["javascript:alert(1)", "http://app.example.test/auth/callback",
        "https://app.example.test/other", "https://app.example.test/auth/callback?other=1"] })]
    ]) {
      const entry = activationAppEntry(clients, "tenant_acme", "zh");
      expect(entry).toBeUndefined();
      const body = String(await renderActivationDone("zh", entry));
      expect(body).not.toContain("<a class=");
      expect(body).toContain("请回到应用页面");
    }
  });
});

const createTenantRepositoryWithAcmeTenant = () =>
  new MemoryTenantRepository([
    {
      id: "tenant_acme",
      slug: "acme",
      displayName: "Acme",
      status: "active",
      issuers: [
        {
          id: "issuer_acme",
          issuerType: "platform_path",
          issuerUrl: "https://idp.example.test/t/acme",
          domain: null,
          isPrimary: true,
          verificationStatus: "verified"
        }
      ]
    }
  ]);

describe("user provisioning and activation domain", () => {
  it("provisions a tenant user, issues an activation invitation, and exposes tenant auth policy reads", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const now = new Date("2026-03-21T09:00:00.000Z");

    const result = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "new.user@acme.test",
      username: "newuser",
      displayName: "New User",
      now
    });

    expect(result.user).toMatchObject({
      tenantId: "tenant_acme",
      email: "new.user@acme.test",
      username: "newuser",
      displayName: "New User",
      emailVerified: false,
      status: "provisioned"
    });
    expect(result.invitation).toMatchObject({
      tenantId: "tenant_acme",
      userId: result.user.id,
      purpose: "account_activation",
      consumedAt: null,
      createdAt: now.toISOString()
    });
    expect(result.invitation.tokenHash).toBe(await sha256Base64Url(result.invitationToken));
    expect(repository.listUsers()).toHaveLength(1);
    expect(repository.listInvitations()).toHaveLength(1);
    expect(await repository.findAuthMethodPolicyByTenantId("tenant_acme")).toEqual(tenantPolicy);
  });

  it("consumes an activation invitation once, activates the user, and stores a verifiable password hash", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisionedAt = new Date("2026-03-21T10:00:00.000Z");
    const activationTime = new Date("2026-03-21T10:05:00.000Z");
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "activate.me@acme.test",
      username: "activateme",
      displayName: "Activate Me",
      now: provisionedAt
    });
    const activateUserByInvitationTokenSpy = vi.spyOn(repository, "activateUserByInvitationToken");

    const activated = await activateUser({
      email: provisioned.user.email,
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42",
      now: activationTime
    });

    expect(activated.ok).toBe(true);
    if (!activated.ok) {
      throw new Error(`unexpected activation failure: ${activated.reason}`);
    }

    expect(activated.user).toMatchObject({
      id: provisioned.user.id,
      status: "active",
      emailVerified: true
    });
    expect(activateUserByInvitationTokenSpy).toHaveBeenCalledTimes(1);
    expect(activateUserByInvitationTokenSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        tokenHash: await sha256Base64Url(provisioned.invitationToken),
        now: activationTime,
        createPasswordHash: expect.any(Function)
      })
    );

    const credential = await repository.findPasswordCredentialByUserId(
      provisioned.user.tenantId,
      provisioned.user.id
    );
    expect(credential).not.toBeNull();
    expect(credential?.passwordHash).not.toBe("CorrectHorseBatteryStaple!42");
    expect(
      await verifyPassword({
        password: "CorrectHorseBatteryStaple!42",
        passwordHash: credential?.passwordHash ?? ""
      })
    ).toBe(true);
    expect(
      await verifyPassword({
        password: "not-the-password",
        passwordHash: credential?.passwordHash ?? ""
      })
    ).toBe(false);

    const storedInvitation = repository.listInvitations()[0];
    expect(storedInvitation?.consumedAt).toBe(activationTime.toISOString());

    const secondAttempt = await activateUser({
      email: provisioned.user.email,
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "AnotherPassword!42",
      now: new Date("2026-03-21T10:06:00.000Z")
    });

    expect(secondAttempt).toEqual({
      ok: false,
      reason: "invitation_already_used"
    });
  });

  it("rejects a different email without consuming the activation invitation", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "right@acme.test",
      username: "rightuser",
      displayName: "Right User",
      now: new Date("2026-03-21T10:00:00.000Z")
    });

    const wrong = await activateUser({
      email: "wrong@acme.test",
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42",
      now: new Date("2026-03-21T10:05:00.000Z")
    });

    expect(wrong).toEqual({ ok: false, reason: "email_mismatch" });
    expect(repository.listInvitations()[0]?.consumedAt).toBeNull();
    expect((await repository.findUserById(provisioned.user.tenantId, provisioned.user.id))?.status).toBe("provisioned");

    const activated = await activateUser({
      email: "right@acme.test",
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42",
      now: new Date("2026-03-21T10:06:00.000Z")
    });
    expect(activated.ok).toBe(true);
  });

  it("rejects expired activation invitations", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "expired@acme.test",
      username: "expireduser",
      displayName: "Expired User",
      invitationTtlMs: 60_000,
      now: new Date("2026-03-21T11:00:00.000Z")
    });

    const result = await activateUser({
      email: provisioned.user.email,
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42",
      now: new Date("2026-03-21T11:02:00.000Z")
    });

    expect(result).toEqual({
      ok: false,
      reason: "invitation_expired"
    });
    expect(
      await repository.findPasswordCredentialByUserId(provisioned.user.tenantId, provisioned.user.id)
    ).toBeNull();
    expect((await repository.findUserById(provisioned.user.tenantId, provisioned.user.id))?.status).toBe(
      "provisioned"
    );
  });

  it("rejects activation for disabled users without burning the invitation", async () => {
    const provisionedAt = new Date("2026-03-21T11:15:00.000Z");
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "disabled@acme.test",
      username: "disableduser",
      displayName: "Disabled User",
      now: provisionedAt
    });

    await repository.updateUser({
      ...provisioned.user,
      status: "disabled",
      updatedAt: new Date("2026-03-21T11:16:00.000Z").toISOString()
    });

    await expect(
      activateUser({
        email: provisioned.user.email,
        userRepository: repository,
        invitationToken: provisioned.invitationToken,
        password: "CorrectHorseBatteryStaple!42",
        now: new Date("2026-03-21T11:17:00.000Z")
      })
    ).resolves.toEqual({
      ok: false,
      reason: "user_disabled"
    });

    expect(repository.listInvitations()[0]?.consumedAt).toBeNull();
    expect(
      await repository.findPasswordCredentialByUserId(provisioned.user.tenantId, provisioned.user.id)
    ).toBeNull();
  });

  it("does not invoke password hashing work for a rejected activation path", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "lazy-hash@acme.test",
      username: "lazyhashuser",
      displayName: "Lazy Hash User",
      now: new Date("2026-03-21T11:18:00.000Z")
    });
    const hashPasswordSpy = vi
      .spyOn(passwords, "hashPassword")
      .mockRejectedValue(new Error("hash should not run"));

    try {
      await repository.updateUser({
        ...provisioned.user,
        status: "disabled",
        updatedAt: new Date("2026-03-21T11:18:30.000Z").toISOString()
      });

      await expect(
        activateUser({
          email: provisioned.user.email,
          userRepository: repository,
          invitationToken: provisioned.invitationToken,
          password: "CorrectHorseBatteryStaple!42",
          now: new Date("2026-03-21T11:19:00.000Z")
        })
      ).resolves.toEqual({
        ok: false,
        reason: "user_disabled"
      });

      expect(hashPasswordSpy).not.toHaveBeenCalled();
    } finally {
      hashPasswordSpy.mockRestore();
    }
  });

  it("rejects activation for already-initialized users without overwriting the password or burning the invitation", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "initialized@acme.test",
      username: "initializeduser",
      displayName: "Initialized User",
      now: new Date("2026-03-21T11:20:00.000Z")
    });
    const originalCredential: PasswordCredential = {
      id: "pwd_123",
      tenantId: provisioned.user.tenantId,
      userId: provisioned.user.id,
      passwordHash: await hashPassword("OriginalPassword!42"),
      createdAt: new Date("2026-03-21T11:21:00.000Z").toISOString(),
      updatedAt: new Date("2026-03-21T11:21:00.000Z").toISOString()
    };

    await repository.upsertPasswordCredential(originalCredential);

    await expect(
      activateUser({
        email: provisioned.user.email,
        userRepository: repository,
        invitationToken: provisioned.invitationToken,
        password: "ReplacementPassword!42",
        now: new Date("2026-03-21T11:22:00.000Z")
      })
    ).resolves.toEqual({
      ok: false,
      reason: "user_already_initialized"
    });

    expect(repository.listInvitations()[0]?.consumedAt).toBeNull();
    expect(await repository.findPasswordCredentialByUserId(provisioned.user.tenantId, provisioned.user.id)).toEqual(
      originalCredential
    );
  });

  it("does not burn the invitation when activation commit fails", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy],
      failActivationCommit: true
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "activation-failure@acme.test",
      username: "activationfailure",
      displayName: "Activation Failure",
      now: new Date("2026-03-21T11:25:00.000Z")
    });

    await expect(
      activateUser({
        email: provisioned.user.email,
        userRepository: repository,
        invitationToken: provisioned.invitationToken,
        password: "CorrectHorseBatteryStaple!42",
        now: new Date("2026-03-21T11:26:00.000Z")
      })
    ).rejects.toThrow("simulated activation commit failure");

    expect(repository.listInvitations()[0]?.consumedAt).toBeNull();
    expect((await repository.findUserById(provisioned.user.tenantId, provisioned.user.id))?.status).toBe(
      "provisioned"
    );
    expect(
      await repository.findPasswordCredentialByUserId(provisioned.user.tenantId, provisioned.user.id)
    ).toBeNull();
  });

  it("does not strand a provisioned user when invitation creation fails", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy],
      failProvisionCommit: true
    });

    await expect(
      provisionUser({
        userRepository: repository,
        tenantId: "tenant_acme",
        email: "provision-failure@acme.test",
        username: "provisionfailure",
        displayName: "Provision Failure",
        now: new Date("2026-03-21T11:27:00.000Z")
      })
    ).rejects.toThrow("simulated provision commit failure");

    expect(repository.listUsers()).toEqual([]);
    expect(repository.listInvitations()).toEqual([]);
  });

  it("models activation as a one-time atomic repository operation", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "atomic@acme.test",
      username: "atomicuser",
      displayName: "Atomic User",
      now: new Date("2026-03-21T11:30:00.000Z")
    });
    const tokenHash = await sha256Base64Url(provisioned.invitationToken);
    const passwordHash = await hashPassword("CorrectHorseBatteryStaple!42");

    await expect(
      repository.activateUserByInvitationToken({
        tokenHash,
        expectedEmail: "atomic@acme.test",
        createPasswordHash: vi.fn(async () => passwordHash),
        now: new Date("2026-03-21T11:31:00.000Z")
      })
    ).resolves.toMatchObject({
      kind: "activated",
      user: {
        id: provisioned.user.id,
        status: "active"
      }
    });

    await expect(
      repository.activateUserByInvitationToken({
        tokenHash,
        expectedEmail: "atomic@acme.test",
        createPasswordHash: vi.fn(async () => passwordHash),
        now: new Date("2026-03-21T11:32:00.000Z")
      })
    ).resolves.toEqual({
      kind: "already_used"
    });
  });

  it("creates opaque browser sessions and resolves active sessions by token", async () => {
    const repository = new MemoryUserSessionRepository();
    const now = new Date("2026-03-21T12:00:00.000Z");

    const created = await createBrowserSession({
      sessionRepository: repository,
      tenantId: "tenant_acme",
      userId: "user_123",
      now,
      lifetimeMs: 5 * 60 * 1000
    });

    expect(created.sessionToken).toBeTypeOf("string");
    expect(created.session.tokenHash).toBe(await sha256Base64Url(created.sessionToken));
    expect(repository.listSessions()).toHaveLength(1);

    expect(
      await authenticateBrowserSession({
        sessionRepository: repository,
        sessionToken: created.sessionToken,
        now: new Date("2026-03-21T12:03:00.000Z")
      })
    ).toMatchObject({
      id: created.session.id,
      tenantId: "tenant_acme",
      userId: "user_123"
    });

    expect(
      await authenticateBrowserSession({
        sessionRepository: repository,
        sessionToken: created.sessionToken,
        now: new Date("2026-03-21T12:06:00.000Z")
      })
    ).toBeNull();
  });

  it("reissues an activation invitation, expiring the old token and minting a usable new one", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "reissue@acme.test",
      displayName: "Reissue Me",
      now: new Date("2026-03-21T09:00:00.000Z")
    });

    const reissued = await reissueUserActivation({
      userRepository: repository,
      tenantId: "tenant_acme",
      userId: provisioned.user.id,
      now: new Date("2026-03-21T10:00:00.000Z")
    });

    expect(reissued.ok).toBe(true);
    if (!reissued.ok) {
      throw new Error("expected reissue to succeed");
    }
    expect(reissued.invitationToken).not.toBe(provisioned.invitationToken);
    expect(reissued.invitation.userId).toBe(provisioned.user.id);
    expect(reissued.invitation.purpose).toBe("account_activation");
    expect(reissued.user.status).toBe("provisioned");

    const invitations = repository.listInvitations();
    expect(invitations).toHaveLength(2);
    const oldInvitation = invitations.find(
      (invitation) => invitation.id === provisioned.invitation.id
    );
    expect(oldInvitation?.expiresAt).toBe("2026-03-21T10:00:00.000Z");

    // 旧链接立即失效（视为过期），新链接可激活
    expect(
      await activateUser({
        email: provisioned.user.email,
        userRepository: repository,
        invitationToken: provisioned.invitationToken,
        password: "CorrectHorseBatteryStaple!42",
        now: new Date("2026-03-21T10:01:00.000Z")
      })
    ).toEqual({ ok: false, reason: "invitation_expired" });

    const activated = await activateUser({
      email: provisioned.user.email,
      userRepository: repository,
      invitationToken: reissued.invitationToken,
      password: "CorrectHorseBatteryStaple!42",
      now: new Date("2026-03-21T10:02:00.000Z")
    });
    expect(activated.ok).toBe(true);
  });

  it("refuses to reissue activation for missing, active, or disabled users", async () => {
    const repository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });

    expect(
      await reissueUserActivation({
        userRepository: repository,
        tenantId: "tenant_acme",
        userId: "user_missing"
      })
    ).toEqual({ ok: false, reason: "user_not_found" });

    const provisioned = await provisionUser({
      userRepository: repository,
      tenantId: "tenant_acme",
      email: "activated@acme.test",
      displayName: "Activated"
    });
    await activateUser({
      email: provisioned.user.email,
      userRepository: repository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42"
    });

    expect(
      await reissueUserActivation({
        userRepository: repository,
        tenantId: "tenant_acme",
        userId: provisioned.user.id
      })
    ).toEqual({ ok: false, reason: "user_not_provisioned" });

    const disabledUser = {
      ...repository.listUsers()[0]!,
      status: "disabled" as const
    };
    await repository.updateUser(disabledUser);
    expect(
      await reissueUserActivation({
        userRepository: repository,
        tenantId: "tenant_acme",
        userId: disabledUser.id
      })
    ).toEqual({ ok: false, reason: "user_not_provisioned" });
  });
});

describe("user provisioning and activation routes", () => {
  it("allows an authenticated admin to provision a tenant user and returns invitation token + activation url", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const response = await app.request("https://idp.example.test/admin/tenants/tenant_acme/users", {
      method: "POST",
      headers: {
        authorization: `Bearer ${loginBody.session_token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "invitee@acme.test",
        username: "invitee",
        display_name: "Invited User"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as {
      activation_url: string;
      invitation_token: string;
      user: { email: string; status: string; tenant_id: string };
    };

    expect(body.user).toMatchObject({
      tenant_id: "tenant_acme",
      email: "invitee@acme.test",
      status: "provisioned"
    });
    expect(body.invitation_token).toBeTypeOf("string");
    expect(body.activation_url).toContain("/activate-account");
    expect(body.activation_url).toContain(`token=${body.invitation_token}`);
    expect(userRepository.listUsers()).toHaveLength(1);
    expect(userRepository.listInvitations()).toHaveLength(1);
  });

  it("activates a provisioned account, consumes the invitation, and emits audit events", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      auditRepository,
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${loginBody.session_token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "activate-route@acme.test",
          username: "activateroute",
          display_name: "Activate Route"
        })
      }
    );

    const provisionBody = (await provisionResponse.json()) as { invitation_token: string };

    const activationResponse = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        invitation_token: provisionBody.invitation_token,
        email: "activate-route@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });

    expect(activationResponse.status).toBe(200);
    await expect(activationResponse.json()).resolves.toMatchObject({
      user: {
        email_verified: true,
        status: "active"
      }
    });

    const invitations = userRepository.listInvitations();
    expect(invitations).toHaveLength(1);
    expect(invitations[0]?.consumedAt).not.toBeNull();
    expect(auditRepository.listEvents().map((event) => event.eventType)).toEqual([
      "admin.login.succeeded",
      "user.provisioned",
      "user.activation.succeeded"
    ]);
  });

  it("accepts invitation token from the published activation url query format", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${loginBody.session_token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "activate-url@acme.test",
          username: "activateurl",
          display_name: "Activate Url"
        })
      }
    );
    const provisionBody = (await provisionResponse.json()) as { activation_url: string };

    const activationUrl = new URL(provisionBody.activation_url);
    const activationResponse = await app.request(activationUrl.toString(), {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "activate-url@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });

    expect(activationResponse.status).toBe(200);
    await expect(activationResponse.json()).resolves.toMatchObject({
      user: {
        status: "active",
        email_verified: true
      }
    });
  });

  it("keeps provisioning response successful when success-audit persistence fails", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      auditRepository: new EventFailingAuditRepository("user.provisioned"),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const response = await app.request("https://idp.example.test/admin/tenants/tenant_acme/users", {
      method: "POST",
      headers: {
        authorization: `Bearer ${loginBody.session_token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "audit-provision@acme.test",
        username: "auditprovision",
        display_name: "Audit Provision"
      })
    });

    expect(response.status).toBe(201);
    expect(userRepository.listUsers()).toHaveLength(1);
  });

  it("keeps activation response successful when success-audit persistence fails", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      auditRepository: new EventFailingAuditRepository("user.activation.succeeded"),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const provisionResponse = await app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/users",
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${loginBody.session_token}`,
          "content-type": "application/json"
        },
        body: JSON.stringify({
          email: "audit-activation@acme.test",
          username: "auditactivation",
          display_name: "Audit Activation"
        })
      }
    );
    const provisionBody = (await provisionResponse.json()) as { invitation_token: string };

    const activationResponse = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        invitation_token: provisionBody.invitation_token,
        email: "audit-activation@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });

    expect(activationResponse.status).toBe(200);
    expect(userRepository.listInvitations()[0]?.consumedAt).not.toBeNull();
  });

  it("returns 404 when provisioning targets a nonexistent tenant id", async () => {
    const userRepository = new MemoryUserRepository({
      policies: [tenantPolicy]
    });
    const app = createApp({
      adminBootstrapPasswordHash: "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: new MemoryTenantRepository(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    const loginBody = (await loginResponse.json()) as AdminLoginResponse;

    const response = await app.request("https://idp.example.test/admin/tenants/tenant_missing/users", {
      method: "POST",
      headers: {
        authorization: `Bearer ${loginBody.session_token}`,
        "content-type": "application/json"
      },
      body: JSON.stringify({
        email: "missing-tenant@acme.test",
        username: "missingtenant",
        display_name: "Missing Tenant"
      })
    });

    expect(response.status).toBe(404);
    expect(await response.json()).toEqual({
      error: "tenant_not_found"
    });
    expect(userRepository.listUsers()).toHaveLength(0);
  });

  it("preserves failed activation response when failed-activation audit persistence throws", async () => {
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      auditRepository: new EventFailingAuditRepository("user.activation.failed"),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository: new MemoryUserRepository({
        policies: [tenantPolicy]
      }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        invitation_token: "invalid-token",
        email: "invalid@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({
      error: "invalid_invitation"
    });
  });

  it("serves a self-contained activation form for the published activation url (GET)", async () => {
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository: new MemoryUserRepository({ policies: [tenantPolicy] }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request(
      "https://idp.example.test/activate-account?token=abc123token",
      { method: "GET" }
    );

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(response.headers.get("referrer-policy")).toBe("no-referrer");
    const body = await response.text();
    expect(body).toContain('name="invitation_token" value="abc123token"');
    expect(body).toContain('name="password"');
    expect(body).toContain('name="password_confirm"');
    expect(body).toContain('action="/activate-account"');
  });

  it("renders a visible token input when the activation link has no token", async () => {
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository: new MemoryUserRepository({ policies: [tenantPolicy] }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/activate-account", { method: "GET" });
    const body = await response.text();

    expect(response.status).toBe(200);
    expect(body).toContain('type="text" id="invitation_token"');
  });

  it.each(["zh", "en"] as const)("activation form and completion retain the chosen %s display language", async (locale) => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const auditRepository = new MemoryAuditRepository();
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      auditRepository,
      clientRepository: new MemoryClientRepository([activationClient()]),
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "browser-form@acme.test",
      displayName: "Browser Form"
    });

    const invitationUrl = new URL("https://idp.example.test/activate-account");
    invitationUrl.searchParams.set("token", provisioned.invitationToken);
    invitationUrl.searchParams.set("lang", locale);
    const opposite = locale === "zh" ? "en-US" : "zh-CN";
    const firstPage = await app.request(invitationUrl.href, { headers: { "accept-language": opposite } });
    const form = await firstPage.text();
    expect(firstPage.status).toBe(200);
    expect(form).toContain(`lang="${locale === "zh" ? "zh-CN" : "en"}"`);
    expect(form).toContain(locale === "zh" ? "激活账号" : "Activate account");
    const hidden = /name="ui_locales" value="(zh|en)"/u.exec(form);
    expect(hidden?.[1]).toBe(locale);
    // This wording is unconditional and the page does not disclose the account.
    expect(form).toContain(locale === "zh" ? "如果已经激活" : "If you have already activated your account");
    expect(form).not.toContain("browser-form@acme.test");

    const response = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", "accept-language": opposite },
      body: new URLSearchParams({
        invitation_token: provisioned.invitationToken,
        ui_locales: hidden![1],
        email: "browser-form@acme.test",
        password: "CorrectHorseBatteryStaple!42",
        password_confirm: "CorrectHorseBatteryStaple!42"
      }).toString()
    });

    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("text/html");
    const body = await response.text();
    expect(body).toContain(`lang="${locale === "zh" ? "zh-CN" : "en"}"`);
    expect(body).toContain(locale === "zh" ? "账号已激活" : "Your account is active");
    const entry = new URL(body.match(/href="(https:\/\/app[^"]+)"/u)![1]!);
    expect(entry.pathname + entry.search).toBe(`/auth/login?lang=${locale}`);
    const [nonce, digest] = entry.hash.slice("#activated=".length).split(".");
    expect(nonce).toMatch(/^[a-f0-9-]{36}$/u);
    expect(digest).toBe(await sha256Base64Url(nonce + ":" + userRepository.listUsers()[0]!.id));
    expect(body).toContain(locale === "zh" ? "进入工作区" : "Enter workspace");
    expect(body).toContain(locale === "zh" ? "请使用刚激活的账号登录。" : "Sign in with the account you just activated.");
    expect(body).not.toContain("browser-form@acme.test");
    // A GET request never discloses the consumed invitation state or account.
    const reopened = await app.request(invitationUrl.href, { headers: { "accept-language": opposite } });
    expect(reopened.status).toBe(200);
    expect(await reopened.text()).toBe(form);
    expect(userRepository.listUsers()[0]).toMatchObject({ status: "active", emailVerified: true });
    expect(userRepository.listInvitations()[0]?.consumedAt).not.toBeNull();
    expect(auditRepository.listEvents().map((event) => event.eventType)).toContain(
      "user.activation.succeeded"
    );
  });

  it("re-renders the activation form with an error when passwords do not match", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository: new MemoryUserRepository({ policies: [tenantPolicy] }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "mismatch@acme.test",
      displayName: "Mismatch"
    });

    const response = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        invitation_token: provisioned.invitationToken,
        email: "mismatch@acme.test",
        password: "CorrectHorseBatteryStaple!42",
        password_confirm: "SomethingElse!42"
      }).toString()
    });

    expect(response.status).toBe(400);
    const body = await response.text();
    expect(body).toContain("两次输入的密码不一致");
    // 邀请未被消耗，用户未激活——可重试
    expect(userRepository.listInvitations()[0]?.consumedAt).toBeNull();
    expect(userRepository.listUsers()[0]?.status).toBe("provisioned");
  });

  it("returns an html error page for an already-used invitation in browser form mode", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "replay@acme.test",
      displayName: "Replay"
    });

    const first = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        invitation_token: provisioned.invitationToken,
        email: "replay@acme.test",
        password: "CorrectHorseBatteryStaple!42",
        password_confirm: "CorrectHorseBatteryStaple!42"
      }).toString()
    });
    expect(first.status).toBe(200);

    const replay = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        invitation_token: provisioned.invitationToken,
        email: "replay@acme.test",
        password: "AnotherPassword!42",
        password_confirm: "AnotherPassword!42"
      }).toString()
    });

    expect(replay.status).toBe(409);
    const body = await replay.text();
    expect(body).toContain("已被使用");
  });

  it("rejects activation with a different email on the json contract", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "invited@acme.test",
      displayName: "Invited"
    });

    const response = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invitation_token: provisioned.invitationToken,
        email: "other@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });

    expect(response.status).toBe(403);
    expect(await response.json()).toEqual({ error: "email_mismatch" });
    expect(userRepository.listInvitations()[0]?.consumedAt).toBeNull();
  });

  it("rejects short passwords on the json activation contract", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createApp({
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      userRepository: new MemoryUserRepository({ policies: [tenantPolicy] }),
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "shortpw@acme.test",
      displayName: "Short Pw"
    });

    const response = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invitation_token: provisioned.invitationToken,
        email: "shortpw@acme.test",
        password: "short7!"
      })
    });

    expect(response.status).toBe(400);
    expect(await response.json()).toEqual({ error: "invalid_request" });
    expect(userRepository.listInvitations()[0]?.consumedAt).toBeNull();
  });
});

describe("reissue activation route", () => {
  const loginAdmin = async (app: ReturnType<typeof createApp>) => {
    const loginResponse = await app.request("https://idp.example.test/admin/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "admin@example.test",
        password: "bootstrap-secret"
      })
    });
    return ((await loginResponse.json()) as AdminLoginResponse).session_token;
  };

  const createAdminApp = ({
    auditRepository,
    userRepository
  }: {
    auditRepository?: MemoryAuditRepository;
    userRepository: MemoryUserRepository;
  }) =>
    createApp({
      adminBootstrapPasswordHash:
        "1:AQEBAQEBAQEBAQEBAQEBAQ:-niO1HggQYX5120bMdQ1NLtflreXdKdYKUoUQe1oPdI",
      adminWhitelist: ["admin@example.test"],
      adminRepository: new MemoryAdminRepository({
        adminUsers: [{ email: "admin@example.test", id: "admin_1", status: "active" }]
      }),
      auditRepository,
      managementApiToken: "",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      userRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

  it("reissues a one-time activation url for a provisioned user and expires the old link", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const auditRepository = new MemoryAuditRepository();
    const app = createAdminApp({ auditRepository, userRepository });
    const sessionToken = await loginAdmin(app);

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "lawyer@acme.test",
      displayName: "Lawyer"
    });

    const response = await app.request(
      `https://idp.example.test/admin/tenants/tenant_acme/users/${provisioned.user.id}/reissue-activation`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${sessionToken}` }
      }
    );

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      activation_url: string;
      invitation_token: string;
      user: { id: string; status: string };
    };
    expect(body.user.id).toBe(provisioned.user.id);
    expect(body.invitation_token).not.toBe(provisioned.invitationToken);
    expect(body.activation_url).toContain(`token=${body.invitation_token}`);

    // 旧链接作废：激活按过期处理；新链接可激活
    const stale = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invitation_token: provisioned.invitationToken,
        email: "lawyer@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });
    expect(stale.status).toBe(400);
    expect(await stale.json()).toEqual({ error: "invitation_expired" });

    const activated = await app.request("https://idp.example.test/activate-account", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        invitation_token: body.invitation_token,
        email: "lawyer@acme.test",
        password: "CorrectHorseBatteryStaple!42"
      })
    });
    expect(activated.status).toBe(200);

    const resentEvent = auditRepository
      .listEvents()
      .find((event) => event.eventType === "user.activation.resent");
    expect(resentEvent).toMatchObject({
      actorType: "admin_user",
      actorId: "admin_1",
      tenantId: "tenant_acme",
      targetType: "user",
      targetId: provisioned.user.id
    });
    expect(JSON.stringify(resentEvent?.payload ?? {})).not.toContain(body.invitation_token);
    expect(JSON.stringify(resentEvent?.payload ?? {})).not.toContain("activation_url");
  });

  it("returns 409 for an already-activated user and 404 for a missing user", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createAdminApp({ userRepository });
    const sessionToken = await loginAdmin(app);

    const provisioned = await provisionUser({
      userRepository,
      tenantId: "tenant_acme",
      email: "done@acme.test",
      displayName: "Done"
    });
    await activateUser({
      email: provisioned.user.email,
      userRepository,
      invitationToken: provisioned.invitationToken,
      password: "CorrectHorseBatteryStaple!42"
    });

    const conflicted = await app.request(
      `https://idp.example.test/admin/tenants/tenant_acme/users/${provisioned.user.id}/reissue-activation`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${sessionToken}` }
      }
    );
    expect(conflicted.status).toBe(409);
    expect(await conflicted.json()).toEqual({ error: "invalid_state" });

    const missing = await app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/users/user_missing/reissue-activation",
      {
        method: "POST",
        headers: { authorization: `Bearer ${sessionToken}` }
      }
    );
    expect(missing.status).toBe(404);
    expect(await missing.json()).toEqual({ error: "user_not_found" });
  });

  it("requires admin auth for reissue-activation", async () => {
    const userRepository = new MemoryUserRepository({ policies: [tenantPolicy] });
    const app = createAdminApp({ userRepository });

    const response = await app.request(
      "https://idp.example.test/admin/tenants/tenant_acme/users/user_x/reissue-activation",
      { method: "POST" }
    );
    expect(response.status).toBe(401);
  });
});

describe("tenant browser sign-out", () => {
  const endpoint = "https://auth.example.test/t/acme/logout";
  async function fixture(tenantId = "tenant_acme") {
    const sessions = new MemoryUserSessionRepository();
    const { sessionToken } = await createBrowserSession({ sessionRepository: sessions, tenantId, userId: "previous" });
    const app = createApp({
      adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository: createTenantRepositoryWithAcmeTenant(),
      browserSessionRepository: sessions, clientRepository: new MemoryClientRepository([activationClient()]),
      totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32)
    });
    const request = (origin: string, method = "POST") => app.request(endpoint + "?next=https://other.example.test", {
      method, headers: { origin, cookie: "user_session=" + sessionToken }
    });
    return { request, read: () => authenticateBrowserSession({sessionRepository: sessions, sessionToken}) };
  }
  it("expires the browser cookie and invalidates the server session, with a fixed return path", async () => {
    const { request, read } = await fixture();
    expect((await request("https://other.example.test")).status).toBe(403);
    expect(await read()).not.toBeNull();
    const response = await request("https://app.example.test");
    expect(response.status).toBe(303);
    expect(response.headers.get("location")).toBe("https://app.example.test/auth/login?signedOut=1");
    expect(response.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(await read()).toBeNull();
  });
  it("requires confirmation for native browser navigation", async () => {
    const { request, read } = await fixture();
    expect(await (await request("", "GET")).text()).toContain("<form");
    expect(await read()).not.toBeNull();
    expect((await request("https://auth.example.test")).status).toBe(200);
    expect(await read()).toBeNull();
  });
  it("preserves another tenant's login", async () => {
    const { request, read } = await fixture("other");
    expect((await request("https://app.example.test")).headers.has("set-cookie")).toBe(false);
    expect(await read()).not.toBeNull();
  });
});
