import type {
  ActivateUserByInvitationTokenInput,
  ActivateUserByInvitationTokenResult,
  CreateAgentUserInput,
  CreateProvisionedUserWithInvitationInput,
  ReissueActivationInvitationInput,
  ReissueActivationInvitationResult,
  UserRepository
} from "../../../domain/users/repository";
import type {
  PasswordCredential,
  TenantAuthMethodPolicy,
  User,
  UserInvitation
} from "../../../domain/users/types";

export class MemoryUserRepository implements UserRepository {
  private readonly provisionProofs = new Set<string>();
  private readonly invitations: UserInvitation[];
  private readonly passwordCredentials: PasswordCredential[];
  private readonly policies: TenantAuthMethodPolicy[];
  private readonly users: User[];

  constructor({
    failActivationCommit = false,
    failProvisionCommit = false,
    invitations = [],
    passwordCredentials = [],
    policies = [],
    users = []
  }: {
    failActivationCommit?: boolean;
    failProvisionCommit?: boolean;
    invitations?: UserInvitation[];
    passwordCredentials?: PasswordCredential[];
    policies?: TenantAuthMethodPolicy[];
    users?: User[];
  } = {}) {
    this.failActivationCommit = failActivationCommit;
    this.failProvisionCommit = failProvisionCommit;
    this.invitations = [...invitations];
    this.passwordCredentials = [...passwordCredentials];
    this.policies = [...policies];
    this.users = [...users];
  }

  private readonly failActivationCommit: boolean;
  private readonly failProvisionCommit: boolean;

  async activateUserByInvitationToken({
    createPasswordHash,
    expectedEmail,
    now,
    tokenHash
  }: ActivateUserByInvitationTokenInput): Promise<ActivateUserByInvitationTokenResult> {
    const index = this.invitations.findIndex((invitation) =>
      invitation.tokenHash === tokenHash && invitation.purpose === "account_activation"
    );

    if (index === -1) {
      return {
        kind: "not_found"
      };
    }

    const invitation = this.invitations[index];

    if (invitation === undefined) {
      return {
        kind: "not_found"
      };
    }

    if (invitation.consumedAt !== null) {
      return {
        kind: "already_used"
      };
    }

    if (new Date(invitation.expiresAt).getTime() <= now.getTime()) {
      return {
        kind: "expired"
      };
    }

    const userIndex = this.users.findIndex(
      (user) => user.tenantId === invitation.tenantId && user.id === invitation.userId
    );
    const user = this.users[userIndex];

    if (user === undefined) {
      return {
        kind: "not_found"
      };
    }

    if (user.email.trim().toLowerCase() !== expectedEmail.trim().toLowerCase()) {
      return {
        kind: "email_mismatch"
      };
    }

    if (user.status === "disabled") {
      return {
        kind: "user_disabled"
      };
    }

    const existingCredentialIndex = this.passwordCredentials.findIndex(
      (credential) =>
        credential.tenantId === invitation.tenantId && credential.userId === invitation.userId
    );

    if (user.status !== "provisioned" || existingCredentialIndex !== -1) {
      return {
        kind: "already_initialized"
      };
    }

    if (this.failActivationCommit) {
      throw new Error("simulated activation commit failure");
    }

    const updatedAt = now.toISOString();
    const passwordHash = await createPasswordHash();
    const consumedInvitation: UserInvitation = {
      ...invitation,
      consumedAt: updatedAt
    };
    const activatedUser: User = {
      ...user,
      emailVerified: true,
      status: "active",
      updatedAt
    };
    const credential: PasswordCredential = {
      id: crypto.randomUUID(),
      tenantId: user.tenantId,
      userId: user.id,
      passwordHash,
      createdAt: updatedAt,
      updatedAt
    };

    this.invitations[index] = consumedInvitation;
    this.users[userIndex] = activatedUser;
    this.passwordCredentials.push(credential);

    return {
      kind: "activated",
      credential,
      invitation: consumedInvitation,
      user: activatedUser
    };
  }

  async createAgentUser({ user }: CreateAgentUserInput): Promise<void> {
    this.assertUserUnique(user);

    this.users.push(user);
  }

  async createProvisionedUserWithInvitation({
    cancellation,
    invitation,
    user
  }: CreateProvisionedUserWithInvitationInput): Promise<void> {
    this.assertUserUnique(user);

    if (this.failProvisionCommit) {
      throw new Error("simulated provision commit failure");
    }

    if (cancellation) {
      const key = JSON.stringify([user.tenantId, cancellation.tokenHash]);
      if (this.provisionProofs.has(key)) throw new Error("provision proof already exists");
      this.provisionProofs.add(key);
    }
    this.users.push(user);
    this.invitations.push(invitation);
    if (cancellation) this.invitations.push(cancellation);
  }

  async cancelProvisionedUser(tenantId: string, tokenHash: string) {
    const key = JSON.stringify([tenantId, tokenHash]);
    const reserved = !this.provisionProofs.has(key);
    this.provisionProofs.add(key);
    const proof = this.invitations.find((invitation) =>
      invitation.tenantId === tenantId && invitation.tokenHash === tokenHash && invitation.purpose === "provision_cancellation"
    );
    if (!proof) return reserved ? "reserved" : "absent";
    const index = this.users.findIndex((user) => user.tenantId === tenantId && user.id === proof.userId);
    const user = this.users[index];
    if (!user || (user.status !== "provisioned" && user.status !== "disabled") || user.kind === "agent" || user.emailVerified) return "not_provisioned";
    this.users.splice(index, 1);
    for (let i = this.invitations.length - 1; i >= 0; i--) {
      const invitation = this.invitations[i];
      if (invitation?.tenantId === tenantId && invitation.userId === user.id) this.invitations.splice(i, 1);
    }
    return { userId: user.id };
  }

  async cancelProvisionedUserById(tenantId: string, userId: string) {
    const index = this.users.findIndex((user) => user.tenantId === tenantId && user.id === userId);
    const user = this.users[index];
    if (!user) return "absent" as const;
    if ((user.status !== "provisioned" && user.status !== "disabled") || user.kind === "agent" || user.emailVerified) {
      return "not_provisioned" as const;
    }
    this.users.splice(index, 1);
    for (let i = this.invitations.length - 1; i >= 0; i--) {
      const invitation = this.invitations[i];
      if (invitation?.tenantId === tenantId && invitation.userId === user.id) this.invitations.splice(i, 1);
    }
    return { userId: user.id };
  }

  private assertUserUnique(user: User): void {
    if (this.users.some((storedUser) => storedUser.tenantId === user.tenantId && storedUser.email === user.email)) {
      throw new Error(`user email already exists for tenant: ${user.tenantId}`);
    }

    if (
      user.username !== null &&
      this.users.some(
        (storedUser) => storedUser.tenantId === user.tenantId && storedUser.username === user.username
      )
    ) {
      throw new Error(`username already exists for tenant: ${user.tenantId}`);
    }
  }

  async hasUnconsumedInvitation(tenantId: string, userId: string) {
    return this.invitations.some(row => row.userId === userId && row.tenantId === tenantId &&
      row.purpose === "account_activation" && row.consumedAt === null);
  }

  async findActivationInvitation(tenantId: string, userId: string, tokenHash: string) {
    const invitation = this.invitations.find((entry) => entry.tenantId === tenantId &&
      entry.userId === userId && entry.tokenHash === tokenHash && entry.purpose === "account_activation");
    return invitation ? { expiresAt: invitation.expiresAt, consumedAt: invitation.consumedAt } : null;
  }

  async findAuthMethodPolicyByTenantId(tenantId: string): Promise<TenantAuthMethodPolicy | null> {
    return this.policies.find((policy) => policy.tenantId === tenantId) ?? null;
  }

  async findPasswordCredentialByUserId(
    tenantId: string,
    userId: string
  ): Promise<PasswordCredential | null> {
    return (
      this.passwordCredentials.find(
        (credential) => credential.tenantId === tenantId && credential.userId === userId
      ) ?? null
    );
  }

  async findUserByEmail(tenantId: string, email: string): Promise<User | null> {
    return this.users.find((user) => user.tenantId === tenantId && user.email === email) ?? null;
  }

  async findUserById(tenantId: string, userId: string): Promise<User | null> {
    return this.users.find((user) => user.tenantId === tenantId && user.id === userId) ?? null;
  }

  async findUserByUsername(tenantId: string, username: string): Promise<User | null> {
    return this.users.find((user) => user.tenantId === tenantId && user.username === username) ?? null;
  }

  async listByTenantId(tenantId: string): Promise<User[]> {
    return this.users.filter((user) => user.tenantId === tenantId);
  }

  listInvitations(): UserInvitation[] {
    return [...this.invitations];
  }

  listUsers(): User[] {
    return [...this.users];
  }

  async reissueActivationInvitation({
    invitation,
    now,
    tenantId,
    userId
  }: ReissueActivationInvitationInput): Promise<ReissueActivationInvitationResult> {
    const user = this.users.find(
      (storedUser) => storedUser.tenantId === tenantId && storedUser.id === userId
    );

    if (user === undefined) {
      return { kind: "not_found" };
    }

    if (user.status !== "provisioned") {
      return { kind: "not_provisioned" };
    }

    const nowIso = now.toISOString();

    this.invitations.forEach((storedInvitation, index) => {
      if (
        storedInvitation.tenantId === tenantId &&
        storedInvitation.userId === userId &&
        storedInvitation.purpose === "account_activation" &&
        storedInvitation.consumedAt === null
      ) {
        this.invitations[index] = { ...storedInvitation, expiresAt: nowIso };
      }
    });

    this.invitations.push(invitation);

    return {
      kind: "reissued",
      user
    };
  }

  async disableMatchingTestKitUser(tenantId: string, id: string, creator: string, email: string): Promise<boolean> {
    const i = this.users.findIndex(u => u.tenantId === tenantId && u.id === id && u.kind !== "agent"
      && u.testOrigin === "test-kit" && u.createdByPrincipal === creator && u.email === email);
    if (i < 0) return false;
    if (this.users[i].status !== "disabled") this.users[i] = { ...this.users[i], status: "disabled", updatedAt: new Date().toISOString() };
    return true;
  }

  async updateUser(user: User): Promise<void> {
    const index = this.users.findIndex(
      (storedUser) => storedUser.tenantId === user.tenantId && storedUser.id === user.id
    );

    if (index === -1) {
      throw new Error(`user not found: ${user.id}`);
    }

    this.users[index] = user;
  }

  async upsertPasswordCredential(credential: PasswordCredential): Promise<void> {
    const index = this.passwordCredentials.findIndex(
      (storedCredential) =>
        storedCredential.tenantId === credential.tenantId && storedCredential.userId === credential.userId
    );

    if (index === -1) {
      this.passwordCredentials.push(credential);
      return;
    }

    this.passwordCredentials[index] = credential;
  }
}
