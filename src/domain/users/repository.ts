import type {
  PasswordCredential,
  TenantAuthMethodPolicy,
  User,
  UserInvitation
} from "./types";

export interface CreateProvisionedUserWithInvitationInput {
  invitation: UserInvitation;
  cancellation?: UserInvitation;
  user: User;
}

/** agent 账号没有激活邀请，开户即 active；调用方负责保证 user.kind 为 "agent"。 */
export interface CreateAgentUserInput {
  user: User;
}

export interface ReissueActivationInvitationInput {
  invitation: UserInvitation;
  now: Date;
  tenantId: string;
  userId: string;
}

export type ReissueActivationInvitationResult =
  | {
      kind: "reissued";
      user: User;
    }
  | {
      kind: "not_found";
    }
  | {
      kind: "not_provisioned";
    };

export interface ActivateUserByInvitationTokenInput {
  createPasswordHash: () => Promise<string>;
  /** 激活链接只允许被邀请邮箱使用；仓储在消费 invitation 前核对。 */
  expectedEmail: string;
  tokenHash: string;
  now: Date;
}

export type ActivateUserByInvitationTokenResult =
  | {
      kind: "activated";
      credential: PasswordCredential;
      invitation: UserInvitation;
      user: User;
    }
  | {
      kind: "not_found";
    }
  | {
      kind: "already_used";
    }
  | {
      kind: "expired";
    }
  | {
      kind: "user_disabled";
    }
  | {
      kind: "email_mismatch";
    }
  | {
      kind: "already_initialized";
    };

export interface UserRepository {
  activateUserByInvitationToken(
    input: ActivateUserByInvitationTokenInput
  ): Promise<ActivateUserByInvitationTokenResult>;
  createAgentUser(input: CreateAgentUserInput): Promise<void>;
  createProvisionedUserWithInvitation(input: CreateProvisionedUserWithInvitationInput): Promise<void>;
  cancelProvisionedUser(tenantId: string, tokenHash: string): Promise<{ userId: string } | "reserved" | "absent" | "not_provisioned">;
  cancelProvisionedUserById(tenantId: string, userId: string): Promise<{ userId: string } | "absent" | "not_provisioned">;
  hasUnconsumedInvitation(tenantId: string, userId: string): Promise<boolean>;
  findActivationInvitation(tenantId: string, userId: string, tokenHash: string):
    Promise<Pick<UserInvitation, "expiresAt" | "consumedAt"> | null>;
  findAuthMethodPolicyByTenantId(tenantId: string): Promise<TenantAuthMethodPolicy | null>;
  findPasswordCredentialByUserId(
    tenantId: string,
    userId: string
  ): Promise<PasswordCredential | null>;
  findUserByEmail(tenantId: string, email: string): Promise<User | null>;
  findUserById(tenantId: string, userId: string): Promise<User | null>;
  findUserByUsername(tenantId: string, username: string): Promise<User | null>;
  listByTenantId(tenantId: string): Promise<User[]>;
  reissueActivationInvitation(
    input: ReissueActivationInvitationInput
  ): Promise<ReissueActivationInvitationResult>;
  /** Server-only constrained expiry CAS. Does not grant general user.write. */
  disableMatchingTestKitUser?(tenantId: string, id: string, creator: string, email: string): Promise<boolean>;
  updateUser(user: User): Promise<void>;
  upsertPasswordCredential(credential: PasswordCredential): Promise<void>;
}
