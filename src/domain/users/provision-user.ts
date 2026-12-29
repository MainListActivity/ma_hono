import { sha256Base64Url } from "../../lib/hash";
import type { UserRepository } from "./repository";
import type { User, UserInvitation } from "./types";

const defaultInvitationTtlMs = 24 * 60 * 60 * 1000;

const createOpaqueToken = () => crypto.randomUUID().replaceAll("-", "");

const normalizeEmail = (email: string) => email.trim().toLowerCase();

const normalizeUsername = (username: string | null | undefined) => {
  if (username === undefined || username === null) {
    return null;
  }

  const normalized = username.trim().toLowerCase();

  return normalized.length > 0 ? normalized : null;
};

export const provisionUser = async ({
  activation,
  cancellationTokenHash,
  createdByPrincipal = null,
  displayName,
  email,
  invitationTtlMs = defaultInvitationTtlMs,
  now = new Date(),
  tenantId,
  testOrigin = null,
  userRepository,
  username
}: {
  activation?: { userId: string; token: string };
  cancellationTokenHash?: string;
  createdByPrincipal?: string | null;
  displayName: string;
  email: string;
  invitationTtlMs?: number;
  now?: Date;
  tenantId: string;
  testOrigin?: string | null;
  userRepository: UserRepository;
  username?: string | null;
}): Promise<{
  invitation: UserInvitation;
  invitationToken: string;
  user: User;
}> => {
  const createdAt = now.toISOString();
  const user: User = {
    id: activation?.userId ?? crypto.randomUUID(),
    tenantId,
    email: normalizeEmail(email),
    emailVerified: false,
    username: normalizeUsername(username),
    displayName: displayName.trim(),
    status: "provisioned",
    kind: "human",
    testOrigin,
    createdByPrincipal,
    createdAt,
    updatedAt: createdAt
  };
  const invitationToken = activation?.token ?? createOpaqueToken();
  const invitation: UserInvitation = {
    id: crypto.randomUUID(),
    tenantId,
    userId: user.id,
    tokenHash: await sha256Base64Url(invitationToken),
    purpose: "account_activation",
    expiresAt: new Date(now.getTime() + invitationTtlMs).toISOString(),
    consumedAt: null,
    createdAt
  };

  await userRepository.createProvisionedUserWithInvitation({
    invitation,
    cancellation: cancellationTokenHash ? {
      ...invitation,
      id: crypto.randomUUID(),
      tokenHash: cancellationTokenHash,
      purpose: "provision_cancellation"
    } : undefined,
    user
  });

  return {
    invitation,
    invitationToken,
    user
  };
};

/**
 * 开设 agent 账号：机器身份，没有密码与激活邀请，开户即 active。
 * agent 不能作为人登录（密码、magic link、passkey 均拒绝），令牌只能经换发获得。
 */
export const provisionAgentUser = async ({
  createdByPrincipal = null,
  displayName,
  email,
  now = new Date(),
  tenantId,
  testOrigin = null,
  userId,
  userRepository,
  username
}: {
  createdByPrincipal?: string | null;
  displayName: string;
  email: string;
  now?: Date;
  tenantId: string;
  testOrigin?: string | null;
  /** 服务端派生的稳定主体 id（合成 Agent 入职用）；缺省随机生成。 */
  userId?: string;
  userRepository: UserRepository;
  username?: string | null;
}): Promise<{ user: User }> => {
  const createdAt = now.toISOString();
  const user: User = {
    id: userId ?? crypto.randomUUID(),
    tenantId,
    email: normalizeEmail(email),
    emailVerified: false,
    username: normalizeUsername(username),
    displayName: displayName.trim(),
    status: "active",
    kind: "agent",
    testOrigin,
    createdByPrincipal,
    createdAt,
    updatedAt: createdAt
  };

  await userRepository.createAgentUser({ user });

  return { user };
};

export type ReissueUserActivationResult =
  | {
      ok: true;
      invitation: UserInvitation;
      invitationToken: string;
      user: User;
    }
  | {
      ok: false;
      reason: "user_not_found" | "user_not_provisioned";
    };

// Keep an existing link usable when the provider declines the message.
// Only an explicitly invited human may rotate a link through the public form.
export async function mailReplacementInvitation(
  repository: UserRepository, tenantId: string, user: User,
  deliver: (token: string) => Promise<"sent" | "failed" | "suppressed">,
  privateRecipient?: string
) {
  const privateTest = user.testOrigin === "test-kit" && !!privateRecipient && user.email === privateRecipient;
  if (user.tenantId !== tenantId || user.status !== "provisioned" || user.kind === "agent" ||
      (user.testOrigin && !privateTest) || (user.expiresAt && Date.parse(user.expiresAt) <= Date.now()) ||
      !await repository.hasUnconsumedInvitation(tenantId, user.id)) return "ineligible";
  const token = createOpaqueToken();
  const delivery = await deliver(token);
  if (delivery !== "sent") return delivery;
  const result = await reissueUserActivation({ userRepository: repository, tenantId, userId: user.id, invitationToken: token });
  return result.ok ? "sent" : "ineligible";
}

export const reissueUserActivation = async ({
  invitationToken = createOpaqueToken(),
  invitationTtlMs = defaultInvitationTtlMs,
  now = new Date(),
  tenantId,
  userId,
  userRepository
}: {
  invitationTtlMs?: number;
  now?: Date;
  tenantId: string;
  userId: string;
  userRepository: UserRepository;
  invitationToken?: string;
}): Promise<ReissueUserActivationResult> => {
  const createdAt = now.toISOString();
  const invitation: UserInvitation = {
    id: crypto.randomUUID(),
    tenantId,
    userId,
    tokenHash: await sha256Base64Url(invitationToken),
    purpose: "account_activation",
    expiresAt: new Date(now.getTime() + invitationTtlMs).toISOString(),
    consumedAt: null,
    createdAt
  };

  const result = await userRepository.reissueActivationInvitation({
    invitation,
    now,
    tenantId,
    userId
  });

  if (result.kind === "not_found") {
    return { ok: false, reason: "user_not_found" };
  }

  if (result.kind === "not_provisioned") {
    return { ok: false, reason: "user_not_provisioned" };
  }

  return {
    ok: true,
    invitation,
    invitationToken,
    user: result.user
  };
};
