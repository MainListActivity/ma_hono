import { encodeBase64Url } from "../../lib/base64url";
import { sha256Base64Url } from "../../lib/hash";
import { MCP_REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS } from "../clients/types";
import type { AccessTokenRevocationRepository } from "../tokens/access-token-revocation-repository";
import type { RefreshTokenRepository } from "../tokens/refresh-token-repository";
import type { BrowserSessionRepository } from "../authentication/repository";
import { isUserExpired } from "../users/expired-user-purge";
import { provisionAgentUser } from "../users/provision-user";
import type { UserRepository } from "../users/repository";
import type { User } from "../users/types";
import type { AccessTokenIssuanceRepository, CloudAgentRepository } from "./repository";
import type {
  CloudAgentIdentityBinding,
  CloudAgentLoginGrant,
  CloudAgentSessionRecord
} from "./types";

/** 单次免密登录网址的有效期：600 秒（10 分钟）。 */
export const CLOUD_AGENT_LOGIN_LINK_TTL_SECONDS = 600;
/**
 * 云 Agent 浏览器会话寿命与受管 MCP 默认刷新绝对期（90 天）对齐，
 * 避免会话在 30 天默认寿命处截断仍有效的 refresh 凭据；普通人类会话默认寿命不变。
 */
export const CLOUD_AGENT_BROWSER_SESSION_LIFETIME_MS =
  MCP_REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS * 1000;
export const CLOUD_AGENT_IDENTITY_KEY_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/u;

export const isValidCloudAgentIdentityKey = (value: string): boolean =>
  CLOUD_AGENT_IDENTITY_KEY_PATTERN.test(value);

export const deriveCloudAgentUserId = async (
  tenantId: string,
  identityKey: string
): Promise<string> => {
  const digest = await sha256Base64Url(`cloud-agent\u0000${tenantId}\u0000${identityKey}`);
  return `agent_${digest.slice(0, 32)}`;
};

export const deriveCloudAgentEmail = async (
  tenantId: string,
  identityKey: string
): Promise<string> => {
  const digest = await sha256Base64Url(`cloud-agent-email\u0000${tenantId}\u0000${identityKey}`);
  return `agent-${digest.slice(0, 24).toLowerCase()}@cloud-agent.invalid`;
};

export type ProvisionCloudAgentIdentityResult =
  | { kind: "created" | "reused"; binding: CloudAgentIdentityBinding; user: User }
  | { kind: "conflict" };

/**
 * 幂等创建或复用独立合成 Agent 用户。
 * 只按 (tenant, identityKey) 绑定；绝不按 display_name / email 查找或接管真实账号。
 * 邮箱由服务端确定性派生，调用方不能指定；不会写入任何密码凭据。
 */
export const provisionCloudAgentIdentity = async ({
  cloudAgentRepository,
  createdByPrincipal = null,
  displayName,
  identityKey,
  now = new Date(),
  tenantId,
  userRepository
}: {
  cloudAgentRepository: CloudAgentRepository;
  createdByPrincipal?: string | null;
  displayName?: string | null;
  identityKey: string;
  now?: Date;
  tenantId: string;
  userRepository: UserRepository;
}): Promise<ProvisionCloudAgentIdentityResult> => {
  const existing = await cloudAgentRepository.findBinding(tenantId, identityKey);
  if (existing !== null) {
    const user = await userRepository.findUserById(tenantId, existing.userId);
    if (user === null || user.kind !== "agent") {
      return { kind: "conflict" };
    }
    return { kind: "reused", binding: existing, user };
  }

  const userId = await deriveCloudAgentUserId(tenantId, identityKey);
  const email = await deriveCloudAgentEmail(tenantId, identityKey);

  // 不得接管真实账号：派生邮箱若已被其他用户（或非 agent）占用，一律拒绝。
  const byEmail = await userRepository.findUserByEmail(tenantId, email);
  if (byEmail !== null && (byEmail.id !== userId || byEmail.kind !== "agent")) {
    return { kind: "conflict" };
  }
  const byId = await userRepository.findUserById(tenantId, userId);
  if (byId !== null && byId.kind !== "agent") {
    return { kind: "conflict" };
  }

  const createdAt = now.toISOString();
  let user: User;
  if (byId !== null) {
    user = byId;
  } else {
    try {
      const provisioned = await provisionAgentUser({
        userId,
        userRepository,
        tenantId,
        email,
        displayName: displayName?.trim() || identityKey,
        createdByPrincipal
      });
      user = provisioned.user;
    } catch {
      // 并发创建：唯一约束仲裁后重读；仅当同一稳定主体已落库才复用。
      const racedUser = await userRepository.findUserById(tenantId, userId);
      const racedBinding = await cloudAgentRepository.findBinding(tenantId, identityKey);
      if (racedUser !== null && racedUser.kind === "agent") {
        let binding = racedBinding;
        if (binding === null) {
          binding = { tenantId, identityKey, userId, createdAt };
          try {
            await cloudAgentRepository.createBinding(binding);
          } catch {
            binding = await cloudAgentRepository.findBinding(tenantId, identityKey);
          }
        }
        if (binding !== null && binding.userId === userId) {
          return { kind: "reused", binding, user: racedUser };
        }
      }
      return { kind: "conflict" };
    }
  }

  const binding: CloudAgentIdentityBinding = { tenantId, identityKey, userId: user.id, createdAt };
  try {
    await cloudAgentRepository.createBinding(binding);
  } catch {
    const winner = await cloudAgentRepository.findBinding(tenantId, identityKey);
    if (winner !== null && winner.userId === user.id) {
      return { kind: "reused", binding: winner, user };
    }
    return { kind: "conflict" };
  }
  return { kind: "created", binding, user };
};

export const validateCloudAgentDestination = (
  destination: string,
  allowedOrigins: readonly string[]
): string | null => {
  let url: URL;
  try {
    url = new URL(destination);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" || url.username.length > 0 || url.password.length > 0) {
    return null;
  }
  if (!allowedOrigins.includes(url.origin)) {
    return null;
  }
  return url.toString();
};

export type IssueCloudAgentLoginLinkResult =
  | { kind: "issued"; grant: CloudAgentLoginGrant; code: string }
  | { kind: "not_found" }
  | { kind: "user_unavailable" }
  | { kind: "destination_not_allowed" };

export const issueCloudAgentLoginLink = async ({
  allowedOrigins,
  cloudAgentRepository,
  destination,
  identityKey,
  issuerId,
  issuerType,
  now = new Date(),
  tenantId,
  userRepository
}: {
  allowedOrigins: readonly string[];
  cloudAgentRepository: CloudAgentRepository;
  destination: string;
  identityKey: string;
  issuerId: string;
  issuerType: string;
  now?: Date;
  tenantId: string;
  userRepository: UserRepository;
}): Promise<IssueCloudAgentLoginLinkResult> => {
  const binding = await cloudAgentRepository.findBinding(tenantId, identityKey);
  if (binding === null) {
    return { kind: "not_found" };
  }
  const normalizedDestination = validateCloudAgentDestination(destination, allowedOrigins);
  if (normalizedDestination === null) {
    return { kind: "destination_not_allowed" };
  }
  const user = await userRepository.findUserById(tenantId, binding.userId);
  if (
    user === null ||
    user.kind !== "agent" ||
    user.status !== "active" ||
    isUserExpired(user, now)
  ) {
    return { kind: "user_unavailable" };
  }
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  const code = encodeBase64Url(bytes);
  const grant: CloudAgentLoginGrant = {
    id: `alg_${crypto.randomUUID()}`,
    tenantId,
    userId: user.id,
    identityKey,
    issuerType,
    issuerId,
    destination: normalizedDestination,
    codeHash: await sha256Base64Url(code),
    expiresAt: new Date(now.getTime() + CLOUD_AGENT_LOGIN_LINK_TTL_SECONDS * 1000).toISOString(),
    consumedAt: null,
    createdAt: now.toISOString()
  };
  await cloudAgentRepository.createLoginGrant(grant);
  return { kind: "issued", grant, code };
};

export type ResolveCloudAgentLoginLinkResult =
  | { kind: "ok"; grant: CloudAgentLoginGrant }
  | { kind: "missing" | "invalid" | "expired" | "already_used" | "tenant_mismatch" };

export const resolveCloudAgentLoginLink = async ({
  cloudAgentRepository,
  code,
  now = new Date(),
  tenantId
}: {
  cloudAgentRepository: CloudAgentRepository;
  code: string;
  now?: Date;
  tenantId?: string;
}): Promise<ResolveCloudAgentLoginLinkResult> => {
  const normalized = code.trim();
  if (!/^[A-Za-z0-9_-]{40,64}$/u.test(normalized)) {
    return { kind: "invalid" };
  }
  const grant = await cloudAgentRepository.findLoginGrantByCodeHash(
    await sha256Base64Url(normalized)
  );
  if (grant === null) {
    return { kind: "invalid" };
  }
  if (tenantId !== undefined && tenantId.length > 0 && tenantId !== grant.tenantId) {
    return { kind: "tenant_mismatch" };
  }
  if (grant.consumedAt !== null) {
    return { kind: "already_used" };
  }
  if (Date.parse(grant.expiresAt) <= now.getTime()) {
    return { kind: "expired" };
  }
  return { kind: "ok", grant };
};

export type ConsumeCloudAgentLoginLinkResult =
  | { kind: "consumed"; grant: CloudAgentLoginGrant; user: User }
  | {
      kind: "invalid" | "expired" | "already_used" | "tenant_mismatch" | "user_unavailable";
    };

export const consumeCloudAgentLoginLink = async ({
  cloudAgentRepository,
  code,
  now = new Date(),
  tenantId,
  userRepository
}: {
  cloudAgentRepository: CloudAgentRepository;
  code: string;
  now?: Date;
  tenantId?: string;
  userRepository: UserRepository;
}): Promise<ConsumeCloudAgentLoginLinkResult> => {
  const resolved = await resolveCloudAgentLoginLink({
    cloudAgentRepository,
    code,
    now,
    ...(tenantId === undefined ? {} : { tenantId })
  });
  if (resolved.kind !== "ok") {
    return { kind: resolved.kind === "missing" ? "invalid" : resolved.kind };
  }
  const { grant } = resolved;
  const user = await userRepository.findUserById(grant.tenantId, grant.userId);
  if (
    user === null ||
    user.kind !== "agent" ||
    user.status !== "active" ||
    isUserExpired(user, now)
  ) {
    return { kind: "user_unavailable" };
  }
  const consumedAt = now.toISOString();
  // 原子单次消费：并发第二个请求只会得到 false。
  const consumed = await cloudAgentRepository.consumeLoginGrant(grant.id, consumedAt);
  if (!consumed) {
    return { kind: "already_used" };
  }
  return { kind: "consumed", grant: { ...grant, consumedAt }, user };
};

export interface RevokeCloudAgentSessionDeps {
  accessTokenIssuanceRepository: AccessTokenIssuanceRepository;
  accessTokenRevocationRepository: Pick<AccessTokenRevocationRepository, "revoke">;
  actorId: string;
  browserSessionRepository: BrowserSessionRepository;
  cloudAgentRepository: CloudAgentRepository;
  now?: Date;
  refreshTokenRepository: Pick<
    RefreshTokenRepository,
    "consumeActiveByBrowserSessionId" | "consumeActiveByUserId"
  >;
}

const revokeAccessIssuances = async (
  accessTokenIssuanceRepository: AccessTokenIssuanceRepository,
  accessTokenRevocationRepository: Pick<AccessTokenRevocationRepository, "revoke">,
  records: Awaited<ReturnType<AccessTokenIssuanceRepository["listActiveBySession"]>>,
  revokedAt: string
) => {
  for (const issuance of records) {
    await accessTokenRevocationRepository.revoke({
      id: crypto.randomUUID(),
      tenantId: issuance.tenantId,
      clientId: issuance.clientId,
      tokenHash: issuance.tokenHash,
      expiresAt: issuance.expiresAt,
      revokedAt
    });
  }
  return records.length;
};

export type RevokeCloudAgentSessionResult =
  | { kind: "not_found" }
  | {
      kind: "revoked";
      session: CloudAgentSessionRecord;
      refreshTokensRevoked: number;
      accessTokensRevoked: number;
      loginGrantsInvalidated: number;
    };

// 管理端吊销必须同时结束浏览器会话；生命周期存储的注销语义由 BrowserSessionRepository.endCurrent 提供。
const endBrowserSessionIfPresent = async (
  browserSessionRepository: BrowserSessionRepository,
  session: CloudAgentSessionRecord,
  tenantId: string
): Promise<void> => {
  const result = await browserSessionRepository.endCurrent(
    session.sessionTokenHash,
    tenantId,
    "logout"
  );
  if (result === "foreign") {
    throw new Error("cloud agent browser session tenant mismatch");
  }
};

export const revokeCloudAgentSession = async ({
  accessTokenIssuanceRepository,
  accessTokenRevocationRepository,
  actorId,
  browserSessionRepository,
  cloudAgentRepository,
  now = new Date(),
  refreshTokenRepository,
  sessionId,
  tenantId
}: RevokeCloudAgentSessionDeps & {
  sessionId: string;
  tenantId: string;
}): Promise<RevokeCloudAgentSessionResult> => {
  const session = await cloudAgentRepository.findSession(tenantId, sessionId);
  if (session === null) {
    return { kind: "not_found" };
  }
  const revokedAt = now.toISOString();
  await cloudAgentRepository.revokeSession(tenantId, sessionId, revokedAt, actorId, "admin_revoke");
  await endBrowserSessionIfPresent(browserSessionRepository, session, tenantId);
  const refreshTokensRevoked = await refreshTokenRepository.consumeActiveByBrowserSessionId(
    tenantId,
    sessionId,
    revokedAt
  );
  const issuances = await accessTokenIssuanceRepository.listActiveBySession(
    tenantId,
    sessionId,
    revokedAt
  );
  const accessTokensRevoked = await revokeAccessIssuances(
    accessTokenIssuanceRepository,
    accessTokenRevocationRepository,
    issuances,
    revokedAt
  );
  const loginGrantsInvalidated =
    await cloudAgentRepository.invalidateUnconsumedLoginGrants(
      tenantId,
      session.userId,
      revokedAt
    );
  return {
    kind: "revoked",
    session,
    refreshTokensRevoked,
    accessTokensRevoked,
    loginGrantsInvalidated
  };
};

export type RevokeCloudAgentSubjectResult =
  | { kind: "not_found" }
  | {
      kind: "revoked";
      userId: string;
      sessionsRevoked: number;
      refreshTokensRevoked: number;
      accessTokensRevoked: number;
      loginGrantsInvalidated: number;
    };

export const revokeCloudAgentSubjectSessions = async ({
  accessTokenIssuanceRepository,
  accessTokenRevocationRepository,
  actorId,
  browserSessionRepository,
  cloudAgentRepository,
  identityKey,
  now = new Date(),
  refreshTokenRepository,
  tenantId
}: RevokeCloudAgentSessionDeps & {
  identityKey: string;
  tenantId: string;
}): Promise<RevokeCloudAgentSubjectResult> => {
  const binding = await cloudAgentRepository.findBinding(tenantId, identityKey);
  if (binding === null) {
    return { kind: "not_found" };
  }
  const revokedAt = now.toISOString();
  const sessions = await cloudAgentRepository.listActiveSessionsByUser(
    tenantId,
    binding.userId,
    revokedAt
  );
  for (const session of sessions) {
    await cloudAgentRepository.revokeSession(
      tenantId,
      session.id,
      revokedAt,
      actorId,
      "subject_revoke"
    );
    await endBrowserSessionIfPresent(browserSessionRepository, session, tenantId);
  }
  const refreshTokensRevoked = await refreshTokenRepository.consumeActiveByUserId(
    tenantId,
    binding.userId,
    revokedAt
  );
  const issuances = await accessTokenIssuanceRepository.listActiveByUser(
    tenantId,
    binding.userId,
    revokedAt
  );
  const accessTokensRevoked = await revokeAccessIssuances(
    accessTokenIssuanceRepository,
    accessTokenRevocationRepository,
    issuances,
    revokedAt
  );
  // 主体吊销必须作废尚未消费的单次登录网址，防止吊销窗口内旧链接重建会话。
  const loginGrantsInvalidated =
    await cloudAgentRepository.invalidateUnconsumedLoginGrants(
      tenantId,
      binding.userId,
      revokedAt
    );
  return {
    kind: "revoked",
    userId: binding.userId,
    sessionsRevoked: sessions.length,
    refreshTokensRevoked,
    accessTokensRevoked,
    loginGrantsInvalidated
  };
};