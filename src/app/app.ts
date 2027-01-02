import type { IdentityMaterialExport } from "../domain/keys/identity-material-export";
import { type OwnerPolicy, OwnerGrantDenied } from "../domain/tokens/owner-policy";
import {
  backgroundEmailWork, connectingIp, deliverAccountEmail, deliverInvitation, requestMailLocale,
  mountTransactionalEmailRoutes, normalizeEmailInput, type TransactionalEmailOptions
} from "./transactional-email";
import { createAccountEmailSignup } from "../domain/messaging/account-email";
import { bodyLimit } from "hono/body-limit";
import { mailReplacementInvitation } from "../domain/users/provision-user";
import { Hono, type Context } from "hono";
import { HTTPException } from "hono/http-exception";
import { checkAuthLimit, recordAuthLimit } from "../lib/auth-availability";
import { getCookie } from "hono/cookie";
import { routePath } from "hono/route";
import { cors } from "hono/cors";
import { z, ZodError } from "zod";
import { createSelfHostDeliveryRoutes } from "./self-host-delivery";
import { createCloudAgentRoutes } from "./cloud-agent-routes";
import { activeCloudAgentEnrollment } from "../domain/cloud-agent/session-verification";
import { createOAuthIncidentRoute } from "./oauth-incident-route";
import { OAUTH_INCIDENT_SCOPE, type OAuthIncidentStore } from "../domain/audit/oauth-incident";
import {
  EmptyAccessTokenIssuanceRepository,
  EmptyCloudAgentRepository,
  type AccessTokenIssuanceRepository,
  type CloudAgentRepository
} from "../domain/cloud-agent/repository";
import { createLocalJWKSet, jwtVerify } from "jose";
import type {
  AuthenticationResponseJSON,
  RegistrationResponseJSON
} from "@simplewebauthn/server";
import type { RequestMetricsRecorder } from "../lib/request-metrics";
import type { AuthRateLimiter } from "../domain/security/auth-rate-limit";

import {
  ACTIVATION_PAGE_HEADERS,
  activationAppEntry,
  renderActivationDone,
  renderResend,
  renderMailUnavailable,
  renderActivationForm
} from "./activation-page";
import { authenticateWithPassword } from "../adapters/auth/local-auth/password-auth-service";
import { consumeMagicLink, requestMagicLink } from "../adapters/auth/local-auth/magic-link-service";
import { renderMagicLinkEmail } from "../domain/messaging/email-templates";
import type { EmailLocale, EmailSender } from "../domain/messaging/types";
import { decryptTotpSecret, encryptTotpSecret } from "../adapters/auth/totp/totp-crypto";
import {
  mfaPasskeyFinishPayloadSchema,
  mfaPasskeyStartPayloadSchema,
  passkeyEnrollFinishPayloadSchema,
  passkeyLoginFinishPayloadSchema
} from "../adapters/auth/webauthn/passkey-payloads";
import {
  createPasskeyStepUpOptions,
  finishPasskeyEnrollment,
  finishPasskeyLogin,
  startPasskeyEnrollment,
  startPasskeyLogin,
  verifyPasskeyAssertion,
  type PasskeyRelyingParty
} from "../adapters/auth/webauthn/webauthn-service";
import { generateTotpSecret, verifyTotpCode } from "../domain/mfa/totp-service";
import type { MagicLinkRepository } from "../domain/authentication/magic-link-repository";
import type { PasskeyRepository } from "../domain/authentication/passkey-repository";
import type { TotpRepository } from "../domain/mfa/totp-repository";
import type { MfaPasskeyChallengeRepository } from "../domain/mfa/mfa-passkey-challenge-repository";
import type { AuditRepository } from "../domain/audit/repository";
import {
  auditActorFromAuthorization,
  authenticateAdminSession,
  loginAdmin,
  mintServicePrincipal,
  parseServicePrincipalScopes,
  resolveAdminAuthorization,
  toPublicServicePrincipal
} from "../domain/admin-auth/service";
import type { AdminRepository } from "../domain/admin-auth/repository";
import type {
  AdminAuthorization,
  ServicePrincipalScope
} from "../domain/admin-auth/types";
import type { AuthenticationLoginChallengeRepository } from "../domain/authentication/login-challenge-repository";
import {
  findActiveLoginChallengeForTenant as findActiveLoginChallengeForTenantDomain
} from "../domain/authentication/login-challenge";
import { BrowserSessionUnavailable, type BrowserSessionRepository } from "../domain/authentication/repository";
import {
  authenticateBrowserSession,
  browserSessionCookieName,
  buildBrowserSessionCookie,
  createBrowserSession
} from "../domain/authentication/session-service";
import { authorizeRequest } from "../domain/authorization/authorize-request";
import { isMetadataClientId, metadataClient, type MetadataResolver } from "../domain/clients/client-id-metadata";
import { matchesMcpRegisteredRedirect } from "../domain/clients/mcp-redirect-uri";
import type {
  ConsentChallenge,
  ConsentChallengeRepository
} from "../domain/authorization/consent-repository";
import type {
  AuthorizationCodeRepository,
  LoginChallengeRepository
} from "../domain/authorization/repository";
import type { AuthorizeSession } from "../domain/authorization/types";
import type { AccessTokenClaimsRepository } from "../domain/clients/access-token-claims-repository";
import type { RegistrationAccessTokenRepository } from "../domain/clients/registration-access-token-repository";
import { sha256Base64Url } from "../lib/hash";
import { resolveUiLocale } from "../lib/ui-locale";
import {
  AgentClaimSourceError,
  clientAuthMethodRequiresSecret,
  createOpaqueToken,
  DuplicateDbClientError,
  isValidAgentClaimSource,
  registerClient,
  registerMcpClient,
  registerClientFromAdmin
} from "../domain/clients/register-client";
import type { AccessTokenCustomClaim, AccessTokenClaimUserField } from "../domain/clients/access-token-claims-types";
import type { ClaimHookFetcher } from "../domain/clients/claim-hook-client";
import { adminClientUpdateSchema } from "../domain/clients/admin-registration-schema";
import { resolveFixedClaimValue } from "../domain/clients/fixed-claim-value";
import {
  CLIENT_CREDENTIALS_GRANT_TYPE,
  DEFAULT_TOKEN_TTL_SECONDS,
  isMachineGrantSet,
  type Client,
  type ClientAuthMethodName,
  type ClientAuthMethodPolicy
} from "../domain/clients/types";
import type { ClientAuthMethodPolicyRepository, ClientRepository } from "../domain/clients/repository";
import { buildJwks } from "../domain/keys/jwks";
import { MIN_KEY_CACHE_SECONDS, type KeyRotation } from "../domain/keys/rotation";
import type { SigningKeySigner } from "../domain/keys/signer";
import type { KeyRepository } from "../domain/keys/repository";
import type { TenantRepository } from "../domain/tenants/repository";
import { resolveIssuerContext, resolveIssuerContextBySlug } from "../domain/tenants/issuer-resolution";
import type { Tenant } from "../domain/tenants/types";
import { buildDiscoveryMetadata } from "../domain/oidc/discovery";
import {
  createManagedResourcePolicy,
  DEFAULT_MCP_SCOPES,
  type ManagedResourcePolicy
} from "../domain/oidc/resource-policy";
import {
  exchangeAuthorizationCode,
  introspectAccessToken,
  isAgentTokenExchangeRequest,
  issueClientAccessToken,
  issueScopeToken,
  revokeToken
} from "../domain/tokens/token-service";
import type { ContentReaderIssuancePolicy } from "../domain/tokens/content-reader-policy";
import type { RefreshTokenRepository } from "../domain/tokens/refresh-token-repository";
import type { RemoteGrantRepository } from "../domain/tokens/remote-grant-repository";
import type { AccessTokenRevocationRepository } from "../domain/tokens/access-token-revocation-repository";
import { activateUser } from "../domain/users/activate-user";
import { changeUserStatus } from "../domain/users/change-user-status";
import { hashPassword } from "../domain/users/passwords";
import { provisionAgentUser, provisionUser, reissueUserActivation } from "../domain/users/provision-user";
import type { UserRepository } from "../domain/users/repository";
import type { User, UserKind } from "../domain/users/types";

class EmptyTenantRepository implements TenantRepository {
  async create(): Promise<void> {
    return;
  }

  async update(): Promise<void> {
    return;
  }

  async delete(): Promise<void> {
    return;
  }

  async findById(): Promise<null> {
    return null;
  }

  async findBySlug(): Promise<null> {
    return null;
  }

  async findByCustomDomain(): Promise<null> {
    return null;
  }

  async list(): Promise<[]> {
    return [];
  }
}

class EmptyKeyRepository implements KeyRepository {
  async listActiveKeysForTenant(): Promise<[]> {
    return [];
  }
}

class EmptyClientRepository implements ClientRepository {
  async create(): Promise<void> {
    return;
  }

  async update(): Promise<void> {
    return;
  }

  async deleteByClientId(): Promise<void> {
    return;
  }

  async findDbClientByTenantId(): Promise<null> {
    return null;
  }

  async findByClientId(): Promise<null> {
    return null;
  }

  async hasOtherAccessTokenAudience(): Promise<boolean> {
    return false;
  }

  async listByTenantId(): Promise<[]> {
    return [];
  }
}

class EmptyClientAuthMethodPolicyRepository implements ClientAuthMethodPolicyRepository {
  async create(): Promise<void> { return; }
  async findByClientId(): Promise<null> { return null; }
  async update(): Promise<void> { return; }
}

class EmptyRegistrationAccessTokenRepository implements RegistrationAccessTokenRepository {
  async findByTokenHash(): Promise<null> {
    return null;
  }

  async deleteByTokenHash(): Promise<void> {
    return;
  }

  async store(): Promise<void> {
    return;
  }
}

class EmptyAccessTokenClaimsRepository implements AccessTokenClaimsRepository {
  async createMany(): Promise<void> {
    return;
  }

  async replaceAllForClient(): Promise<void> {
    return;
  }

  async listByClientId(): Promise<AccessTokenCustomClaim[]> {
    return [];
  }

  async listByClientIdAndTenantId(): Promise<AccessTokenCustomClaim[]> {
    return [];
  }
}

class EmptyLoginChallengeRepository implements LoginChallengeRepository {
  async create(): Promise<void> {
    return;
  }
}

class EmptyAuthenticationLoginChallengeRepository
  implements AuthenticationLoginChallengeRepository {
  async consume(): Promise<false> {
    return false;
  }

  async findByTokenHash(): Promise<null> {
    return null;
  }

  async setMfaState(
    _challengeId: string,
    _authenticatedUserId: string,
    _mfaState: import("../domain/authorization/types").LoginChallenge["mfaState"],
    _authMethod?: import("../domain/authorization/types").LoginChallenge["authMethod"]
  ): Promise<void> {
    return;
  }
  async incrementMfaAttemptCount(): Promise<number> { return 0; }
  async incrementEnrollmentAttemptCount(): Promise<number> { return 0; }
  async satisfyMfa(): Promise<void> { return; }
  async setTotpEnrollmentSecret(): Promise<void> { return; }
  async completeEnrollment(): Promise<void> { return; }
}

class EmptyBrowserSessionRepository implements BrowserSessionRepository {
  async endCurrent(): Promise<never> { throw new BrowserSessionUnavailable(); }

  async create(): Promise<void> {
    return;
  }

  async findByTokenHash(): Promise<null> {
    return null;
  }
}

class EmptyAuthorizationCodeRepository implements AuthorizationCodeRepository {
  async create(): Promise<void> {
    return;
  }

  async findByTokenHash(): Promise<null> {
    return null;
  }

  async consumeById(): Promise<false> {
    return false;
  }
}

class EmptyConsentChallengeRepository implements ConsentChallengeRepository {
  async create(): Promise<void> {
    return;
  }

  async findActiveByTokenHash(): Promise<null> {
    return null;
  }

  async findAnyByTokenHash(): Promise<null> {
    return null;
  }

  async consumeById(): Promise<false> {
    return false;
  }
}

class EmptyRefreshTokenRepository implements RefreshTokenRepository {
  async create(): Promise<void> {
    return;
  }

  async findActiveByTokenHash(): Promise<null> {
    return null;
  }

  async findAnyByTokenHash(): Promise<null> {
    return null;
  }

  async findById(): Promise<null> {
    return null;
  }

  async consume(): Promise<false> {
    return false;
  }

  async consumeActiveByBrowserSessionId(): Promise<number> {
    return 0;
  }

  async consumeActiveByUserId(): Promise<number> {
    return 0;
  }
}

class EmptyAccessTokenRevocationRepository implements AccessTokenRevocationRepository {
  async revoke(): Promise<void> {
    return;
  }

  async isRevoked(): Promise<boolean> {
    return false;
  }
}

class EmptyAdminRepository implements AdminRepository {
  async createSession(): Promise<void> {
    return;
  }

  async findSessionByTokenHash(): Promise<null> {
    return null;
  }

  async findUserByEmail(): Promise<null> {
    return null;
  }

  async createServicePrincipal(): Promise<void> {
    return;
  }

  async findServicePrincipalByTokenHash(): Promise<null> {
    return null;
  }

  async findServicePrincipalById(): Promise<null> {
    return null;
  }

  async listServicePrincipals(): Promise<[]> {
    return [];
  }

  async revokeServicePrincipal(): Promise<null> {
    return null;
  }
}

class EmptyAuditRepository implements AuditRepository {
  async record(): Promise<void> {
    return;
  }
}

class EmptyMagicLinkRepository implements MagicLinkRepository {
  async create(): Promise<void> {
    return;
  }

  async findByTokenHash(): Promise<null> {
    return null;
  }

  async consume(): Promise<false> {
    return false;
  }
}

class EmptyPasskeyRepository implements PasskeyRepository {
  async createCeremony(): Promise<void> { return; }
  async consumeCeremony(): Promise<null> { return null; }
  async createCredential(): Promise<void> { return; }
  async findCredentialByCredentialId(): Promise<null> { return null; }
  async listCredentialsByUserId(): Promise<[]> { return []; }
  async updateCredentialAfterAssertion(): Promise<void> { return; }
}

class EmptyTotpRepository implements TotpRepository {
  async create(): Promise<void> { return; }
  async findByTenantAndUser(): Promise<null> { return null; }
  async updateLastUsedWindow(): Promise<void> { return; }
}

class EmptyMfaPasskeyChallengeRepository implements MfaPasskeyChallengeRepository {
  async create(): Promise<void> { return; }
  async consumeByChallengeHash(): Promise<null> { return null; }
}

class EmptyUserRepository implements UserRepository {
  async cancelProvisionedUser(): Promise<never> {
    throw new Error("User repository unavailable");
  }

  async cancelProvisionedUserById(): Promise<never> {
    throw new Error("User repository unavailable");
  }

  async activateUserByInvitationToken() {
    return {
      kind: "not_found" as const
    };
  }

  async createAgentUser(): Promise<void> {
    return;
  }

  async createProvisionedUserWithInvitation(): Promise<void> {
    return;
  }

  async hasUnconsumedInvitation() {
    return false;
  }

  async findActivationInvitation(): Promise<null> {
    return null;
  }

  async findAuthMethodPolicyByTenantId(): Promise<null> {
    return null;
  }

  async findPasswordCredentialByUserId(): Promise<null> {
    return null;
  }

  async findUserByEmail(): Promise<null> {
    return null;
  }

  async findUserById(): Promise<null> {
    return null;
  }

  async findUserByUsername(): Promise<null> {
    return null;
  }

  async listByTenantId(): Promise<[]> {
    return [];
  }

  async reissueActivationInvitation() {
    return {
      kind: "not_found" as const
    };
  }

  async updateUser(): Promise<void> {
    return;
  }

  async upsertPasswordCredential(): Promise<void> {
    return;
  }
}

export interface AppOptions {
  /** 测试物料账号停用邮箱规则（platform_config.test_user_disable_email_pattern）；未配置即受限路径全拒。函数形式按调用点懒加载。 */
  testUserDisableEmailPattern?: string | null | (() => Promise<string | null>);
  adminBootstrapPasswordHash: string;
  adminWhitelist: string[];
  adminRepository?: AdminRepository;
  auditRepository?: AuditRepository;
  oauthIncidentStore?: OAuthIncidentStore;
  authorizationCodeRepository?: AuthorizationCodeRepository;
  consentChallengeRepository?: ConsentChallengeRepository;
  authorizeSessionResolver?: (context: Context) => Promise<AuthorizeSession | null> | AuthorizeSession | null;
  /** frame-ancestors 值（CSP）：授权/登录页只允许这些源内嵌——静默续期 iframe 的
   * 合法宿主。缺省 'none'（任何页面都不可被内嵌，最安全）。生产配置 l.maplayer.top。 */
  frameAncestors?: string;
  /** refresh_token 停发名单（老板裁决 2026-12-11）：名单内客户端不签发不兑换；
   * 其余客户端（含未登记 refresh_token 授权的）行为不变。 */
  noRefreshTokenClientIds?: readonly string[];
  ownerPolicy?: OwnerPolicy;
  /** Root domain, e.g. "maplayer.top". Used to build login redirect URLs: https://auth.{authDomain}/login/{slug} */
  authDomain: string;
  browserSessionRepository?: BrowserSessionRepository;
  accessTokenClaimsRepository?: AccessTokenClaimsRepository;
  clientAuthMethodPolicyRepository?: ClientAuthMethodPolicyRepository;
  clientRepository?: ClientRepository;
  keyMaterialBucket?: R2Bucket;
  keyRepository?: KeyRepository;
  keyRotation?: KeyRotation;
  identityMaterialExport?: IdentityMaterialExport;
  isCurrentRecoveryAdmin?: (id: string) => Promise<boolean>;
  loginChallengeLookupRepository?: AuthenticationLoginChallengeRepository;
  loginChallengeRepository?: LoginChallengeRepository;
  magicLinkRepository?: MagicLinkRepository;
  /** 邮件投递适配层。缺省 = 无邮件通道：magic_link fail-closed（请求拒绝、配置校验拒绝启用）。 */
  emailSender?: EmailSender;
  transactionalEmail?: TransactionalEmailOptions;
  unavailableMailSetupTenants?: ReadonlySet<string>;
  managementApiToken: string;
  /** Public protected-resource URI for the operations MCP, when enabled. */
  mcpResource?: string;
  /** Company CIMD only; injected by the verified production Worker egress adapter. */
  clientIdMetadataResolver?: MetadataResolver;
  /** Independently hide CIMD discovery while retaining existing resolver semantics. */
  advertiseClientIdMetadata?: boolean;
  /** Optional server-side scope ceiling for the operations MCP. */
  mcpScopes?: string[];
  /**
   * Optional per-tenant MCP resource overrides keyed by tenant slug. Tenants not
   * listed here fall back to `mcpResource`/`mcpScopes`.
   */
  mcpResourcesByTenant?: Record<string, {
    resource: string;
    scopes: readonly string[];
    defaultScopes?: readonly string[];
  }>;
  cloudAgentRepository?: CloudAgentRepository;
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  /** 单次免密登录网址允许跳转的目的地源白名单；缺省 auth/oidc 两个源。 */
  cloudAgentLoginOrigins?: readonly string[];
  mfaPasskeyChallengeRepository: MfaPasskeyChallengeRepository;
  passkeyRepository?: PasskeyRepository;
  totpRepository: TotpRepository;
  /** 直接给密钥（测试/内存模式）或惰性加载器（生产：仅 TOTP 端点按需加载，避免每请求 R2 往返）。 */
  totpEncryptionKey: Uint8Array | (() => Promise<Uint8Array>);
  /** Optional test override for `hook`-source custom claim fetches. */
  claimHookFetcher?: ClaimHookFetcher;
  /**
   * Optional allowlist for content_reader credential issuance on `/scope`.
   * When omitted, content_reader requests are rejected with `invalid_scope`.
   */
  /** 直接给策略或惰性加载器（生产：仅 /scope 内容令牌路径按需加载）。 */
  contentReaderPolicy?: ContentReaderIssuancePolicy | null | (() => Promise<ContentReaderIssuancePolicy | null>);
  /** OIDC protocol hostname, e.g. "o.maplayer.top". Used to resolve issuer context and build issuer URLs. */
  oidcHost: string;
  registrationAccessTokenRepository?: RegistrationAccessTokenRepository;
  accessTokenRevocationRepository?: AccessTokenRevocationRepository;
  refreshTokenRepository?: RefreshTokenRepository;
  remoteGrantRepository?: RemoteGrantRepository;
  signer?: SigningKeySigner;
  tenantRepository?: TenantRepository;
  userRepository?: UserRepository;
  /** 生产入站分钟级路由聚合；测试缺省不记录。 */
  requestMetrics?: RequestMetricsRecorder;
  /** 登录/注册/换票滥用滚动限流；测试缺省不启用。 */
  authRateLimiter?: AuthRateLimiter;
}


/** 追加 frame-ancestors 到现有 CSP（无 CSP 则新建最小头）。 */
function mergeFrameAncestors(context: Context, value: string): void {
  if (!value || value === "") return;
  const existing = context.res.headers.get("content-security-policy");
  if (existing !== null && existing.includes("frame-ancestors")) return;
  const merged = existing !== null
    ? `${existing}; frame-ancestors ${value}`
    : `frame-ancestors ${value}`;
  context.res.headers.set("content-security-policy", merged);
}

const recoveryExportRequest = z.strictObject({
  object: z.string().regex(/^idp-d1-[0-9]{8}T[0-9]{6}Z\.sql\.age$/),
  sha256: z.string().regex(/^[a-f0-9]{64}$/)
});

async function readRecoveryExportRequest(request: Request) {
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("content-type") ?? "")) return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const buffer = new Uint8Array(512);
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.byteLength > buffer.byteLength) {
        await reader.cancel();
        return null;
      }
      buffer.set(value, size);
      size += value.byteLength;
    }
    const parsed = recoveryExportRequest.safeParse(
      JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, size)))
    );
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}

function basicAuthorizationClientId(header: string | undefined): string {
  const encoded = header?.match(/^basic\s+([A-Za-z0-9+/=]+)$/iu)?.[1];
  if (encoded === undefined) return "";
  try {
    const decoded = atob(encoded);
    const separator = decoded.indexOf(":");
    if (separator < 0) return "";
    return decodeURIComponent(decoded.slice(0, separator));
  } catch {
    return "";
  }
}

// Session storage uncertainty has a distinct, non-redirecting retry response.
// Do not pass an unconfirmed identity into any authorization flow.
async function withBrowserSessionAvailability<T>(context: Context, run: () => Promise<T> | T): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (!(error instanceof BrowserSessionUnavailable)) throw error;
    const page = context.req.method === "GET" || context.req.path.endsWith("/logout");
    const headers = {
      "Cache-Control": "no-store",
      "Retry-After": "3",
      "Content-Type": page ? "text/html; charset=utf-8" : "application/json; charset=utf-8"
    };
    const body = page
      ? '<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>请稍后重试 / Try again</title><main><h1>暂时无法确认登录状态</h1><p>请稍后重试，或返回原应用重新打开登录。</p><p lang="en">Sign-in could not be confirmed. Try again later, or restart sign-in from the original app.</p></main></html>'
      : JSON.stringify({ error: "temporarily_unavailable" });
    throw new HTTPException(503, { res: new Response(body, { status: 503, headers }) });
  }
}

export const createApp = (options: AppOptions) => {
  const app = new Hono();

  if (options.requestMetrics) {
    const requestMetrics = options.requestMetrics;
    app.use("*", async (context, next) => {
      try {
        await next();
      } finally {
        let executionContext: { waitUntil(promise: Promise<unknown>): void } | undefined;
        try {
          executionContext = context.executionCtx;
        } catch {
          executionContext = undefined;
        }
        const template = routePath(context, -1);
        requestMetrics.record({
          route: template === "*" || template === "/*" || template.length === 0 ? "(unmatched)" : template,
          method: context.req.method,
          status: context.res.status
        }, executionContext);
      }
    });
  }

  // Workers Cache 在 worker 执行前命中，且默认键不含 Cookie/hostname；因此本应用默认
  // no-store，只允许个别公开元数据路由显式写入可共享的 Cache-Control。否则一个
  // 未显式声明缓存头的会话/管理 GET 响应可能被 edge cache 跨用户复用。
  app.use("*", async (context, next) => {
    await next();
    if (!context.res.headers.has("cache-control")) context.res.headers.set("cache-control", "no-store");
  });

  // frame-ancestors（dot 要求 2026-12-11）：授权与登录页只允许配置的源内嵌——
  // 静默续期 iframe 的宿主白名单，同时是点击劫持防线。post-processing：
  // 若 handler 已写完整 CSP（如同意页 form-action），追加而非覆盖。
  const frameAncestorsValue = options.frameAncestors ?? "'none'";
  // dot 复核（2026-12-11）：frame 例外只对「已验证客户端 + 精确回调 + prompt=none」
  // 的静默响应放开——handler 内逐请求判定写入 context 变量，其余一律 'none'；
  // 交互登录页恒 'none'，不需要也不允许被任何页面内嵌。
  // 静默 frame 例外资格（dot 复核）：三件套同时成立才放开——
  // ① prompt=none ② 客户端存在于登记册 ③ redirect_uri 精确命中登记项
  // （regex 登记不算——正则放宽的路径不得享受内嵌例外）。
  const silentFrameEligible = async (context: Context): Promise<boolean> => {
    const url = new URL(context.req.url);
    const promptNone = (url.searchParams.get("prompt") ?? "").split(/\s+/u).includes("none");
    if (!promptNone) return false;
    const frameClient = await clientRepository.findByClientId(url.searchParams.get("client_id") ?? "");
    const redirectUri = url.searchParams.get("redirect_uri") ?? "";
    if (frameClient === null || !frameClient.redirectUris.includes(redirectUri)) return false;
    // dot 复核（2026-12-11 第二轮）：「已验证的网页客户端」——回调必须属于内嵌方
    // 自己的源。否则 l.maplayer.top 一旦 XSS，攻击者可用隐藏 iframe 走 prompt=none
    // 静默收割其它登记客户端（连接器等）的授权码。redirect 源 ∈ frame-ancestors 源
    // 清单时例外才成立——只有回到内嵌方自己的静默回调才能被它内嵌。
    try {
      const redirectOrigin = new URL(redirectUri).origin;
      const frameOrigins = frameAncestorsValue.split(/\s+/u).filter((v) => v.startsWith("https://"));
      return frameOrigins.length > 0 && frameOrigins.some((v) => {
        try {
          return new URL(v).origin === redirectOrigin;
        } catch {
          return false;
        }
      });
    } catch {
      return false;
    }
  };
  app.use("/authorize", async (context, next) => {
    const eligible = await silentFrameEligible(context);
    await next();
    mergeFrameAncestors(context, eligible ? frameAncestorsValue : "'none'");
  });
  app.use("/t/:tenant/authorize", async (context, next) => {
    const eligible = await silentFrameEligible(context);
    await next();
    mergeFrameAncestors(context, eligible ? frameAncestorsValue : "'none'");
  });
  app.use("/login", async (context, next) => { await next(); mergeFrameAncestors(context, "'none'"); });
  app.use("/login/*", async (context, next) => { await next(); mergeFrameAncestors(context, "'none'"); });
  const adminBootstrapPasswordHash = options.adminBootstrapPasswordHash;

  const adminWhitelist = options.adminWhitelist;
  const authDomain = options.authDomain;
  const adminRepository = options.adminRepository ?? new EmptyAdminRepository();
  const auditRepository = options.auditRepository ?? new EmptyAuditRepository();
  const authorizationCodeRepository =
    options.authorizationCodeRepository ?? new EmptyAuthorizationCodeRepository();
  const consentChallengeRepository =
    options.consentChallengeRepository ?? new EmptyConsentChallengeRepository();
  const consentUiEnabled = options.consentChallengeRepository !== undefined;
  const cloudAgentRepository = options.cloudAgentRepository ?? new EmptyCloudAgentRepository();
  const accessTokenIssuanceRepository =
    options.accessTokenIssuanceRepository ?? new EmptyAccessTokenIssuanceRepository();
  const resolveAuthorizeSession = options.authorizeSessionResolver ?? (async () => null);
  const authorizeSessionResolver = (context: Context) =>
    withBrowserSessionAvailability(context, () => resolveAuthorizeSession(context));
  const browserSessionRepository =
    options.browserSessionRepository ?? new EmptyBrowserSessionRepository();
  const issueBrowserSession = (context: Context, tenantId: string, userId: string) =>
    withBrowserSessionAvailability(context, () => createBrowserSession({
      sessionRepository: browserSessionRepository,
      currentSessionToken: getCookie(context, browserSessionCookieName),
      tenantId, userId
    }));
  const accessTokenClaimsRepository =
    options.accessTokenClaimsRepository ?? new EmptyAccessTokenClaimsRepository();
  const clientAuthMethodPolicyRepository =
    options.clientAuthMethodPolicyRepository ?? new EmptyClientAuthMethodPolicyRepository();
  const clientRepository = options.clientRepository ?? new EmptyClientRepository();
  const keyMaterialBucket = options.keyMaterialBucket ?? null;
  const keyRepository = options.keyRepository ?? new EmptyKeyRepository();
  const loginChallengeLookupRepository =
    options.loginChallengeLookupRepository ?? new EmptyAuthenticationLoginChallengeRepository();
  const loginChallengeRepository =
    options.loginChallengeRepository ?? new EmptyLoginChallengeRepository();
  const magicLinkRepository = options.magicLinkRepository ?? new EmptyMagicLinkRepository();
  const emailSender = options.emailSender;
  // This capability gates *both* the public login UI and all signup/invite writers.
  // Only the isolated action/resend routes below can see a QA capability.
  const transactionalEmail = options.transactionalEmail?.mode === "live" ? options.transactionalEmail : undefined;
  const invitationMail = options.transactionalEmail?.mode === "invite_only" ? options.transactionalEmail : transactionalEmail;
  const privateRecipient = invitationMail?.mode === "invite_only" ? invitationMail.privateRecipient : undefined;
  const publicInvitations = privateRecipient ? undefined : invitationMail;
  const managementApiToken = options.managementApiToken;
  const mcpResourcePolicy: ManagedResourcePolicy | null =
    options.mcpResource === undefined
      ? null
      : createManagedResourcePolicy({
          resource: options.mcpResource,
          scopes: options.mcpScopes ?? DEFAULT_MCP_SCOPES
        });
  const mcpResourcePolicyByTenant = new Map<string, ManagedResourcePolicy>(
    Object.entries(options.mcpResourcesByTenant ?? {}).map(([slug, policy]) => [
      slug,
      createManagedResourcePolicy(policy)
    ])
  );
  const mcpResourcePolicyFor = (
    issuerContext: import("../domain/tenants/types").ResolvedIssuerContext | null
  ): ManagedResourcePolicy | null =>
    issuerContext === null
      ? mcpResourcePolicy
      : (mcpResourcePolicyByTenant.get(issuerContext.tenant.slug) ?? mcpResourcePolicy);
  const mfaPasskeyChallengeRepository = options.mfaPasskeyChallengeRepository;
  const passkeyRepository = options.passkeyRepository ?? new EmptyPasskeyRepository();
  const totpRepository = options.totpRepository;
  const totpEncryptionKeyLoader = typeof options.totpEncryptionKey === "function"
    ? options.totpEncryptionKey
    : () => Promise.resolve(options.totpEncryptionKey as Uint8Array);
  let totpEncryptionKeyPromise: Promise<Uint8Array> | null = null;
  const resolveTotpEncryptionKey = () => {
    totpEncryptionKeyPromise ??= totpEncryptionKeyLoader();
    return totpEncryptionKeyPromise;
  };
  const tenantRepository = options.tenantRepository ?? new EmptyTenantRepository();
  const userRepository: UserRepository = options.userRepository ?? new EmptyUserRepository();
  const claimHookFetcher = options.claimHookFetcher;
  const rawContentReaderPolicy = options.contentReaderPolicy ?? null;
  const contentReaderPolicyLoader = typeof rawContentReaderPolicy === "function"
    ? rawContentReaderPolicy
    : () => Promise.resolve(rawContentReaderPolicy);
  let contentReaderPolicyPromise: Promise<ContentReaderIssuancePolicy | null> | null = null;
  const resolveContentReaderPolicy = () => {
    contentReaderPolicyPromise ??= contentReaderPolicyLoader();
    return contentReaderPolicyPromise;
  };
  const signer = options.signer;
  const registrationAccessTokenRepository =
    options.registrationAccessTokenRepository ?? new EmptyRegistrationAccessTokenRepository();
  const refreshTokenRepository =
    options.refreshTokenRepository ?? new EmptyRefreshTokenRepository();
  const remoteGrantRepository = options.remoteGrantRepository;
  const accessTokenRevocationRepository =
    options.accessTokenRevocationRepository ?? new EmptyAccessTokenRevocationRepository();
  const oidcHost = options.oidcHost;
  mountTransactionalEmailRoutes(app, options.transactionalEmail, options.authDomain, userRepository, async (slug) => {
    const resolved = await resolveIssuerContextBySlug({ slug, oidcHost, tenantRepository });
    return resolved?.tenant ?? null;
  }, authorizeSessionResolver, options.unavailableMailSetupTenants);
  const mcpRegistrationBuckets = new Map<string, { windowStartedAt: number; count: number }>();


  type AdminAuthFailure = { ok: false; status: 401 | 403; error: "unauthorized" | "forbidden" };
  type HumanAdminOk = { ok: true; session: NonNullable<Awaited<ReturnType<typeof authenticateAdminSession>>> };
  type ScopedAdminOk = { ok: true; auth: AdminAuthorization };

  const requireHumanAdmin = async (
    authorizationHeader: string | undefined
  ): Promise<HumanAdminOk | AdminAuthFailure> => {
    const resolved = await resolveAdminAuthorization({
      adminRepository,
      authorizationHeader
    });
    if (!resolved.ok) {
      return resolved;
    }
    if (resolved.auth.kind === "service_principal") {
      return { ok: false, status: 403, error: "forbidden" };
    }
    return { ok: true, session: resolved.auth.session };
  };

  /** 服务主体须持有 scope 之一（列表表示任一即可）；人类管理员会话不受 scope 限制。 */
  const requireAdminScope = async (
    authorizationHeader: string | undefined,
    scope: ServicePrincipalScope | readonly ServicePrincipalScope[]
  ): Promise<ScopedAdminOk | AdminAuthFailure> => {
    const resolved = await resolveAdminAuthorization({
      adminRepository,
      authorizationHeader
    });
    if (!resolved.ok) {
      return resolved;
    }
    const requiredScopes = typeof scope === "string" ? [scope] : scope;
    const { auth } = resolved;
    if (auth.kind === "service_principal") {
      const grantedScopes = auth.principal.scopes;
      if (!requiredScopes.some((required) => grantedScopes.includes(required))) {
        return { ok: false, status: 403, error: "forbidden" };
      }
    }
    return { ok: true, auth };
  };


  const resolveAllowedCorsOrigin = (origin: string) => {
    try {
      const url = new URL(origin);

      if (url.hostname === "localhost") {
        return origin;
      }

      if (url.hostname === "maplayer.top" || url.hostname.endsWith(".maplayer.top")) {
        return origin;
      }

      return null;
    } catch {
      return null;
    }
  };

  const tokenCors = cors({
    origin: (origin) => resolveAllowedCorsOrigin(origin),
    allowMethods: ["POST", "OPTIONS"],
    allowHeaders: ["Accept", "Authorization", "Content-Type", "X-MP-Tenant"],
    maxAge: 86400
  });

  app.use("/token", tokenCors);
  app.use("/t/:tenant/token", tokenCors);
  app.use("/revoke", tokenCors);
  app.use("/t/:tenant/revoke", tokenCors);
  app.use("/t/:tenant/.well-known/openid-configuration", tokenCors);
  app.use("/t/:tenant/.well-known/oauth-authorization-server", tokenCors);
  app.use("/.well-known/oauth-authorization-server/t/:tenant", tokenCors);
  app.use("/.well-known/openid-configuration/t/:tenant", tokenCors);
  app.use("/t/:tenant/jwks.json", tokenCors);
  app.use("/db/execTemplate", tokenCors);

  /**
   * Resolves issuer context for login/passkey routes.
   * Platform-path requests arrive on auth.{domain}/login/:tenant — use slug param.
   * Custom-domain requests arrive on the tenant's own domain — use host-based resolution.
   */
  const resolveLoginIssuerContext = async (context: Context) => {
    const slug = context.req.param("tenant");

    if (slug) {
      return resolveIssuerContextBySlug({ slug, oidcHost, tenantRepository });
    }

    return resolveIssuerContext({ requestUrl: context.req.url, oidcHost, tenantRepository });
  };

  /**
   * WebAuthn relying party for a login page. The browser only runs a ceremony when the RP ID
   * matches the page host, so the RP ID is the host that serves the login page: the auth domain
   * for platform-path tenants, the tenant's own domain for custom-domain tenants.
   */
  const resolvePasskeyRelyingParty = (
    issuerContext: import("../domain/tenants/types").ResolvedIssuerContext
  ): PasskeyRelyingParty => {
    const host = issuerContext.source === "custom_domain" ? issuerContext.requestHost : authDomain;

    return {
      id: host,
      origin: `https://${host}`,
      name: issuerContext.tenant.displayName
    };
  };

  const isPasskeyEnabledForClient = async (oauthClientId: string): Promise<boolean> => {
    const client = await clientRepository.findByClientId(oauthClientId);

    if (client === null) {
      return false;
    }

    const policy = await clientAuthMethodPolicyRepository.findByClientId(client.id);
    return policy !== null && policy.passkey.enabled;
  };

  // Returns the user behind the user_session cookie when the session belongs to this tenant.
  // Eligibility of the user itself (active, human, not expired) is checked by the passkey service.
  const resolveSessionUserId = async (context: Context, tenantId: string): Promise<string | null> => {
    const session = await withBrowserSessionAvailability(context, () => authenticateBrowserSession({
      sessionRepository: browserSessionRepository,
      sessionToken: getCookie(context, browserSessionCookieName) ?? ""
    }));

    return session !== null && session.tenantId === tenantId ? session.userId : null;
  };

  const readJsonBody = async (context: Context): Promise<unknown> => {
    try {
      return await context.req.json();
    } catch {
      return undefined;
    }
  };

  // After a password login, offer passkey registration when the client allows passkeys and the
  // user has none yet. The offer is skippable and never blocks the login.
  const shouldOfferPasskeyEnrollment = async (
    challenge: import("../domain/authorization/types").LoginChallenge,
    user: User
  ): Promise<boolean> => {
    if (user.kind === "agent" || !(await isPasskeyEnabledForClient(challenge.clientId))) {
      return false;
    }

    const tenantPolicy = await userRepository.findAuthMethodPolicyByTenantId(user.tenantId);

    if (tenantPolicy !== null && !tenantPolicy.passkey.enabled) {
      return false;
    }

    const credentials = await passkeyRepository.listCredentialsByUserId(user.tenantId, user.id);
    return credentials.length === 0;
  };

  const createDefaultClientAuthMethodPolicy = (
    clientId: string,
    tenantId: string
  ): ClientAuthMethodPolicy => ({
    clientId,
    tenantId,
    password: {
      enabled: false,
      allowRegistration: false,
      tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS
    },
    emailMagicLink: {
      enabled: false,
      allowRegistration: false,
      tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS
    },
    passkey: {
      enabled: false,
      allowRegistration: false,
      tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS
    },
    google: { enabled: false, tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS },
    apple: { enabled: false, tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS },
    facebook: { enabled: false, tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS },
    wechat: { enabled: false, tokenTtlSeconds: DEFAULT_TOKEN_TTL_SECONDS },
    mfaRequired: false
  });

  // The database requires an identity row for code/token/consent foreign keys.
  // The stored row is deliberately inert: a CIMD redirect/grant can only be used
  // after document validation, never via stale metadata in the regular repository.
  const clientsForIssuer = (
    issuer: import("../domain/tenants/types").ResolvedIssuerContext,
    initial?: { redirectUri: string; responseType: string; resource: string | null;
      codeChallenge: string | null; codeChallengeMethod: string | null; scope: string },
  ): ClientRepository => {
    const resolver = options.clientIdMetadataResolver;
    const policy = mcpResourcePolicyFor(issuer);
    if (!resolver || issuer.tenant.slug !== "company" || !policy) return clientRepository;
    return new Proxy(clientRepository, {
      get(target, property) {
        if (property !== "findByClientId") {
          const member = Reflect.get(target, property, target);
          return typeof member === "function" ? member.bind(target) : member;
        }
        return async (clientId: string): Promise<Client | null> => {
          if (!isMetadataClientId(clientId)) return target.findByClientId(clientId);
          try {
            if (new URL(clientId).hostname === new URL(issuer.issuer).hostname) return null;
          } catch { return null; }
          const metadata = await resolver(clientId);
          if (!metadata) return null;
          const client = await metadataClient(issuer.tenant.id, clientId, metadata, policy);
          if (initial && (!matchesMcpRegisteredRedirect(client.redirectUris, initial.redirectUri, client.applicationType) ||
              initial.responseType !== "code" || initial.resource !== policy.resource ||
              initial.codeChallengeMethod !== "S256" || !initial.codeChallenge || !/^[A-Za-z0-9_-]{43}$/u.test(initial.codeChallenge) ||
              !initial.scope.split(/\s+/u).includes("openid") ||
              initial.scope.split(/\s+/u).some(scope => scope && scope !== "openid" && !policy.scopes.includes(scope)))) return null;
          let stored = await target.findByClientId(clientId);
          if (!stored && initial) {
            try {
              await target.create({ ...client, clientName: "CIMD " + new URL(clientId).hostname,
                applicationType: "native", clientProfile: "native", accessTokenAudience: null,
                allowedScopes: [], redirectUris: [], grantTypes: [], responseTypes: [] });
            } catch {
              // Concurrent exact identity creation is harmless; verify ownership below.
              stored = await target.findByClientId(clientId);
              if (!stored) return null;
            }
            stored = stored ?? client;
          }
          if (!stored || stored.id !== client.id || stored.tenantId !== issuer.tenant.id ||
              stored.trustLevel !== "third_party" || stored.tokenEndpointAuthMethod !== "none" ||
              stored.consentPolicy !== "require" || stored.clientSecretHash !== null) return null;
          // Give CIMD the same existing-user login methods as DCR, not signup.
          if (initial && !await clientAuthMethodPolicyRepository.findByClientId(client.id)) {
            const defaults = createDefaultClientAuthMethodPolicy(client.id, issuer.tenant.id);
            try {
              await clientAuthMethodPolicyRepository.create({
                ...defaults, password: { ...defaults.password, enabled: true },
                emailMagicLink: { ...defaults.emailMagicLink, enabled: emailSender !== undefined },
                passkey: { ...defaults.passkey, enabled: true },
              });
            } catch {
              if (!await clientAuthMethodPolicyRepository.findByClientId(client.id)) return null;
            }
          }
          return client;
        };
      },
    });
  };
  const resolveTokenTtl = (value: unknown, fallback: number) =>
    typeof value === "number" && Number.isInteger(value) && value > 0 ? value : fallback;

  const validateClientConfiguration = (client: Client): string | null => {
    if (client.clientProfile !== "db" && !isMachineGrantSet(client.grantTypes)) {
      if (client.redirectUris.length === 0) {
        return "interactive clients require at least one redirect uri";
      }

      if (client.grantTypes.length === 0) {
        return "interactive clients require at least one grant type";
      }

      if (client.responseTypes.length === 0) {
        return "interactive clients require at least one response type";
      }
    }

    if (client.clientProfile === "spa") {
      if (client.applicationType !== "web") {
        return "SPA clients must have application_type web";
      }

      if (client.tokenEndpointAuthMethod !== "none") {
        return "SPA clients must use token_endpoint_auth_method none";
      }

      if (!client.accessTokenAudience) {
        return "SPA clients require an access_token_audience";
      }
    }

    if (client.clientProfile === "web" && client.tokenEndpointAuthMethod === "none") {
      return "web clients must use a confidential auth method";
    }

    if (
      client.grantTypes.includes(CLIENT_CREDENTIALS_GRANT_TYPE) &&
      client.tokenEndpointAuthMethod === "none"
    ) {
      return "client_credentials requires a confidential auth method";
    }

    if (client.agentTokenExchangeEnabled === true && client.tokenEndpointAuthMethod === "none") {
      return "agent token exchange requires a confidential auth method";
    }

    if (client.clientProfile === "db") {
      if (client.applicationType !== "web") {
        return "DB clients must have application_type web";
      }

      if (client.tokenEndpointAuthMethod !== "none") {
        return "DB clients must use token_endpoint_auth_method none";
      }

      if (
        client.redirectUris.length > 0 ||
        client.grantTypes.length > 0 ||
        client.responseTypes.length > 0
      ) {
        return "DB clients must not declare interactive OIDC flow metadata";
      }
    }

    return null;
  };

  const validateClaimHookConfiguration = (
    client: Client,
    claims: AccessTokenCustomClaim[]
  ): string | null => {
    const hasHookClaims = claims.some((claim) => claim.sourceType === "hook");

    if (hasHookClaims && !client.claimHookUrl) {
      return "hook custom claims require a claim_hook_url";
    }

    const hasAuthHeaderName =
      client.claimHookAuthHeaderName !== undefined &&
      client.claimHookAuthHeaderName !== null &&
      client.claimHookAuthHeaderName !== "";
    const hasAuthHeaderValue =
      client.claimHookAuthHeaderValue !== undefined &&
      client.claimHookAuthHeaderValue !== null &&
      client.claimHookAuthHeaderValue !== "";

    if (hasAuthHeaderName !== hasAuthHeaderValue) {
      return "claim hook auth header requires both name and value";
    }

    return null;
  };

  const policyToWire = (policy: ClientAuthMethodPolicy | null | undefined) =>
    policy == null ? null : {
      password: {
        enabled: policy.password.enabled,
        allow_registration: policy.password.allowRegistration,
        token_ttl_seconds: policy.password.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      magic_link: {
        enabled: policy.emailMagicLink.enabled,
        allow_registration: policy.emailMagicLink.allowRegistration,
        token_ttl_seconds: policy.emailMagicLink.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      passkey: {
        enabled: policy.passkey.enabled,
        allow_registration: policy.passkey.allowRegistration,
        token_ttl_seconds: policy.passkey.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      google: {
        enabled: policy.google.enabled,
        token_ttl_seconds: policy.google.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      apple: {
        enabled: policy.apple.enabled,
        token_ttl_seconds: policy.apple.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      facebook: {
        enabled: policy.facebook.enabled,
        token_ttl_seconds: policy.facebook.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      wechat: {
        enabled: policy.wechat.enabled,
        token_ttl_seconds: policy.wechat.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
      },
      mfa_required: policy.mfaRequired
    };

  const handleDiscovery = async (requestUrl: string) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl,
      oidcHost,
      tenantRepository
    });

    return issuerContext === null
      ? null
      : buildDiscoveryMetadata(issuerContext, {
          mcpResourcePolicy: mcpResourcePolicyFor(issuerContext),
          clientIdMetadataDocumentSupported: issuerContext.tenant.slug === "company" &&
            options.clientIdMetadataResolver !== undefined && options.advertiseClientIdMetadata !== false &&
            mcpResourcePolicyFor(issuerContext) !== null,
        });
  };

  const buildClientErrorRedirectUrl = ({
    error,
    errorDescription,
    redirectUri,
    state
  }: {
    error: string;
    errorDescription?: string;
    redirectUri: string;
    state: string | null;
  }) => {
    const redirectUrl = new URL(redirectUri);

    redirectUrl.searchParams.set("error", error);
    if (errorDescription !== undefined) {
      redirectUrl.searchParams.set("error_description", errorDescription);
    }
    if (state !== null) {
      redirectUrl.searchParams.set("state", state);
    }

    return redirectUrl.toString();
  };

  const recordAuthorizeAuditEvent = async ({
    actorId,
    actorType,
    eventType,
    payload,
    targetId,
    tenantId
  }: {
    actorId: string | null;
    actorType: string;
    eventType: "oidc.authorization.deferred" | "oidc.authorization.failed" | "oidc.authorization.succeeded";
    payload: Record<string, unknown> | null;
    targetId: string | null;
    tenantId: string;
  }) =>
    auditRepository.record({
      id: crypto.randomUUID(),
      actorType,
      actorId,
      tenantId,
      eventType,
      targetType: "oidc_client",
      targetId,
      payload,
      occurredAt: new Date().toISOString()
    });

  const recordAuditEventBestEffort = async (event: {
    actorType: string;
    actorId: string | null;
    tenantId: string | null;
    eventType: string;
    targetType: string | null;
    targetId: string | null;
    payload: Record<string, unknown> | null;
  }) => {
    try {
      await auditRepository.record({
        id: crypto.randomUUID(),
        actorType: event.actorType,
        actorId: event.actorId,
        tenantId: event.tenantId,
        eventType: event.eventType,
        targetType: event.targetType,
        targetId: event.targetId,
        payload: event.payload,
        occurredAt: new Date().toISOString()
      });
    } catch {
      return;
    }
  };

  const buildConsentUrl = (issuerContext: import("../domain/tenants/types").ResolvedIssuerContext) =>
    issuerContext.source === "custom_domain"
      ? `https://${issuerContext.requestHost}/consent`
      : `https://${authDomain}/api/consent/${issuerContext.tenant.slug}`;

  const createConsentChallenge = async (
    issuerContext: import("../domain/tenants/types").ResolvedIssuerContext,
    request: import("../domain/authorization/types").ValidatedAuthorizeRequest,
    userId: string
  ) => {
    const token = createOpaqueToken();
    const now = new Date();
    const challenge: ConsentChallenge = {
      id: crypto.randomUUID(),
      tenantId: issuerContext.tenant.id,
      issuer: issuerContext.issuer,
      clientId: request.clientId,
      userId,
      redirectUri: request.redirectUri,
      scope: request.scope,
      resource: request.resource,
      state: request.state,
      nonce: request.nonce,
      codeChallenge: request.codeChallenge,
      codeChallengeMethod: request.codeChallengeMethod,
      tokenHash: await sha256Base64Url(token),
      expiresAt: new Date(now.getTime() + 10 * 60 * 1000).toISOString(),
      consumedAt: null,
      createdAt: now.toISOString()
    };

    await consentChallengeRepository.create(challenge);
    const consentUrl = new URL(buildConsentUrl(issuerContext));
    consentUrl.searchParams.set("consent_challenge", token);
    return consentUrl.toString();
  };

  const escapeHtml = (value: string) =>
    value
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");

  // This script contains no challenge value or user metadata. Its sessionStorage
  // key is derived from the non-secret consent record ID, not its URL token.
  const consentSubmitScript = `(() => {
    const form = document.getElementById("consent-form");
    const decision = document.getElementById("consent-decision");
    const status = document.getElementById("consent-status");
    const buttons = Array.from(form.querySelectorAll("button[type=submit]"));
    const key = "ma-consent-submitted:" + form.dataset.pageMarker;
    let locked = false;
    const alreadySubmitted = () => {
      try { return sessionStorage.getItem(key) === "1"; } catch { return false; }
    };
    const lock = (message) => {
      locked = true;
      buttons.forEach(button => { button.disabled = true; });
      status.textContent = message;
    };
    const restore = () => {
      if (locked || alreadySubmitted()) {
        lock("授权请求已提交，请返回应用查看状态或重新发起授权。");
      }
    };
    form.addEventListener("submit", event => {
      if (locked || alreadySubmitted()) {
        event.preventDefault();
        restore();
        return;
      }
      // Disabled submit buttons are not successful form controls. Copy the
      // decision into the hidden control before locking the visible buttons.
      decision.value = event.submitter?.value === "approve" ? "approve" : "deny";
      decision.disabled = false;
      try { sessionStorage.setItem(key, "1"); } catch { /* server still enforces single use */ }
      lock("授权处理中，请稍候…");
    });
    window.addEventListener("pageshow", restore);
    restore();
  })();`;

  const setConsentNoCache = (context: Context) => {
    context.header("Cache-Control", "no-store, no-cache, must-revalidate");
    context.header("Pragma", "no-cache");
    context.header("Referrer-Policy", "no-referrer");
  };

  const invalidConsentChallenge = (context: Context) => {
    setConsentNoCache(context);
    if (!(context.req.header("accept") ?? "").toLowerCase().includes("text/html")) {
      return context.json({ error: "invalid_consent_challenge" }, 400);
    }
    context.header("Content-Security-Policy",
      "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
    return context.html(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>授权已处理或已过期</title></head>
<body><main><h1>授权已处理或已过期</h1><p>请返回应用查看状态或重新发起授权。</p></main></body></html>`, 400);
  };

  const buildConsentPage = ({
    clientName,
    challengeToken,
    resource,
    scope,
    tenantDisplayName,
    pageMarker,
    scriptNonce
  }: {
    clientName: string;
    challengeToken: string;
    resource: string | null;
    scope: string;
    tenantDisplayName: string;
    pageMarker: string;
    scriptNonce: string;
  }) => {
    const scopeItems = scope
      .split(/\s+/u)
      .filter(Boolean)
      .map((scopeName) => `<li>${escapeHtml(scopeName)}</li>`)
      .join("");
    const resourceMarkup = resource === null ? "" : `<p>目标资源：${escapeHtml(resource)}</p>`;

    return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>授权确认</title></head>
<body><main><h1>${escapeHtml(tenantDisplayName)} 授权确认</h1>
<p><strong>${escapeHtml(clientName)}</strong> 请求访问你的账号。</p>${resourceMarkup}
<p>请求权限：</p><ul>${scopeItems}</ul>
<form method="post" id="consent-form" data-page-marker="${escapeHtml(pageMarker)}"><input type="hidden" name="consent_challenge" value="${escapeHtml(challengeToken)}">
<input type="hidden" name="decision" value="" id="consent-decision" disabled>
<button type="submit" name="decision" value="approve">允许</button>
<button type="submit" name="decision" value="deny">拒绝</button>
<p id="consent-status" role="status" aria-live="polite"></p></form>
<script nonce="${escapeHtml(scriptNonce)}">${consentSubmitScript}</script></main></body></html>`;
  };

  const isProvisionConflictError = (error: unknown) => {
    return error instanceof Error && /already exists|duplicate|unique constraint failed/i.test(error.message);
  };

  const isAdminProvisionConflictError = (error: unknown) => {
    const seen = new Set<Error>();
    while (error instanceof Error && !seen.has(error)) {
      if (isProvisionConflictError(error)) return true;
      seen.add(error);
      error = error.cause;
    }
    return false;
  };

  const handleAuthorize = async (context: Context) => {
    const slug = context.req.param("tenant");
    const issuerContext = new URL(context.req.url).hostname === authDomain && slug
      ? await resolveIssuerContextBySlug({ slug, oidcHost, tenantRepository })
      : await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return context.notFound();
    }

    const url = new URL(context.req.url);
    const metadataId = url.searchParams.get("client_id") ?? "";
    if (options.clientIdMetadataResolver && issuerContext.tenant.slug === "company" &&
        isMetadataClientId(metadataId) && options.authRateLimiter) {
      const admission = await checkAuthLimit("cimd_authorize", () =>
        options.authRateLimiter!.admit("cimd_authorize", connectingIp(context), issuerContext.tenant.id + ":" + metadataId));
      if (admission !== "allowed") {
        return admission === "unavailable" ? context.json({ error: "temporarily_unavailable" }, 503)
          : context.json({ error: "too_many_requests" }, 429);
      }
    }
    const prompts = (url.searchParams.get("prompt") ?? "").split(/\s+/u);
    const resolvedSession = prompts.includes("login") ? null : await authorizeSessionResolver(context);
    const session =
      resolvedSession !== null && resolvedSession.tenantId !== issuerContext.tenant.id
        ? null
        : resolvedSession;
    // This exception belongs only to the explicitly configured company MCP
    // resource, never a default/other tenant MCP or a login-resume path.
    const companyPolicy = issuerContext.tenant.slug === "company" ? mcpResourcePolicyByTenant.get("company") : undefined;
    const companyConsent = companyPolicy !== undefined &&
      new URL(companyPolicy.resource).pathname === "/api/mcp" &&
      !prompts.includes("consent") && !prompts.includes("login")
      ? {
          resource: companyPolicy.resource,
          verifySession: async (candidate: AuthorizeSession) => activeCloudAgentEnrollment({
            repository: cloudAgentRepository,
            user: await userRepository.findUserById(candidate.tenantId, candidate.userId),
            tenantId: candidate.tenantId, userId: candidate.userId,
            sessionId: candidate.browserSessionId ?? "", now: new Date()
          })
        }
      : undefined;
    const result = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext, {
        redirectUri: url.searchParams.get("redirect_uri") ?? "",
        responseType: url.searchParams.get("response_type") ?? "",
        resource: url.searchParams.get("resource"),
        codeChallenge: url.searchParams.get("code_challenge"),
        codeChallengeMethod: url.searchParams.get("code_challenge_method"),
        scope: url.searchParams.get("scope") ?? "",
      }),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: url.searchParams.get("client_id") ?? "",
        redirectUri: url.searchParams.get("redirect_uri") ?? "",
        responseType: url.searchParams.get("response_type") ?? "",
        scope: url.searchParams.get("scope") ?? "",
        resource: url.searchParams.get("resource"),
        state: url.searchParams.get("state"),
        nonce: url.searchParams.get("nonce"),
        codeChallenge: url.searchParams.get("code_challenge"),
        codeChallengeMethod: url.searchParams.get("code_challenge_method")
      },
      session,
      promptNone: prompts.includes("none"),
      ownerEnrolledCompanyMcp: companyConsent,
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (result.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: session === null ? "anonymous" : "end_user",
        actorId: session?.userId ?? null,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.failed",
        targetId: result.clientId,
        payload: {
          client_id: result.clientId,
          reason: result.error,
          redirect_uri: result.redirectUri
        }
      });

      if (result.shouldRedirect && result.redirectUri !== null) {
        return context.redirect(
          buildClientErrorRedirectUrl({
            error: result.error,
            errorDescription: result.errorDescription,
            redirectUri: result.redirectUri,
            state: result.state
          }),
          302
        );
      }

      return context.json(
        result.errorDescription === undefined
          ? { error: result.error }
          : { error: result.error, error_description: result.errorDescription },
        result.error === "temporarily_unavailable" ? 503 : 400
      );
    }

    if (result.kind === "login_required") {
      const loginUrl =
        issuerContext.source === "custom_domain"
          ? new URL(`https://${issuerContext.requestHost}/login`)
          : new URL(`https://${authDomain}/login/${issuerContext.tenant.slug}`);

      loginUrl.searchParams.set("login_challenge", result.loginChallengeToken);
      loginUrl.searchParams.set("ui_locales", resolveUiLocale(
        url.searchParams.get("ui_locales"), context.req.header("accept-language")
      ));

      return context.redirect(loginUrl.toString(), 302);
    }

    if (result.kind === "consent_required") {
      await recordAuthorizeAuditEvent({
        actorType: session === null ? "anonymous" : "end_user",
        actorId: session?.userId ?? null,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.deferred",
        targetId: result.request.clientId,
        payload: {
          client_id: result.request.clientId,
          reason: "consent_required",
          redirect_uri: result.request.redirectUri
        }
      });

      if (consentUiEnabled && session !== null) {
        return context.redirect(
          await createConsentChallenge(issuerContext, result.request, session.userId),
          302
        );
      }

      return context.redirect(
        buildClientErrorRedirectUrl({
          error: "consent_required",
          redirectUri: result.request.redirectUri,
          state: result.request.state
        }),
        302
      );
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: result.session.userId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.succeeded",
      targetId: result.request.clientId,
      payload: {
        user_id: result.session.userId,
        redirect_uri: result.request.redirectUri,
        ...(result.approvalMode === undefined ? {} : { approval_mode: result.approvalMode })
      }
    });

    const redirectUrl = new URL(result.request.redirectUri);

    redirectUrl.searchParams.set("code", result.code);
    if (result.request.state !== null) {
      redirectUrl.searchParams.set("state", result.request.state);
    }

    return context.redirect(redirectUrl.toString(), 302);
  };

  const resolveConsentChallenge = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) {
      return { issuerContext: null, challenge: null, token: null, session: null };
    }

    const token = context.req.query("consent_challenge") ?? "";
    if (token.length === 0) {
      return { issuerContext, challenge: null, token, session: null };
    }

    const challenge = await consentChallengeRepository.findActiveByTokenHash(
      await sha256Base64Url(token)
    );
    const resolvedSession = await authorizeSessionResolver(context);
    const session =
      resolvedSession !== null && resolvedSession.tenantId === issuerContext.tenant.id
        ? resolvedSession
        : null;

    if (
      challenge === null ||
      challenge.tenantId !== issuerContext.tenant.id ||
      (session !== null && session.userId !== challenge.userId)
    ) {
      return { issuerContext, challenge: null, token, session };
    }

    return { issuerContext, challenge, token, session };
  };

  const handleConsentGet = async (context: Context) => {
    if (!consentUiEnabled) {
      return context.notFound();
    }

    const { issuerContext, challenge, session, token } = await resolveConsentChallenge(context);
    if (issuerContext === null) {
      return context.notFound();
    }
    if (challenge === null || session === null || token === null) {
      return invalidConsentChallenge(context);
    }

    const client = await clientsForIssuer(issuerContext).findByClientId(challenge.clientId);
    if (client === null || (isMetadataClientId(challenge.clientId) && !matchesMcpRegisteredRedirect(client.redirectUris, challenge.redirectUri, client.applicationType))) {
      return invalidConsentChallenge(context);
    }

    // Chromium 对表单提交后的整条 302 重定向链都执行 form-action（例如
    // api.devin.ai 回调后会再跳 app.devin.ai），所以 'self' https: 放行任意
    // https 跳转；已注册的 HTTPS 回调也可能继续跳到 OAuth native app 的
    // localhost / 127.0.0.1 动态监听端口。只放行这两个回环主机，不放宽到
    // 任意 HTTP。直接非 HTTPS 回调仍要求已注册的来源或自定义协议。
    // The callback was validated against the registered client before creating this challenge.
    const callbackUrl = new URL(challenge.redirectUri);
    const callbackOrigin = callbackUrl.origin === "null" ? callbackUrl.protocol : callbackUrl.origin;
    const formAction = callbackOrigin.startsWith("https:")
      ? "https: http://localhost:* http://127.0.0.1:*"
      : `https: ${callbackOrigin}`;
    const scriptNonce = crypto.randomUUID();
    context.header("Content-Security-Policy", `default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' ${formAction}; script-src 'nonce-${scriptNonce}'; style-src 'unsafe-inline'`);
    setConsentNoCache(context);
    return context.html(
      buildConsentPage({
        clientName: isMetadataClientId(client.clientId) ? client.clientName + " (" + new URL(client.clientId).hostname + ")" : client.clientName,
        challengeToken: token,
        resource: challenge.resource,
        scope: challenge.scope,
        tenantDisplayName: issuerContext.tenant.displayName,
        pageMarker: await sha256Base64Url("consent-ui:" + challenge.id),
        scriptNonce
      })
    );
  };

  const handleConsentPost = async (context: Context) => {
    if (!consentUiEnabled) {
      return context.notFound();
    }

    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const token = String(formData.get("consent_challenge") ?? "");
    const decision = String(formData.get("decision") ?? "deny");
    const challenge =
      token.length === 0
        ? null
        : await consentChallengeRepository.findActiveByTokenHash(await sha256Base64Url(token));
    const resolvedSession = await authorizeSessionResolver(context);
    const session =
      resolvedSession !== null && resolvedSession.tenantId === issuerContext.tenant.id
        ? resolvedSession
        : null;

    if (
      challenge === null ||
      session === null ||
      challenge.tenantId !== issuerContext.tenant.id ||
      session.userId !== challenge.userId
    ) {
      return invalidConsentChallenge(context);
    }

    if (isMetadataClientId(challenge.clientId)) {
      const current = await clientsForIssuer(issuerContext).findByClientId(challenge.clientId);
      if (!current || !matchesMcpRegisteredRedirect(current.redirectUris, challenge.redirectUri, current.applicationType)) {
        return invalidConsentChallenge(context);
      }
    }
    const consumed = await consentChallengeRepository.consumeById(
      challenge.id,
      new Date().toISOString()
    );
    if (!consumed) {
      return invalidConsentChallenge(context);
    }

    if (decision !== "approve") {
      await recordAuditEventBestEffort({
        actorType: "end_user",
        actorId: session.userId,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.consent.denied",
        targetType: "oidc_client",
        targetId: challenge.clientId,
        payload: { resource: challenge.resource, scope: challenge.scope }
      });

      return context.redirect(
        buildClientErrorRedirectUrl({
          error: "access_denied",
          redirectUri: challenge.redirectUri,
          state: challenge.state
        }),
        302
      );
    }

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: null,
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: challenge.clientId,
        redirectUri: challenge.redirectUri,
        responseType: "code",
        scope: challenge.scope,
        resource: challenge.resource,
        state: challenge.state,
        nonce: challenge.nonce,
        codeChallenge: challenge.codeChallenge,
        codeChallengeMethod: challenge.codeChallengeMethod
      },
      session,
      resourcePolicy: mcpResourcePolicyFor(issuerContext),
      consentGranted: true
    });

    if (authorizationResult.kind !== "authorization_granted") {
      if (isMetadataClientId(challenge.clientId) &&
          (authorizationResult.kind !== "error" || !authorizationResult.shouldRedirect)) {
        return invalidConsentChallenge(context);
      }
      const error = authorizationResult.kind === "error" ? authorizationResult.error : "invalid_request";
      return context.redirect(
        buildClientErrorRedirectUrl({
          error,
          errorDescription: authorizationResult.kind === "error" ? authorizationResult.errorDescription : undefined,
          redirectUri: challenge.redirectUri,
          state: challenge.state
        }),
        302
      );
    }

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: session.userId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.consent.granted",
      targetType: "oidc_client",
      targetId: challenge.clientId,
      payload: { resource: challenge.resource, scope: challenge.scope }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);
    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }
    return context.redirect(redirectUrl.toString(), 302);
  };

  const handleLoginEntry = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    return context.json(
      {
        error: "login_not_implemented",
        issuer: issuerContext.issuer,
        login_challenge: context.req.query("login_challenge") ?? null
      },
      501
    );
  };

  const findActiveLoginChallengeForTenant = (token: string, tenantId: string) =>
    findActiveLoginChallengeForTenantDomain({
      loginChallengeRepository: loginChallengeLookupRepository,
      tenantId,
      token
    });

  const handleChallengeInfo = async (context: Context) => {
    context.header("Content-Language", resolveUiLocale(
      context.req.query("ui_locales"), context.req.header("accept-language")
    ));
    context.header("Vary", "Accept-Language", { append: true });
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    const loginChallengeToken = context.req.query("login_challenge");
    if (!loginChallengeToken) {
      return context.json({ error: "missing_login_challenge" }, 400);
    }

    const challenge = await findActiveLoginChallengeForTenant(
      loginChallengeToken,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_login_challenge" }, 400);
    }

    // Look up client policy using the oidcClients.id (UUID) from the challenge's clientId (OAuth string)
    const client = await clientRepository.findByClientId(challenge.clientId);
    const policy = client !== null
      ? await clientAuthMethodPolicyRepository.findByClientId(client.id)
      : null;

    const methods: { method: string; allow_registration: boolean }[] = [];

    if (policy !== null) {
      if (policy.password.enabled) {
        methods.push({ method: "password", allow_registration: policy.password.allowRegistration });
      }
      if (policy.emailMagicLink.enabled && emailSender !== undefined) {
        methods.push({ method: "magic_link", allow_registration: policy.emailMagicLink.allowRegistration });
      }
      if (policy.passkey.enabled) {
        methods.push({ method: "passkey", allow_registration: policy.passkey.allowRegistration });
      }
    }
    // If policy is null (no row), return empty methods array (fail-safe: deny all)

    return context.json({
      tenant_display_name: issuerContext.tenant.displayName,
      ...(transactionalEmail?.tenants.has(issuerContext.tenant.slug) ? { transactional_email_available: true } : {}),
      methods
    });
  };

  const mfaCheckAfterFirstFactor = async ({
    authMethod,
    challenge,
    user,
  }: {
    authMethod: ClientAuthMethodName;
    challenge: import("../domain/authorization/types").LoginChallenge;
    user: { id: string; tenantId: string };
  }): Promise<{
    mfaRequired: false;
  } | {
    mfaRequired: true;
    mfaState: "pending_totp" | "pending_passkey_step_up" | "pending_enrollment";
    hasTotpFallback: boolean;
  }> => {
    const client = await clientRepository.findByClientId(challenge.clientId);
    const policy = client !== null
      ? await clientAuthMethodPolicyRepository.findByClientId(client.id)
      : null;

    if (policy === null || !policy.mfaRequired) {
      return { mfaRequired: false };
    }

    const hasTotpCred = (await totpRepository.findByTenantAndUser(
      challenge.tenantId,
      user.id
    )) !== null;
    const passkeyCreds = await passkeyRepository.listCredentialsByUserId(
      challenge.tenantId,
      user.id
    );
    const hasPasskeyCred = passkeyCreds.length > 0;

    let mfaState: "pending_totp" | "pending_passkey_step_up" | "pending_enrollment";
    let hasTotpFallback = false;

    if (hasPasskeyCred && hasTotpCred) {
      mfaState = "pending_passkey_step_up";
      hasTotpFallback = true;
    } else if (hasPasskeyCred) {
      mfaState = "pending_passkey_step_up";
    } else if (hasTotpCred) {
      mfaState = "pending_totp";
    } else {
      mfaState = "pending_enrollment";
    }

    await loginChallengeLookupRepository.setMfaState(
      challenge.id,
      user.id,
      mfaState,
      authMethod
    );

    return { mfaRequired: true, mfaState, hasTotpFallback };
  };

  const handlePasswordLogin = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json(
        {
          error: "invalid_request"
        },
        400
      );
    }

    const loginChallengeToken = String(formData.get("login_challenge") ?? "");
    const rateAccount = `${issuerContext.tenant.id}:${String(formData.get("username") ?? "")}`;
    const rateIp = connectingIp(context);
    const limiter = options.authRateLimiter;
    if (limiter !== undefined) {
      const admission = await checkAuthLimit("password_login", () => limiter.allow("password_login", rateIp, rateAccount));
      if (admission === "unavailable") return context.json({ error: "temporarily_unavailable" }, 503);
      if (admission === "limited") return context.json({ error: "too_many_requests" }, 429);
    }

    const result = await authenticateWithPassword({
      loginChallengeRepository: loginChallengeLookupRepository,
      loginChallengeToken,
      issuer: issuerContext.issuer,
      password: String(formData.get("password") ?? ""),
      tenantId: issuerContext.tenant.id,
      userRepository,
      username: String(formData.get("username") ?? "")
    });

    if (result.kind === "rejected") {
      if (result.reason === "invalid_credentials" && limiter !== undefined &&
          !(await recordAuthLimit("password_login", () => limiter.record("password_login", rateIp, rateAccount)))) {
        return context.json({ error: "temporarily_unavailable" }, 503);
      }
      const status =
        result.reason === "password_login_disabled"
          ? 403
          : result.reason === "invalid_login_challenge"
            ? 400
            : 401;
      const error =
        result.reason === "password_login_disabled"
          ? "password_login_disabled"
          : result.reason === "invalid_login_challenge"
            ? "invalid_request"
            : "invalid_credentials";

      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "user.password_login.failed",
        targetType: "user",
        targetId: null,
        payload: {
          reason: result.reason
        }
      });

      return context.json(
        {
          error
        },
        status
      );
    }

    const mfaCheck = await mfaCheckAfterFirstFactor({
      authMethod: "password",
      challenge: result.challenge,
      user: result.user
    });

    if (mfaCheck.mfaRequired) {
      return context.json(
        {
          mfa_state: mfaCheck.mfaState,
          login_challenge: loginChallengeToken,
          ...(mfaCheck.hasTotpFallback ? { has_totp_fallback: true } : {})
        },
        200
      );
    }

    const consumeSucceeded = await loginChallengeLookupRepository.consume(
      result.challenge.id,
      new Date().toISOString()
    );

    if (!consumeSucceeded) {
      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "user.password_login.failed",
        targetType: "user",
        targetId: null,
        payload: { reason: "invalid_login_challenge" }
      });
      return context.json({ error: "invalid_request" }, 400);
    }

    const { session, sessionToken } = await issueBrowserSession(context, result.user.tenantId, result.user.id);

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: result.user.id,
      tenantId: issuerContext.tenant.id,
      eventType: "user.password_login.succeeded",
      targetType: "user",
      targetId: result.user.id,
      payload: {
        client_id: result.challenge.clientId
      }
    });

    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(issuerContext.issuer).protocol === "https:",
        sessionToken
      })
    );

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: "password",
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: result.challenge.clientId,
        redirectUri: result.challenge.redirectUri,
        responseType: "code",
        scope: result.challenge.scope,
        resource: result.challenge.resource ?? null,
        state: result.challenge.state.length === 0 ? null : result.challenge.state,
        nonce: result.challenge.nonce,
        codeChallenge: result.challenge.codeChallenge,
        codeChallengeMethod: result.challenge.codeChallengeMethod
      },
      session: {
        userId: result.user.id,
        tenantId: result.user.tenantId
      },
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (authorizationResult.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.failed",
        targetId: authorizationResult.clientId,
        payload: {
          client_id: authorizationResult.clientId,
          reason: authorizationResult.error,
          redirect_uri: authorizationResult.redirectUri
        }
      });

      if (authorizationResult.shouldRedirect && authorizationResult.redirectUri !== null) {
        return context.json(
          {
            redirect_uri: buildClientErrorRedirectUrl({
              error: authorizationResult.error,
              errorDescription: authorizationResult.errorDescription,
              redirectUri: authorizationResult.redirectUri,
              state: authorizationResult.state
            })
          },
          200
        );
      }

      return context.json(
        authorizationResult.errorDescription === undefined
          ? { error: authorizationResult.error }
          : {
            error: authorizationResult.error,
            error_description: authorizationResult.errorDescription
          },
        400
      );
    }

    if (authorizationResult.kind === "consent_required") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.deferred",
        targetId: authorizationResult.request.clientId,
        payload: {
          client_id: authorizationResult.request.clientId,
          reason: "consent_required",
          redirect_uri: authorizationResult.request.redirectUri
        }
      });

      const redirectUri = consentUiEnabled
        ? await createConsentChallenge(issuerContext, authorizationResult.request, result.user.id)
        : buildClientErrorRedirectUrl({
            error: "consent_required",
            redirectUri: authorizationResult.request.redirectUri,
            state: authorizationResult.request.state
          });

      return context.json({ redirect_uri: redirectUri }, 200);
    }

    if (authorizationResult.kind !== "authorization_granted") {
      return context.json(
        {
          error: "invalid_request"
        },
        400
      );
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: authorizationResult.session.userId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.succeeded",
      targetId: authorizationResult.request.clientId,
      payload: {
        user_id: authorizationResult.session.userId,
        redirect_uri: authorizationResult.request.redirectUri
      }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);

    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }

    // The user_session cookie is already set, so the login page can offer passkey registration
    // before it follows redirect_uri. The offer is skippable and never blocks the login.
    const offerPasskeyEnrollment = await shouldOfferPasskeyEnrollment(result.challenge, result.user);

    return context.json(
      {
        redirect_uri: redirectUrl.toString(),
        ...(offerPasskeyEnrollment ? { passkey_enrollment_offer: true } : {})
      },
      200
    );
  };

  const handleMagicLinkRequest = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    // No sender is an intentionally unavailable method, not an upstream failure.
    // Decline before using account input, the challenge store, or rate-limit writes.
    if (emailSender === undefined) return context.json({ error: "email_delivery_unavailable" }, 403);

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const rateAccount = `${issuerContext.tenant.id}:${String(formData.get("email") ?? "")}`;
    const rateIp = connectingIp(context);
    const limiter = options.authRateLimiter;
    if (limiter !== undefined) {
      const admission = await checkAuthLimit("magic_link_request", () => limiter.admit("magic_link_request", rateIp, rateAccount));
      if (admission === "unavailable") return context.json({ error: "temporarily_unavailable" }, 503);
      if (admission === "limited") return context.json({ error: "too_many_requests" }, 429);
    }

    const result = await requestMagicLink({
      email: String(formData.get("email") ?? ""),
      emailDeliveryAvailable: true,
      issuer: issuerContext.issuer,
      loginChallengeRepository: loginChallengeLookupRepository,
      loginChallengeToken: String(formData.get("login_challenge") ?? ""),
      magicLinkRepository,
      tenantId: issuerContext.tenant.id,
      userRepository
    });

    if (result.kind === "rejected") {
      if (result.reason === "magic_link_login_disabled") {
        return context.json({ error: "magic_link_login_disabled" }, 403);
      }
      // For user_not_found and invalid_login_challenge we return 400 to avoid leaking info
      return context.json({ error: "invalid_request" }, 400);
    }

    const uiLocales = String(formData.get("ui_locales") ?? "");
    const acceptLanguage = context.req.header("accept-language") ?? "";
    const emailLocale: EmailLocale = uiLocales.startsWith("en") || (!uiLocales && acceptLanguage.toLowerCase().startsWith("en"))
      ? "en"
      : "zh";
    const magicLinkUrl = new URL(`https://auth.${authDomain}/login/${issuerContext.tenant.slug}`);
    magicLinkUrl.searchParams.set("login_challenge", String(formData.get("login_challenge") ?? ""));
    magicLinkUrl.searchParams.set("token", result.token);
    const rendered = renderMagicLinkEmail({
      locale: emailLocale,
      link: magicLinkUrl.toString(),
      tenantDisplayName: issuerContext.tenant.displayName,
      expiresMinutes: 15
    });
    await emailSender.send({ to: String(formData.get("email") ?? "").trim(), ...rendered });

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: result.user.id,
      tenantId: issuerContext.tenant.id,
      eventType: "user.magic_link.requested",
      targetType: "user",
      targetId: result.user.id,
      payload: { client_id: result.challenge.clientId }
    });

    return context.json({ delivered: true }, 200);
  };

  const handleMagicLinkConsume = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const loginChallengeToken = String(formData.get("login_challenge") ?? "");

    const result = await consumeMagicLink({
      loginChallengeRepository: loginChallengeLookupRepository,
      magicLinkRepository,
      token: String(formData.get("token") ?? ""),
      userRepository
    });

    if (result.kind === "rejected") {
      return context.json({ error: result.reason }, 400);
    }

    const mfaCheckMl = await mfaCheckAfterFirstFactor({
      authMethod: "magic_link",
      challenge: result.challenge,
      user: result.user
    });

    if (mfaCheckMl.mfaRequired) {
      return context.json(
        {
          mfa_state: mfaCheckMl.mfaState,
          login_challenge: loginChallengeToken,
          ...(mfaCheckMl.hasTotpFallback ? { has_totp_fallback: true } : {})
        },
        200
      );
    }

    const consumeSucceeded = await loginChallengeLookupRepository.consume(
      result.challenge.id,
      new Date().toISOString()
    );

    if (!consumeSucceeded) {
      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "user.magic_link.login.failed",
        targetType: "user",
        targetId: null,
        payload: { reason: "invalid_login_challenge" }
      });
      return context.json({ error: "invalid_request" }, 400);
    }

    const { session, sessionToken } = await issueBrowserSession(context, result.user.tenantId, result.user.id);

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: result.user.id,
      tenantId: issuerContext.tenant.id,
      eventType: "user.magic_link.consumed",
      targetType: "user",
      targetId: result.user.id,
      payload: { client_id: result.challenge.clientId }
    });

    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(issuerContext.issuer).protocol === "https:",
        sessionToken
      })
    );

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: "magic_link",
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: result.challenge.clientId,
        redirectUri: result.challenge.redirectUri,
        responseType: "code",
        scope: result.challenge.scope,
        resource: result.challenge.resource ?? null,
        state: result.challenge.state.length === 0 ? null : result.challenge.state,
        nonce: result.challenge.nonce,
        codeChallenge: result.challenge.codeChallenge,
        codeChallengeMethod: result.challenge.codeChallengeMethod
      },
      session: {
        userId: result.user.id,
        tenantId: result.user.tenantId
      },
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (authorizationResult.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.failed",
        targetId: authorizationResult.clientId,
        payload: {
          client_id: authorizationResult.clientId,
          reason: authorizationResult.error,
          redirect_uri: authorizationResult.redirectUri
        }
      });

      if (authorizationResult.shouldRedirect && authorizationResult.redirectUri !== null) {
        return context.json(
          {
            redirect_uri: buildClientErrorRedirectUrl({
              error: authorizationResult.error,
              errorDescription: authorizationResult.errorDescription,
              redirectUri: authorizationResult.redirectUri,
              state: authorizationResult.state
            })
          },
          200
        );
      }

      return context.json({ error: authorizationResult.error }, 400);
    }

    if (authorizationResult.kind === "consent_required") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.deferred",
        targetId: authorizationResult.request.clientId,
        payload: {
          client_id: authorizationResult.request.clientId,
          reason: "consent_required",
          redirect_uri: authorizationResult.request.redirectUri
        }
      });

      const redirectUri = consentUiEnabled
        ? await createConsentChallenge(issuerContext, authorizationResult.request, result.user.id)
        : buildClientErrorRedirectUrl({
            error: "consent_required",
            redirectUri: authorizationResult.request.redirectUri,
            state: authorizationResult.request.state
          });

      return context.json({ redirect_uri: redirectUri }, 200);
    }

    if (authorizationResult.kind !== "authorization_granted") {
      return context.json({ error: "invalid_request" }, 400);
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: authorizationResult.session.userId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.succeeded",
      targetId: authorizationResult.request.clientId,
      payload: {
        user_id: authorizationResult.session.userId,
        redirect_uri: authorizationResult.request.redirectUri
      }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);
    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }

    return context.json({ redirect_uri: redirectUrl.toString() }, 200);
  };

  const handlePasskeyEnrollStart = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    // Registration only runs inside an authenticated session of this tenant. The user comes from
    // the session; any user_id in the request body is ignored.
    const sessionUserId = await resolveSessionUserId(context, issuerContext.tenant.id);

    if (sessionUserId === null) {
      return context.json({ error: "authentication_required" }, 401);
    }

    const result = await startPasskeyEnrollment({
      passkeyRepository,
      relyingParty: resolvePasskeyRelyingParty(issuerContext),
      tenantId: issuerContext.tenant.id,
      userId: sessionUserId,
      userRepository
    });

    if (result.kind === "rejected") {
      if (result.reason === "passkey_disabled") {
        return context.json({ error: "passkey_disabled" }, 403);
      }
      return context.json({ error: "passkey_enrollment_not_allowed" }, 403);
    }

    return context.json({
      ceremony_id: result.ceremonyId,
      options: result.options
    });
  };

  const handlePasskeyEnrollFinish = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    const sessionUserId = await resolveSessionUserId(context, issuerContext.tenant.id);

    if (sessionUserId === null) {
      return context.json({ error: "authentication_required" }, 401);
    }

    const payload = passkeyEnrollFinishPayloadSchema.safeParse(await readJsonBody(context));

    if (!payload.success) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const result = await finishPasskeyEnrollment({
      ceremonyId: payload.data.ceremony_id,
      passkeyRepository,
      relyingParty: resolvePasskeyRelyingParty(issuerContext),
      response: payload.data.credential as unknown as RegistrationResponseJSON,
      tenantId: issuerContext.tenant.id,
      userId: sessionUserId
    });

    if (result.kind === "rejected") {
      await recordAuditEventBestEffort({
        actorType: "end_user",
        actorId: sessionUserId,
        tenantId: issuerContext.tenant.id,
        eventType: "user.passkey.enrollment.failed",
        targetType: "user",
        targetId: sessionUserId,
        payload: { reason: result.reason }
      });

      return context.json(
        { error: result.reason },
        result.reason === "duplicate_credential" ? 409 : 400
      );
    }

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: sessionUserId,
      tenantId: issuerContext.tenant.id,
      eventType: "user.passkey.enrollment.succeeded",
      targetType: "user",
      targetId: sessionUserId,
      payload: { credential_id: result.credentialId }
    });

    return context.json({ enrolled: true });
  };

  const handlePasskeyLoginStart = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const loginChallengeToken = String(formData.get("login_challenge") ?? "");
    const loginChallenge = await findActiveLoginChallengeForTenant(
      loginChallengeToken,
      issuerContext.tenant.id
    );

    if (loginChallenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }

    if (!(await isPasskeyEnabledForClient(loginChallenge.clientId))) {
      return context.json({ error: "passkey_disabled" }, 403);
    }

    const result = await startPasskeyLogin({
      issuer: issuerContext.issuer,
      loginChallengeRepository: loginChallengeLookupRepository,
      loginChallengeToken,
      passkeyRepository,
      relyingParty: resolvePasskeyRelyingParty(issuerContext),
      tenantId: issuerContext.tenant.id,
      userRepository
    });

    if (result.kind === "rejected") {
      if (result.reason === "passkey_disabled") {
        return context.json({ error: "passkey_disabled" }, 403);
      }
      return context.json({ error: "invalid_request" }, 400);
    }

    return context.json({
      ceremony_id: result.ceremonyId,
      options: result.options
    });
  };

  const handlePasskeyLoginFinish = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);

    if (issuerContext === null) {
      return context.notFound();
    }

    const payload = passkeyLoginFinishPayloadSchema.safeParse(await readJsonBody(context));

    if (!payload.success) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const loginChallengeToken = payload.data.login_challenge;
    const loginChallenge = await findActiveLoginChallengeForTenant(
      loginChallengeToken,
      issuerContext.tenant.id
    );

    if (loginChallenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }

    if (!(await isPasskeyEnabledForClient(loginChallenge.clientId))) {
      return context.json({ error: "passkey_disabled" }, 403);
    }

    const result = await finishPasskeyLogin({
      ceremonyId: payload.data.ceremony_id,
      loginChallengeRepository: loginChallengeLookupRepository,
      loginChallengeToken,
      passkeyRepository,
      relyingParty: resolvePasskeyRelyingParty(issuerContext),
      response: payload.data.credential as unknown as AuthenticationResponseJSON,
      tenantId: issuerContext.tenant.id,
      userRepository
    });

    if (result.kind === "rejected") {
      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "user.passkey.login.failed",
        targetType: "user",
        targetId: null,
        payload: { reason: result.reason }
      });

      const status = result.reason === "invalid_credentials" ? 401 : 400;
      return context.json({ error: result.reason }, status);
    }

    const mfaCheckPk = await mfaCheckAfterFirstFactor({
      authMethod: "passkey",
      challenge: result.challenge,
      user: result.user
    });

    if (mfaCheckPk.mfaRequired) {
      return context.json(
        {
          mfa_state: mfaCheckPk.mfaState,
          login_challenge: loginChallengeToken,
          ...(mfaCheckPk.hasTotpFallback ? { has_totp_fallback: true } : {})
        },
        200
      );
    }

    const consumeSucceeded = await loginChallengeLookupRepository.consume(
      result.challenge.id,
      new Date().toISOString()
    );

    if (!consumeSucceeded) {
      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "user.passkey.login.failed",
        targetType: "user",
        targetId: null,
        payload: { reason: "invalid_login_challenge" }
      });
      return context.json({ error: "invalid_request" }, 400);
    }

    const { session, sessionToken } = await issueBrowserSession(context, result.user.tenantId, result.user.id);

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: result.user.id,
      tenantId: issuerContext.tenant.id,
      eventType: "user.passkey.login.succeeded",
      targetType: "user",
      targetId: result.user.id,
      payload: { client_id: result.challenge.clientId }
    });

    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(issuerContext.issuer).protocol === "https:",
        sessionToken
      })
    );

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: "passkey",
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: result.challenge.clientId,
        redirectUri: result.challenge.redirectUri,
        responseType: "code",
        scope: result.challenge.scope,
        resource: result.challenge.resource ?? null,
        state: result.challenge.state.length === 0 ? null : result.challenge.state,
        nonce: result.challenge.nonce,
        codeChallenge: result.challenge.codeChallenge,
        codeChallengeMethod: result.challenge.codeChallengeMethod
      },
      session: {
        userId: result.user.id,
        tenantId: result.user.tenantId
      },
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (authorizationResult.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.failed",
        targetId: authorizationResult.clientId,
        payload: {
          client_id: authorizationResult.clientId,
          reason: authorizationResult.error,
          redirect_uri: authorizationResult.redirectUri
        }
      });

      if (authorizationResult.shouldRedirect && authorizationResult.redirectUri !== null) {
        return context.json(
          {
            redirect_uri: buildClientErrorRedirectUrl({
              error: authorizationResult.error,
              errorDescription: authorizationResult.errorDescription,
              redirectUri: authorizationResult.redirectUri,
              state: authorizationResult.state
            })
          },
          200
        );
      }

      return context.json({ error: authorizationResult.error }, 400);
    }

    if (authorizationResult.kind === "consent_required") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: result.user.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.deferred",
        targetId: authorizationResult.request.clientId,
        payload: {
          client_id: authorizationResult.request.clientId,
          reason: "consent_required",
          redirect_uri: authorizationResult.request.redirectUri
        }
      });

      const redirectUri = consentUiEnabled
        ? await createConsentChallenge(issuerContext, authorizationResult.request, result.user.id)
        : buildClientErrorRedirectUrl({
            error: "consent_required",
            redirectUri: authorizationResult.request.redirectUri,
            state: authorizationResult.request.state
          });

      return context.json({ redirect_uri: redirectUri }, 200);
    }

    if (authorizationResult.kind !== "authorization_granted") {
      return context.json({ error: "invalid_request" }, 400);
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: authorizationResult.session.userId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.succeeded",
      targetId: authorizationResult.request.clientId,
      payload: {
        user_id: authorizationResult.session.userId,
        redirect_uri: authorizationResult.request.redirectUri
      }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);
    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }

    return context.json({ redirect_uri: redirectUrl.toString() }, 200);
  };

  // Completes login only after the caller has atomically consumed the challenge.
  const completeLoginAfterChallengeConsumed = async (
    context: Context,
    issuerContext: import("../domain/tenants/types").ResolvedIssuerContext,
    challenge: import("../domain/authorization/types").LoginChallenge,
    userId: string
  ): Promise<Response> => {
    const { session, sessionToken } = await issueBrowserSession(context, challenge.tenantId, userId);

    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(issuerContext.issuer).protocol === "https:",
        sessionToken
      })
    );

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: challenge.authMethod ?? null,
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: challenge.clientId,
        redirectUri: challenge.redirectUri,
        responseType: "code",
        scope: challenge.scope,
        resource: challenge.resource ?? null,
        state: challenge.state.length === 0 ? null : challenge.state,
        nonce: challenge.nonce,
        codeChallenge: challenge.codeChallenge,
        codeChallengeMethod: challenge.codeChallengeMethod
      },
      session: { userId, tenantId: challenge.tenantId },
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (authorizationResult.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: userId,
        tenantId: challenge.tenantId,
        eventType: "oidc.authorization.failed",
        targetId: authorizationResult.clientId,
        payload: {
          client_id: authorizationResult.clientId,
          reason: authorizationResult.error,
          redirect_uri: authorizationResult.redirectUri
        }
      });

      if (authorizationResult.shouldRedirect && authorizationResult.redirectUri !== null) {
        return context.json(
          {
            redirect_uri: buildClientErrorRedirectUrl({
              error: authorizationResult.error,
              errorDescription: authorizationResult.errorDescription,
              redirectUri: authorizationResult.redirectUri,
              state: authorizationResult.state
            })
          },
          200
        );
      }

      return context.json({ error: authorizationResult.error }, 400);
    }

    if (authorizationResult.kind === "consent_required") {
      const redirectUri = consentUiEnabled
        ? await createConsentChallenge(issuerContext, authorizationResult.request, userId)
        : buildClientErrorRedirectUrl({
            error: "consent_required",
            redirectUri: authorizationResult.request.redirectUri,
            state: authorizationResult.request.state
          });

      return context.json({ redirect_uri: redirectUri }, 200);
    }

    if (authorizationResult.kind !== "authorization_granted") {
      return context.json({ error: "invalid_request" }, 400);
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: userId,
      tenantId: challenge.tenantId,
      eventType: "oidc.authorization.succeeded",
      targetId: authorizationResult.request.clientId,
      payload: {
        user_id: userId,
        redirect_uri: authorizationResult.request.redirectUri
      }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);
    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }

    return context.json({ redirect_uri: redirectUrl.toString() }, 200);
  };

  const handleMfaTotpVerify = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    let payload: { login_challenge?: string; code?: string };
    try { payload = await context.req.json(); } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const token = (payload.login_challenge ?? "").trim();
    const code = (payload.code ?? "").trim();
    if (!token || !code) return context.json({ error: "invalid_request" }, 400);

    const challenge = await findActiveLoginChallengeForTenant(
      token,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (challenge.mfaState !== "pending_totp" || challenge.authenticatedUserId === null) {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }

    const totpCred = await totpRepository.findByTenantAndUser(
      challenge.tenantId, challenge.authenticatedUserId
    );
    if (totpCred === null) return context.json({ error: "totp_not_enrolled" }, 400);

    const secret = await decryptTotpSecret(totpCred.secretEncrypted, await resolveTotpEncryptionKey());
    const result = await verifyTotpCode({ secret, code, lastUsedWindow: totpCred.lastUsedWindow });

    if (result.kind !== "valid") {
      const newCount = await loginChallengeLookupRepository.incrementMfaAttemptCount(challenge.id);
      if (newCount >= 5) {
        await loginChallengeLookupRepository.consume(challenge.id, new Date().toISOString());
        await recordAuditEventBestEffort({
          actorType: "user", actorId: challenge.authenticatedUserId,
          tenantId: challenge.tenantId, eventType: "mfa.challenge.invalidated",
          targetType: "login_challenge", targetId: challenge.id, payload: null
        });
        return context.json({ error: "challenge_invalidated" }, 401);
      }
      await recordAuditEventBestEffort({
        actorType: "user", actorId: challenge.authenticatedUserId,
        tenantId: challenge.tenantId, eventType: "mfa.totp.failed",
        targetType: "login_challenge", targetId: challenge.id, payload: null
      });
      return context.json({
        error: result.kind === "replay" ? "replay" : "invalid_code",
        remaining_attempts: 5 - newCount
      }, 401);
    }

    const consumed = await loginChallengeLookupRepository.consume(
      challenge.id,
      new Date().toISOString()
    );
    if (!consumed) {
      return context.json({ error: "invalid_request" }, 400);
    }

    await totpRepository.updateLastUsedWindow(totpCred.id, result.windowIndex);
    await loginChallengeLookupRepository.satisfyMfa(challenge.id);
    await recordAuditEventBestEffort({
      actorType: "user", actorId: challenge.authenticatedUserId,
      tenantId: challenge.tenantId, eventType: "mfa.totp.verified",
      targetType: "login_challenge", targetId: challenge.id, payload: null
    });

    return completeLoginAfterChallengeConsumed(
      context,
      issuerContext,
      challenge,
      challenge.authenticatedUserId
    );
  };

  const handleMfaPasskeyStart = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    const payload = mfaPasskeyStartPayloadSchema.safeParse(await readJsonBody(context));
    if (!payload.success) return context.json({ error: "invalid_request" }, 400);

    const challenge = await findActiveLoginChallengeForTenant(
      payload.data.login_challenge.trim(),
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (challenge.mfaState !== "pending_passkey_step_up" || challenge.authenticatedUserId === null) {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }

    const credentials = await passkeyRepository.listCredentialsByUserId(
      challenge.tenantId, challenge.authenticatedUserId
    );

    const options = await createPasskeyStepUpOptions({
      credentials,
      relyingParty: resolvePasskeyRelyingParty(issuerContext)
    });

    // Only the hash is stored. The finish call must echo the challenge back.
    await mfaPasskeyChallengeRepository.create({
      id: crypto.randomUUID(),
      tenantId: challenge.tenantId,
      loginChallengeId: challenge.id,
      challengeHash: await sha256Base64Url(options.challenge),
      expiresAt: challenge.expiresAt,
      consumedAt: null,
      createdAt: new Date().toISOString()
    });

    return context.json({ options });
  };

  const handleMfaPasskeyFinish = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    const payload = mfaPasskeyFinishPayloadSchema.safeParse(await readJsonBody(context));
    if (!payload.success) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const challengeValue = payload.data.challenge;
    const assertion = payload.data.credential;

    const challenge = await findActiveLoginChallengeForTenant(
      payload.data.login_challenge.trim(),
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (challenge.mfaState !== "pending_passkey_step_up" || challenge.authenticatedUserId === null) {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }

    // The challenge must be one this server issued for this login, and it is single-use.
    const now = new Date().toISOString();
    const mfaChallenge = await mfaPasskeyChallengeRepository.consumeByChallengeHash(
      await sha256Base64Url(challengeValue),
      now,
      now
    );
    if (mfaChallenge === null || mfaChallenge.loginChallengeId !== challenge.id) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const credential = await passkeyRepository.findCredentialByCredentialId(
      challenge.tenantId,
      assertion.id
    );
    // Only a credential owned by the user who passed the first factor can complete the step-up.
    const ownedCredential =
      credential !== null && credential.userId === challenge.authenticatedUserId ? credential : null;

    const rejectAttempt = async (error: "credential_not_found" | "passkey_verification_failed") => {
      const newCount = await loginChallengeLookupRepository.incrementMfaAttemptCount(challenge.id);
      if (newCount >= 5) {
        await loginChallengeLookupRepository.consume(challenge.id, new Date().toISOString());
        await recordAuditEventBestEffort({
          actorType: "user", actorId: challenge.authenticatedUserId,
          tenantId: challenge.tenantId, eventType: "mfa.challenge.invalidated",
          targetType: "login_challenge", targetId: challenge.id, payload: null
        });
        return context.json({ error: "challenge_invalidated" }, 401);
      }
      if (error === "credential_not_found") {
        return context.json({ error, remaining_attempts: 5 - newCount }, 400);
      }
      await recordAuditEventBestEffort({
        actorType: "user", actorId: challenge.authenticatedUserId,
        tenantId: challenge.tenantId, eventType: "mfa.passkey_stepup.failed",
        targetType: "login_challenge", targetId: challenge.id, payload: null
      });
      return context.json({ error, remaining_attempts: 5 - newCount }, 401);
    };

    if (ownedCredential === null) {
      return rejectAttempt("credential_not_found");
    }

    const assertionResult = await verifyPasskeyAssertion({
      credential: ownedCredential,
      expectedChallenge: challengeValue,
      relyingParty: resolvePasskeyRelyingParty(issuerContext),
      response: assertion as unknown as AuthenticationResponseJSON
    });

    if (assertionResult === null) {
      return rejectAttempt("passkey_verification_failed");
    }

    await passkeyRepository.updateCredentialAfterAssertion(ownedCredential.id, {
      signCount: assertionResult.newCounter,
      backedUp: assertionResult.backedUp,
      updatedAt: now
    });

    const consumed = await loginChallengeLookupRepository.consume(
      challenge.id,
      new Date().toISOString()
    );
    if (!consumed) {
      return context.json({ error: "invalid_request" }, 400);
    }

    await loginChallengeLookupRepository.satisfyMfa(challenge.id);
    await recordAuditEventBestEffort({
      actorType: "user", actorId: challenge.authenticatedUserId,
      tenantId: challenge.tenantId, eventType: "mfa.passkey_stepup.verified",
      targetType: "login_challenge", targetId: challenge.id, payload: null
    });

    return completeLoginAfterChallengeConsumed(
      context,
      issuerContext,
      challenge,
      challenge.authenticatedUserId
    );
  };

  const handleMfaTotpEnrollStart = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    let payload: { login_challenge?: string };
    try { payload = await context.req.json(); } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const token = (payload.login_challenge ?? "").trim();
    if (!token) return context.json({ error: "invalid_request" }, 400);

    const challenge = await findActiveLoginChallengeForTenant(
      token,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (challenge.mfaState !== "pending_enrollment" || challenge.authenticatedUserId === null) {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }

    const rawSecret = generateTotpSecret();
    const secretEncrypted = await encryptTotpSecret(rawSecret, await resolveTotpEncryptionKey());

    await loginChallengeLookupRepository.setTotpEnrollmentSecret(challenge.id, secretEncrypted);

    const user = await userRepository.findUserById(challenge.tenantId, challenge.authenticatedUserId);
    const userEmail = user?.email ?? challenge.authenticatedUserId;
    const issuerLabel = encodeURIComponent(issuerContext.tenant.displayName);
    const accountLabel = encodeURIComponent(userEmail);
    const provisioningUri = `otpauth://totp/${issuerLabel}:${accountLabel}?secret=${rawSecret}&issuer=${issuerLabel}&algorithm=SHA1&digits=6&period=30`;

    return context.json({ provisioning_uri: provisioningUri, secret: rawSecret });
  };

  const handleMfaTotpEnrollFinish = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    let payload: { login_challenge?: string; code?: string };
    try { payload = await context.req.json(); } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const token = (payload.login_challenge ?? "").trim();
    const code = (payload.code ?? "").trim();
    if (!token || !code) return context.json({ error: "invalid_request" }, 400);

    const challenge = await findActiveLoginChallengeForTenant(
      token,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (
      challenge.mfaState !== "pending_enrollment" ||
      challenge.authenticatedUserId === null ||
      challenge.totpEnrollmentSecretEncrypted === null
    ) {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }

    const secret = await decryptTotpSecret(
      challenge.totpEnrollmentSecretEncrypted, await resolveTotpEncryptionKey()
    );
    const result = await verifyTotpCode({ secret, code, lastUsedWindow: 0 });

    if (result.kind !== "valid") {
      const newCount = await loginChallengeLookupRepository.incrementEnrollmentAttemptCount(challenge.id);
      if (newCount >= 5) {
        await loginChallengeLookupRepository.consume(challenge.id, new Date().toISOString());
        await recordAuditEventBestEffort({
          actorType: "user", actorId: challenge.authenticatedUserId,
          tenantId: challenge.tenantId, eventType: "mfa.enrollment.invalidated",
          targetType: "login_challenge", targetId: challenge.id, payload: null
        });
        return context.json({ error: "challenge_invalidated" }, 401);
      }
      return context.json({ error: "invalid_code", remaining_attempts: 5 - newCount }, 401);
    }

    const now = new Date().toISOString();
    const consumed = await loginChallengeLookupRepository.consume(challenge.id, now);
    if (!consumed) {
      return context.json({ error: "invalid_request" }, 400);
    }

    // Persist the credential only after the expiry-safe atomic consume succeeds.
    try {
      await totpRepository.create({
        id: crypto.randomUUID(),
        tenantId: challenge.tenantId,
        userId: challenge.authenticatedUserId,
        secretEncrypted: challenge.totpEnrollmentSecretEncrypted,
        algorithm: "SHA1",
        digits: 6,
        period: 30,
        lastUsedWindow: result.windowIndex,
        enrolledAt: now,
        createdAt: now
      });
    } catch (err) {
      if (!isProvisionConflictError(err)) throw err;
      // A concurrent request already created the credential; this request owns
      // the consumed login challenge and can safely continue login.
    }

    await loginChallengeLookupRepository.completeEnrollment(challenge.id);
    await recordAuditEventBestEffort({
      actorType: "user", actorId: challenge.authenticatedUserId,
      tenantId: challenge.tenantId, eventType: "mfa.totp.enrolled",
      targetType: "login_challenge", targetId: challenge.id, payload: null
    });

    return completeLoginAfterChallengeConsumed(
      context,
      issuerContext,
      challenge,
      challenge.authenticatedUserId
    );
  };

  const handleMfaSwitchToTotp = async (context: Context) => {
    const issuerContext = await resolveLoginIssuerContext(context);
    if (issuerContext === null) return context.notFound();

    let payload: { login_challenge?: string };
    try { payload = await context.req.json(); } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const token = (payload.login_challenge ?? "").trim();
    if (!token) return context.json({ error: "invalid_request" }, 400);

    const challenge = await findActiveLoginChallengeForTenant(
      token,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (challenge.mfaState !== "pending_passkey_step_up") {
      return context.json({ error: "invalid_mfa_state" }, 400);
    }
    if (challenge.authenticatedUserId === null) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const totpCred = await totpRepository.findByTenantAndUser(
      challenge.tenantId, challenge.authenticatedUserId
    );
    if (totpCred === null) {
      return context.json({ error: "totp_not_enrolled" }, 400);
    }

    await loginChallengeLookupRepository.setMfaState(
      challenge.id,
      challenge.authenticatedUserId,
      "pending_totp",
      challenge.authMethod ?? undefined
    );
    return context.json({ mfa_state: "pending_totp" }, 200);
  };

  const handlePlaceholderEndpoint = async (context: Context) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    return issuerContext === null ? context.notFound() : context.json({ error: "not_implemented" }, 501);
  };

  const handleToken = async (context: Context) => {
    const setTokenResponseHeaders = ({
      includeBasicWwwAuthenticate
    }: {
      includeBasicWwwAuthenticate?: boolean;
    } = {}) => {
      context.header("Cache-Control", "no-store");
      context.header("Pragma", "no-cache");

      if (includeBasicWwwAuthenticate) {
        context.header("WWW-Authenticate", 'Basic realm="token", error="invalid_client"');
      }
    };

    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
      if (formData.getAll("client_id").length > 1 || formData.getAll("client_secret").length > 1) {
        throw new Error("duplicate client authentication parameter");
      }
    } catch {
      const error = {
        error: "invalid_request" as const
      };

      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.token.exchange.failed",
        targetType: "oidc_client",
        targetId: null,
        payload: {
          reason: error.error
        }
      });

      setTokenResponseHeaders();
      return context.json(error, 400);
    }

    const rateClientId = formData.get("client_id")?.toString() || basicAuthorizationClientId(context.req.header("authorization"));
    const rateAccount = `${issuerContext.tenant.id}:${rateClientId}`;
    const rateIp = connectingIp(context);
    const limiter = options.authRateLimiter;
    if (limiter !== undefined) {
      const admission = await checkAuthLimit("token_exchange", () => limiter.allow("token_exchange", rateIp, rateAccount));
      if (admission !== "allowed") {
        setTokenResponseHeaders();
        // Never replay a code or omit the limiter when its store is unavailable.
        return admission === "unavailable"
          ? context.json({ error: "temporarily_unavailable" }, 503)
          : context.json({ error: "too_many_requests" }, 429);
      }
    }

    const grantType = String(formData.get("grant_type") ?? "");
    const subjectTokenType = formData.get("subject_token_type")?.toString() ?? null;
    const isAgentExchange = isAgentTokenExchangeRequest({ grantType, subjectTokenType });
    const result = await exchangeAuthorizationCode({
      ownerPolicy: options.ownerPolicy,
      authorizationCodeRepository,
      accessTokenClaimsRepository,
      accessTokenIssuanceRepository,
      clientAuthMethodPolicyRepository,
      clientRepository: clientsForIssuer(issuerContext),
      cloudAgentRepository,
      managedMcpResource: mcpResourcePolicyFor(issuerContext)?.resource ?? null,
      issuerContext,
      refreshTokenRepository,
      remoteGrantRepository,
      request: {
        authorizationHeader: context.req.header("authorization"),
        grantType,
        subjectToken: formData.get("subject_token")?.toString() ?? null,
        subjectTokenType,
        code: String(formData.get("code") ?? ""),
        refreshToken: formData.get("refresh_token")?.toString() ?? null,
        redirectUri: String(formData.get("redirect_uri") ?? ""),
        codeVerifier: String(formData.get("code_verifier") ?? ""),
        resource: formData.get("resource")?.toString() || null,
        taskId: formData.get("task_id")?.toString() || null,
        ttl: formData.get("ttl")?.toString() || null,
        requestedClientId: formData.get("client_id")?.toString() ?? null,
        requestedClientSecret: formData.get("client_secret")?.toString() ?? null,
        clientAssertionProvided: formData.has("client_assertion") || formData.has("client_assertion_type")
      },
      noRefreshTokenClientIds: options.noRefreshTokenClientIds,
      signer,
      userRepository,
      claimHookFetcher
    }).catch((error: unknown) => {
      if (error instanceof OwnerGrantDenied) return null;
      throw error;
    });
    if (result === null) {
      context.header("Cache-Control", "no-store");
      return context.json({ error: "invalid_grant" }, 400);
    }

    if (result.kind === "error") {
      if (limiter !== undefined &&
          !(await recordAuthLimit("token_exchange", () => limiter.record("token_exchange", rateIp, rateAccount)))) {
        setTokenResponseHeaders();
        return context.json({ error: "temporarily_unavailable" }, 503);
      }
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: result.clientId,
        tenantId: issuerContext.tenant.id,
        eventType: grantType === CLIENT_CREDENTIALS_GRANT_TYPE
          ? "oidc.client_credentials.failed"
          : isAgentExchange
            ? "oidc.agent_token.exchange.failed"
            : result.remoteGrantRevoked === true
              ? "oidc.remote_grant.revoked_on_reuse"
              : result.remoteGrantId !== undefined
                ? "oidc.remote_grant.redeem_failed"
                : "oidc.token.exchange.failed",
        targetType: "oidc_client",
        targetId: result.clientId,
        payload: {
          reason: result.error,
          ...(result.remoteGrantId === undefined ? {} : { grant_id: result.remoteGrantId }),
          ...(result.taskId === undefined ? {} : { task_id: result.taskId })
        }
      });

      const attemptedBasicAuthentication = context.req
        .header("authorization")
        ?.match(/^basic\s+/iu) !== null;

      setTokenResponseHeaders({
        includeBasicWwwAuthenticate:
          result.error === "invalid_client" && attemptedBasicAuthentication === true
      });
      return context.json(
        {
          error: result.error
        },
        result.status
      );
    }

    if (grantType === CLIENT_CREDENTIALS_GRANT_TYPE) {
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: result.clientId,
        tenantId: result.tenantId,
        eventType: "oidc.client_credentials.succeeded",
        targetType: "oidc_client",
        targetId: result.clientId,
        payload: {
          expires_in: result.response.expires_in
        }
      });
    } else if (isAgentExchange) {
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: result.clientId,
        tenantId: result.tenantId,
        eventType: "oidc.agent_token.exchange.succeeded",
        targetType: "oidc_client",
        targetId: result.clientId,
        payload: {
          agent_user_id: result.userId,
          task_id: result.taskId,
          expires_in: result.response.expires_in
        }
      });
    } else {
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: result.clientId,
        tenantId: result.tenantId,
        eventType: "oidc.token.exchange.succeeded",
        targetType: "oidc_client",
        targetId: result.clientId,
        payload: {
          user_id: result.userId
        }
      });
    }

    setTokenResponseHeaders();
    return context.json(result.response, 200);
  };

  const handleRevoke = async (context: Context) => {
    context.header("Cache-Control", "no-store");
    context.header("Pragma", "no-cache");

    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });
    if (issuerContext === null) {
      return context.notFound();
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const result = await revokeToken({
      accessTokenRevocationRepository,
      clientRepository,
      issuerContext,
      refreshTokenRepository,
      request: {
        authorizationHeader: context.req.header("authorization"),
        requestedClientId: formData.get("client_id")?.toString() ?? null,
        requestedClientSecret: formData.get("client_secret")?.toString() ?? null,
        token: formData.get("token")?.toString() ?? ""
      },
      signer
    });

    if (result.kind === "error") {
      if (context.req.header("authorization")?.match(/^basic\s+/iu) !== null) {
        context.header("WWW-Authenticate", 'Basic realm="revoke", error="invalid_client"');
      }
      return context.json({ error: result.error }, result.status);
    }

    await recordAuditEventBestEffort({
      actorType: "oidc_client",
      actorId: result.clientId,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.token.revoked",
      targetType: "oidc_client",
      targetId: result.clientId,
      payload: null
    });

    return context.json({}, 200);
  };

  const handleIntrospect = async (context: Context) => {
    context.header("Cache-Control", "no-store");
    context.header("Pragma", "no-cache");

    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });
    if (issuerContext === null) return context.notFound();

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const result = await introspectAccessToken({
      accessTokenClaimsRepository,
      accessTokenIssuanceRepository,
      accessTokenRevocationRepository,
      clientRepository,
      cloudAgentRepository,
      issuerContext,
      managedMcpResourcePolicy: mcpResourcePolicyFor(issuerContext),
      request: {
        authorizationHeader: context.req.header("authorization"),
        requestedClientId: formData.get("client_id")?.toString() ?? null,
        requestedClientSecret: formData.get("client_secret")?.toString() ?? null,
        token: formData.get("token")?.toString() ?? ""
      },
      signer
    });

    if (result.kind === "error") {
      if (context.req.header("authorization")?.match(/^basic\s+/iu) !== null) {
        context.header("WWW-Authenticate", 'Basic realm="introspect", error="invalid_client"');
      }
      return context.json({ error: result.error }, result.status);
    }

    return context.json(
      { active: result.active, ...(result.active && result.sessionId !== undefined ? { session_id: result.sessionId } : {}) },
      200
    );
  };

  const handleScope = async (context: Context) => {
    context.header("Cache-Control", "no-store");
    context.header("Pragma", "no-cache");

    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return context.notFound();
    }

    let body: unknown;
    try {
      body = await context.req.json();
    } catch {
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: null,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.scope.switch.failed",
        targetType: "oidc_client",
        targetId: null,
        payload: {
          reason: "invalid_request"
        }
      });

      return context.json({ error: "invalid_request" }, 400);
    }

    const bodyRecord =
      body !== null && typeof body === "object" && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : {};
    const result = await issueScopeToken({
      ownerPolicy: options.ownerPolicy,
      accessTokenClaimsRepository,
      clientRepository,
      contentReaderPolicy: await resolveContentReaderPolicy(),
      issuerContext,
      request: {
        authorizationHeader: context.req.header("authorization"),
        subjectToken:
          typeof bodyRecord.subject_token === "string" ? bodyRecord.subject_token : "",
        requestedClientId:
          typeof bodyRecord.client_id === "string" ? bodyRecord.client_id : null,
        requestedClientSecret:
          typeof bodyRecord.client_secret === "string" ? bodyRecord.client_secret : null,
        claims: bodyRecord.claims
      },
      signer,
      userRepository,
      claimHookFetcher
    }).catch((error: unknown) => {
      if (error instanceof OwnerGrantDenied) return null;
      throw error;
    });
    if (result === null) {
      context.header("Cache-Control", "no-store");
      return context.json({ error: "invalid_grant" }, 400);
    }

    if (result.kind === "error") {
      await recordAuditEventBestEffort({
        actorType: "oidc_client",
        actorId: result.clientId,
        tenantId: result.tenantId ?? issuerContext.tenant.id,
        eventType:
          result.mode === "content_reader"
            ? "oidc.scope.content_reader.failed"
            : "oidc.scope.switch.failed",
        targetType: "oidc_client",
        targetId: result.clientId,
        payload: {
          reason: result.error,
          mode: result.mode,
          user_id: result.userId,
          subject_client_id: null,
          ...(result.mode === "content_reader"
            ? {
                workspace_id: result.workspaceId ?? null,
                entitlement_revision: result.entitlementRevision ?? null,
                content_database: result.contentDatabase ?? null
              }
            : {})
        }
      });

      const attemptedBasicAuthentication = context.req
        .header("authorization")
        ?.match(/^basic\s+/iu) !== null;

      if (result.error === "invalid_client" && attemptedBasicAuthentication === true) {
        context.header("WWW-Authenticate", 'Basic realm="scope", error="invalid_client"');
      }

      return context.json({ error: result.error }, result.status);
    }

    await recordAuditEventBestEffort({
      actorType: "oidc_client",
      actorId: result.clientId,
      tenantId: result.tenantId,
      eventType:
        result.mode === "content_reader"
          ? "oidc.scope.content_reader.succeeded"
          : "oidc.scope.switch.succeeded",
      targetType: "oidc_client",
      targetId: result.clientId,
      payload: {
        mode: result.mode,
        subject_client_id: result.subjectClientId ?? null,
        claim_names:
          bodyRecord.claims !== null &&
          typeof bodyRecord.claims === "object" &&
          !Array.isArray(bodyRecord.claims)
            ? Object.keys(bodyRecord.claims as Record<string, unknown>)
            : [],
        user_id: result.userId,
        ...(result.mode === "content_reader"
          ? {
              workspace_id: result.workspaceId ?? null,
              entitlement_revision: result.entitlementRevision ?? null,
              content_database: result.contentDatabase ?? null,
              expires_in: result.response.expires_in
            }
          : {})
      }
    });

    return context.json(result.response, 200);
  };

  app.get("/.well-known/openid-configuration", async (context) => {
    const metadata = await handleDiscovery(context.req.url);

    return metadata === null ? context.notFound() : context.json(metadata);
  });

  app.get("/t/:tenant/.well-known/openid-configuration", async (context) => {
    const metadata = await handleDiscovery(context.req.url);

    if (metadata === null) return context.notFound();
    cacheTenantMetadata(context);
    return context.json(metadata);
  });

  // RFC 8414 discovery aliases. MCP clients look up the authorization server
  // by inserting the well-known segment before the issuer path
  // (/.well-known/oauth-authorization-server/t/<tenant>) or by appending it
  // (/t/<tenant>/.well-known/oauth-authorization-server). Both serve the same
  // metadata as the issuer's openid-configuration.
  //
  // Workers Cache 的默认键不含 hostname；因此只给路径中显式带 tenant 的公开元数据
  // 开 edge 缓存，custom-domain 根路径不缓存，避免不同租户同路径响应互相串用。
  const publicTenantMetadataCacheControl = "public, max-age=300";
  const cacheTenantMetadata = (context: Context) => {
    context.header("Cache-Control", publicTenantMetadataCacheControl);
  };
  const issuerDiscoveryUrl = (requestUrl: string, tenant: string) => {
    const url = new URL(requestUrl);
    url.pathname = `/t/${encodeURIComponent(tenant)}/.well-known/openid-configuration`;
    url.search = "";
    return url.toString();
  };

  app.get("/.well-known/oauth-authorization-server", async (context) => {
    const metadata = await handleDiscovery(context.req.url);

    return metadata === null ? context.notFound() : context.json(metadata);
  });

  app.get("/t/:tenant/.well-known/oauth-authorization-server", async (context) => {
    const metadata = await handleDiscovery(
      issuerDiscoveryUrl(context.req.url, context.req.param("tenant"))
    );

    if (metadata === null) return context.notFound();
    cacheTenantMetadata(context);
    return context.json(metadata);
  });

  for (const wellKnown of ["oauth-authorization-server", "openid-configuration"]) {
    app.get(`/.well-known/${wellKnown}/t/:tenant`, async (context) => {
      const metadata = await handleDiscovery(
        issuerDiscoveryUrl(context.req.url, context.req.param("tenant"))
      );

      if (metadata === null) return context.notFound();
      cacheTenantMetadata(context);
      return context.json(metadata);
    });
  }

  app.get("/jwks.json", async (context) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return context.notFound();
    }

    context.header("Cache-Control", "no-store");
    return context.json(await buildJwks(keyRepository, issuerContext.tenant.id));
  });

  app.get("/t/:tenant/jwks.json", async (context) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return context.notFound();
    }

    context.header("Cache-Control", "no-store");
    return context.json(await buildJwks(keyRepository, issuerContext.tenant.id));
  });

  // Custom-domain issuer login routes (host = tenant custom domain)
  app.get("/login", handleLoginEntry);
  app.get("/login/challenge-info", handleChallengeInfo);
  app.post("/login/password", handlePasswordLogin);
  app.post("/login/magic-link/request", handleMagicLinkRequest);
  app.post("/login/magic-link/consume", handleMagicLinkConsume);
  app.post("/passkey/enroll/start", handlePasskeyEnrollStart);
  app.post("/passkey/enroll/finish", handlePasskeyEnrollFinish);
  app.post("/login/passkey/start", handlePasskeyLoginStart);
  app.post("/login/passkey/finish", handlePasskeyLoginFinish);

  // Platform-path login routes (host = auth.{domain}, path = /login/:tenant/*)
  app.get("/login/:tenant", handleLoginEntry);
  app.get("/login/:tenant/challenge-info", handleChallengeInfo);
  app.post("/login/:tenant/password", handlePasswordLogin);
  app.post("/login/:tenant/magic-link/request", handleMagicLinkRequest);
  app.post("/login/:tenant/magic-link/consume", handleMagicLinkConsume);
  app.post("/passkey/:tenant/enroll/start", handlePasskeyEnrollStart);
  app.post("/passkey/:tenant/enroll/finish", handlePasskeyEnrollFinish);
  app.post("/login/:tenant/passkey/start", handlePasskeyLoginStart);
  app.post("/login/:tenant/passkey/finish", handlePasskeyLoginFinish);

  // MFA endpoints (platform-path: /login/:tenant/mfa/*, served as /api/login/... on auth.{domain};
  // the /api prefix is added by the host router, so it must not appear here)
  app.post("/login/:tenant/mfa/totp/verify", handleMfaTotpVerify);
  app.post("/login/:tenant/mfa/passkey/start", handleMfaPasskeyStart);
  app.post("/login/:tenant/mfa/passkey/finish", handleMfaPasskeyFinish);
  app.post("/login/:tenant/mfa/switch-to-totp", handleMfaSwitchToTotp);
  app.post("/login/:tenant/mfa/totp/enroll/start", handleMfaTotpEnrollStart);
  app.post("/login/:tenant/mfa/totp/enroll/finish", handleMfaTotpEnrollFinish);

  // MFA endpoints (custom-domain: /mfa/*)
  app.post("/mfa/totp/verify", handleMfaTotpVerify);
  app.post("/mfa/passkey/start", handleMfaPasskeyStart);
  app.post("/mfa/passkey/finish", handleMfaPasskeyFinish);
  app.post("/mfa/switch-to-totp", handleMfaSwitchToTotp);
  app.post("/mfa/totp/enroll/start", handleMfaTotpEnrollStart);
  app.post("/mfa/totp/enroll/finish", handleMfaTotpEnrollFinish);

  // OIDC protocol routes (host = o.{domain})
  // Only the browser host receives the host-only session cookie. Native apps
  // navigate here via the issuer and confirm locally. GET never signs out.
  app.get("/t/:tenant/logout", async (context) => {
    if (new URL(context.req.url).hostname !== authDomain) return context.notFound();
    const slug = context.req.param("tenant");
    if (!await tenantRepository.findBySlug(slug)) return context.notFound();
    context.header("Cache-Control", "no-store");
    context.header("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
    context.header("Referrer-Policy", "same-origin");
    return context.html('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>退出登录 / Sign out</title><form method="post"><button>退出认证中心 / Sign out of the identity service</button></form>');
  });

  app.post("/t/:tenant/logout", async (context) => {
    const host = "https://" + authDomain;
    if (new URL(context.req.url).origin !== host) return context.notFound();
    context.header("Cache-Control", "no-store");
    const origin = context.req.header("Origin");
    if (!origin || origin === "null") return context.body(null, 403);
    const tenant = await tenantRepository.findBySlug(context.req.param("tenant"));
    if (!tenant) return context.notFound();
    if (origin !== host) {
      const clients = await clientRepository.listByTenantId(tenant.id);
      const trusted = clients.some(client => {
        const entry = activationAppEntry([client], tenant.id, "en");
        return entry && new URL(entry).origin === origin;
      });
      if (!trusted) return context.body(null, 403);
    }
    const sessionToken = getCookie(context, browserSessionCookieName);
    if (sessionToken) {
      const tokenHash = await sha256Base64Url(sessionToken);
      const ended = await withBrowserSessionAvailability(context, () =>
        browserSessionRepository.endCurrent(tokenHash, tenant.id, "logout"));
      if (ended !== "foreign") {
        context.header("Set-Cookie", browserSessionCookieName + "=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax");
      }
    }
    return origin === host
      ? context.text("已退出登录，可关闭此页。 / Signed out. You can close this page.")
      : context.redirect(origin + "/auth/login?signedOut=1", 303);
  });

  app.get("/authorize", handleAuthorize);
  app.get("/t/:tenant/authorize", handleAuthorize);
  app.get("/consent", handleConsentGet);
  app.get("/consent/:tenant", handleConsentGet);
  app.post("/consent", handleConsentPost);
  app.post("/consent/:tenant", handleConsentPost);
  const REMOTE_USAGE_TEXT = `卯豆远程兑换授权（remote grant）使用说明

兑换码以 URL fragment 形式发放：https://<issuer>/remote#code=<CODE>&client_id=<CLIENT_ID>
（fragment 不进请求日志；下面 curl 中自行取出 code 与 client_id 参数。）

1) 用兑换码换 token（token-exchange，公开 client，无需 secret）：

   curl -X POST https://<issuer>/token \
     -H 'content-type: application/x-www-form-urlencoded' \
     -d 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
     -d 'subject_token_type=urn:ma-hono:params:oauth:token-type:remote-grant-code' \
     -d 'subject_token=<CODE>' \
     -d 'client_id=<CLIENT_ID>' \
     -d 'resource=<RESOURCE>'

   返回 access_token（Bearer，≤1h）与 refresh_token；resource 缺省取授权的第一个。

2) 续期（在 grant 有效期内、绝对期不超过授权到期）：

   curl -X POST https://<issuer>/token \
     -H 'content-type: application/x-www-form-urlencoded' \
     -d 'grant_type=refresh_token' \
     -d 'refresh_token=<REFRESH_TOKEN>' \
     -d 'client_id=<CLIENT_ID>' \
     -d 'resource=<RESOURCE>'

   refresh token 单次轮换：旧票再次使用会撤销整个授权。
`;

  const handleRemoteInfo = (context: Context) => {
    context.header("Cache-Control", "no-store");
    context.header("Pragma", "no-cache");
    return context.text(REMOTE_USAGE_TEXT, 200, { "content-type": "text/plain; charset=utf-8" });
  };

  app.get("/remote", handleRemoteInfo);
  app.get("/t/:tenant/remote", handleRemoteInfo);
  app.post("/token", handleToken);
  app.post("/t/:tenant/token", handleToken);
  app.post("/revoke", handleRevoke);
  app.post("/t/:tenant/revoke", handleRevoke);
  app.post("/introspect", handleIntrospect);
  app.post("/t/:tenant/introspect", handleIntrospect);
  app.post("/scope", handleScope);
  app.post("/t/:tenant/scope", handleScope);

  const handleDynamicClientRegistration = async (
    authorizationHeader: string | undefined,
    requestUrl: string,
    payload: unknown
  ) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return { status: 404 as const };
    }

    if (authorizationHeader !== `Bearer ${managementApiToken}`) {
      return { status: 401 as const };
    }

    try {
      const result = await registerClient({
        clientRepository,
        input: payload,
        issuerContext
      });
      const tokenHash = await sha256Base64Url(result.registrationAccessToken);

      try {
        await registrationAccessTokenRepository.store({
          clientId: result.client.clientId,
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
          issuer: issuerContext.issuer,
          tenantId: issuerContext.tenant.id,
          tokenHash
        });

        await auditRepository.record({
          id: crypto.randomUUID(),
          actorType: "management_token",
          actorId: "initial_access_token",
          tenantId: issuerContext.tenant.id,
          eventType: "oidc.client.registered",
          targetType: "oidc_client",
          targetId: result.client.clientId,
          payload: {
            application_type: result.client.applicationType,
            client_name: result.client.clientName
          },
          occurredAt: new Date().toISOString()
        });
      } catch (error) {
        await Promise.allSettled([
          clientRepository.deleteByClientId(result.client.clientId),
          registrationAccessTokenRepository.deleteByTokenHash(tokenHash)
        ]);
        throw error;
      }

      return {
        status: 201 as const,
        body: {
          client_id: result.client.clientId,
          ...(result.clientSecret !== null ? { client_secret: result.clientSecret } : {}),
          registration_access_token: result.registrationAccessToken,
          registration_client_uri: `${issuerContext.issuer}/connect/register/${result.client.clientId}`,
          client_name: result.client.clientName,
          redirect_uris: result.client.redirectUris,
          application_type: result.client.applicationType,
          token_endpoint_auth_method: result.client.tokenEndpointAuthMethod,
          grant_types: result.client.grantTypes,
          response_types: result.client.responseTypes
        }
      };
    } catch (error) {
      if (error instanceof ZodError) {
        return {
          status: 400 as const,
          body: {
            error: "invalid_client_metadata",
            issues: error.issues
          }
        };
      }

      throw error;
    }
  };

  const handleMcpClientRegistration = async (requestUrl: string, payload: unknown, clientIp: string) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl,
      oidcHost,
      tenantRepository
    });

    if (issuerContext === null) {
      return { status: 404 as const };
    }

    const resourcePolicy = mcpResourcePolicyFor(issuerContext);
    if (resourcePolicy === null) {
      return { status: 404 as const };
    }

    const now = Date.now();
    const currentBucket = mcpRegistrationBuckets.get(clientIp);
    if (currentBucket === undefined || now - currentBucket.windowStartedAt >= 60_000) {
      mcpRegistrationBuckets.set(clientIp, { windowStartedAt: now, count: 1 });
    } else if (currentBucket.count >= 30) {
      return {
        status: 429 as const,
        body: { error: "too_many_requests" }
      };
    } else {
      currentBucket.count += 1;
    }

    try {
      const result = await registerMcpClient({
        clientRepository,
        input: payload,
        issuerContext,
        resourcePolicy
      });
      const tokenHash = await sha256Base64Url(result.registrationAccessToken);

      try {
        // A client with no auth-method policy row denies every login method, so a freshly
        // registered connector would land on a login page with nothing to choose. MCP
        // clients sign existing tenant users in with their usual first-factor methods;
        // they never open self-registration.
        const defaults = createDefaultClientAuthMethodPolicy(result.client.id, issuerContext.tenant.id);
        await clientAuthMethodPolicyRepository.create({
          ...defaults,
          password: { ...defaults.password, enabled: true, allowRegistration: false },
          emailMagicLink: { ...defaults.emailMagicLink, enabled: emailSender !== undefined, allowRegistration: false },
          passkey: { ...defaults.passkey, enabled: true, allowRegistration: false }
        });
        await registrationAccessTokenRepository.store({
          clientId: result.client.clientId,
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
          issuer: issuerContext.issuer,
          tenantId: issuerContext.tenant.id,
          tokenHash
        });

        await auditRepository.record({
          id: crypto.randomUUID(),
          actorType: "mcp_dcr",
          actorId: null,
          tenantId: issuerContext.tenant.id,
          eventType: "oidc.client.registered",
          targetType: "oidc_client",
          targetId: result.client.clientId,
          payload: {
            application_type: result.client.applicationType,
            client_name: result.client.clientName,
            resource: resourcePolicy.resource,
            scopes: result.client.allowedScopes ?? []
          },
          occurredAt: new Date().toISOString()
        });
      } catch (error) {
        await Promise.allSettled([
          clientRepository.deleteByClientId(result.client.clientId),
          registrationAccessTokenRepository.deleteByTokenHash(tokenHash)
        ]);
        throw error;
      }

      return {
        status: 201 as const,
        body: {
          client_id: result.client.clientId,
          ...(result.clientSecret !== null ? {
            client_secret: result.clientSecret,
            client_secret_expires_at: 0
          } : {}),
          registration_access_token: result.registrationAccessToken,
          registration_client_uri: `${issuerContext.issuer}/connect/mcp/register/${result.client.clientId}`,
          client_name: result.client.clientName,
          redirect_uris: result.client.redirectUris,
          application_type: result.client.applicationType,
          token_endpoint_auth_method: result.client.tokenEndpointAuthMethod,
          grant_types: result.client.grantTypes,
          response_types: result.client.responseTypes,
          scope: ["openid", ...(result.client.allowedScopes ?? [])].join(" "),
          resource: resourcePolicy.resource
        }
      };
    } catch (error) {
      if (error instanceof ZodError) {
        return {
          status: 400 as const,
          body: {
            error: "invalid_client_metadata",
            issues: error.issues
          }
        };
      }

      if (error instanceof Error && /resource|scope/u.test(error.message)) {
        return {
          status: 400 as const,
          body: {
            error: "invalid_client_metadata",
            error_description: error.message
          }
        };
      }

      throw error;
    }
  };

  const mcpRegistrationToken = (authorizationHeader: string | undefined): string | null =>
    authorizationHeader?.match(/^Bearer\s+([^\s]+)$/iu)?.[1] ?? null;

  const mcpClientRegistrationMetadata = (client: Client) => ({
    client_id: client.clientId,
    client_name: client.clientName,
    redirect_uris: client.redirectUris,
    application_type: client.applicationType,
    token_endpoint_auth_method: client.tokenEndpointAuthMethod,
    grant_types: client.grantTypes,
    response_types: client.responseTypes,
    scope: ["openid", ...(client.allowedScopes ?? [])].join(" "),
    ...(typeof client.accessTokenAudience === "string" ? { resource: client.accessTokenAudience } : {})
  });

  const resolveMcpRegistrationClient = async (context: Context, clientId: string) => {
    const issuerContext = await resolveIssuerContext({
      requestUrl: context.req.url,
      oidcHost,
      tenantRepository
    });

    const resourcePolicy = issuerContext === null ? null : mcpResourcePolicyFor(issuerContext);
    if (issuerContext === null || resourcePolicy === null) {
      return { kind: "not_found" as const };
    }

    const token = mcpRegistrationToken(context.req.header("authorization"));
    if (token === null) {
      context.header("WWW-Authenticate", 'Bearer realm="mcp-registration", error="invalid_token"');
      return { kind: "unauthorized" as const };
    }

    const tokenRecord = await registrationAccessTokenRepository.findByTokenHash(
      await sha256Base64Url(token)
    );
    if (
      tokenRecord === null
      || tokenRecord.clientId !== clientId
      || tokenRecord.tenantId !== issuerContext.tenant.id
      || tokenRecord.issuer !== issuerContext.issuer
    ) {
      context.header("WWW-Authenticate", 'Bearer realm="mcp-registration", error="invalid_token"');
      return { kind: "unauthorized" as const };
    }

    const client = await clientRepository.findByClientId(clientId);
    if (
      client === null
      || client.tenantId !== issuerContext.tenant.id
      || client.trustLevel !== "third_party"
      || client.accessTokenAudience !== resourcePolicy.resource
    ) {
      return { kind: "not_found" as const };
    }

    return { kind: "authorized" as const, client, token, resourcePolicy };
  };

  app.post("/connect/register", async (context) => {
    const result = await handleDynamicClientRegistration(
      context.req.header("authorization"),
      context.req.url,
      await context.req.json()
    );

    if (result.status === 404) {
      return context.notFound();
    }

    return context.json(result.body ?? { error: "unauthorized" }, result.status);
  });

  app.post("/t/:tenant/connect/register", async (context) => {
    const result = await handleDynamicClientRegistration(
      context.req.header("authorization"),
      context.req.url,
      await context.req.json()
    );

    if (result.status === 404) {
      return context.notFound();
    }

    return context.json(result.body ?? { error: "unauthorized" }, result.status);
  });

  app.post("/connect/mcp/register", async (context) => {
    let payload: unknown;
    try {
      payload = await context.req.json();
    } catch {
      return context.json({ error: "invalid_client_metadata" }, 400);
    }

    const result = await handleMcpClientRegistration(
      context.req.url,
      payload,
      context.req.header("cf-connecting-ip") ??
        context.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
        "unknown"
    );

    if (result.status === 404) {
      return context.notFound();
    }

    context.header("Cache-Control", "no-store");
    return context.json(result.body ?? { error: "too_many_requests" }, result.status);
  });

  app.post("/t/:tenant/connect/mcp/register", async (context) => {
    let payload: unknown;
    try {
      payload = await context.req.json();
    } catch {
      return context.json({ error: "invalid_client_metadata" }, 400);
    }

    const result = await handleMcpClientRegistration(
      context.req.url,
      payload,
      context.req.header("cf-connecting-ip") ??
        context.req.header("x-forwarded-for")?.split(",")[0]?.trim() ??
        "unknown"
    );

    if (result.status === 404) {
      return context.notFound();
    }

    context.header("Cache-Control", "no-store");
    return context.json(result.body ?? { error: "too_many_requests" }, result.status);
  });

  const handleMcpClientRegistrationConfiguration = async (context: Context) => {
    const clientId = context.req.param("clientId");
    if (clientId === undefined || clientId.length === 0) {
      return context.notFound();
    }
    const result = await resolveMcpRegistrationClient(context, clientId);
    if (result.kind === "not_found") return context.notFound();
    if (result.kind === "unauthorized") return context.json({ error: "invalid_token" }, 401);

    if (context.req.method === "GET") {
      return context.json(mcpClientRegistrationMetadata(result.client), 200);
    }

    if (context.req.method === "DELETE") {
      await clientRepository.deleteByClientId(result.client.clientId);
      await registrationAccessTokenRepository.deleteByTokenHash(
        await sha256Base64Url(result.token)
      );
      await recordAuditEventBestEffort({
        actorType: "mcp_dcr",
        actorId: result.client.clientId,
        tenantId: result.client.tenantId,
        eventType: "oidc.client.deleted",
        targetType: "oidc_client",
        targetId: result.client.clientId,
        payload: { resource: result.resourcePolicy.resource }
      });
      return context.body(null, 204);
    }

    return context.json({ error: "method_not_allowed" }, 405);
  };

  app.get("/connect/mcp/register/:clientId", handleMcpClientRegistrationConfiguration);
  app.delete("/connect/mcp/register/:clientId", handleMcpClientRegistrationConfiguration);
  app.get("/t/:tenant/connect/mcp/register/:clientId", handleMcpClientRegistrationConfiguration);
  app.delete("/t/:tenant/connect/mcp/register/:clientId", handleMcpClientRegistrationConfiguration);

  app.post("/t/:tenant/register", async (context) => {
    const issuerContext = await resolveIssuerContextBySlug({
      slug: context.req.param("tenant"),
      oidcHost,
      tenantRepository
    });
    if (issuerContext === null) {
      return context.notFound();
    }

    let payload: { login_challenge?: string; email?: string; username?: string; password?: string };
    try {
      payload = await context.req.json();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const rateAccount = `${issuerContext.tenant.id}:${typeof payload.email === "string" ? payload.email : ""}`;
    const rateIp = connectingIp(context);
    if (options.authRateLimiter !== undefined && !(await options.authRateLimiter.admit("register", rateIp, rateAccount))) {
      return context.json({ error: "too_many_requests" }, 429);
    }

    const loginChallengeToken = (payload.login_challenge ?? "").trim();
    if (!loginChallengeToken) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const challenge = await findActiveLoginChallengeForTenant(
      loginChallengeToken,
      issuerContext.tenant.id
    );

    if (challenge === null) {
      return context.json({ error: "invalid_login_challenge" }, 400);
    }

    // Look up client policy — registration must be allowed
    const client = await clientRepository.findByClientId(challenge.clientId);
    const policy =
      client !== null ? await clientAuthMethodPolicyRepository.findByClientId(client.id) : null;

    if (policy === null || !policy.password.allowRegistration) {
      return context.json({ error: "registration_not_allowed" }, 403);
    }

    if (transactionalEmail?.tenants.has(issuerContext.tenant.slug)) {
      // Email-enabled signup creates no credential or session. Only the recipient chooses
      // a password on confirmation. Known/new/limited addresses all return the same ACK.
      const email = normalizeEmailInput(payload.email);
      const username = typeof payload.username === "string" && payload.username.trim().length <= 64
        ? payload.username.trim() || null : null;
      const ip = connectingIp(context);
      const locale = requestMailLocale(context);
      await backgroundEmailWork(context, async () => {
        if (!email || !(await transactionalEmail.transport.allowRequest(email, ip))) return;
        if (!await createAccountEmailSignup(transactionalEmail.db, { tenantId: issuerContext.tenant.id, email, username })) return;
        await deliverAccountEmail(transactionalEmail, authDomain, issuerContext.tenant, email, "verify", true, locale);
      });
      context.header("Cache-Control", "no-store");
      return context.json({ accepted: true }, 202);
    }

    // Validate input
    const email = (payload.email ?? "").trim().toLowerCase();
    const username = (payload.username ?? "").trim() || null;
    const password = payload.password ?? "";

    if (!email.includes("@") || password.length < 8) {
      return context.json({ error: "invalid_request" }, 400);
    }

    // Check for duplicate email
    const existing = await userRepository.findUserByEmail(issuerContext.tenant.id, email);
    if (existing !== null) {
      return context.json({ error: "email_already_exists" }, 409);
    }

    const now = new Date().toISOString();
    const newUser = {
      id: crypto.randomUUID(),
      tenantId: issuerContext.tenant.id,
      email,
      emailVerified: false,
      username,
      displayName: username ?? email.split("@")[0],
      status: "active" as const,
      createdAt: now,
      updatedAt: now
    };

    const passwordHash = await hashPassword(password);

    const credential = {
      id: crypto.randomUUID(),
      tenantId: issuerContext.tenant.id,
      userId: newUser.id,
      passwordHash,
      createdAt: now,
      updatedAt: now
    };

    // Consume the login challenge before creating the user to prevent replay attacks
    const challengeConsumed = await loginChallengeLookupRepository.consume(challenge.id, now);
    if (!challengeConsumed) {
      return context.json({ error: "invalid_login_challenge" }, 400);
    }

    // Create user with immediately-consumed invitation (for D1 batch atomicity)
    await userRepository.createProvisionedUserWithInvitation({
      user: newUser,
      invitation: {
        id: crypto.randomUUID(),
        tenantId: issuerContext.tenant.id,
        userId: newUser.id,
        tokenHash: crypto.randomUUID(), // placeholder — never used
        purpose: "account_activation",
        expiresAt: new Date(Date.now() + 1000).toISOString(), // immediately expired
        consumedAt: now, // mark consumed immediately
        createdAt: now
      }
    });
    await userRepository.upsertPasswordCredential(credential);

    const { session, sessionToken } = await issueBrowserSession(context, newUser.tenantId, newUser.id);

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: newUser.id,
      tenantId: issuerContext.tenant.id,
      eventType: "user.self_registration.succeeded",
      targetType: "user",
      targetId: newUser.id,
      payload: { client_id: challenge.clientId }
    });

    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(issuerContext.issuer).protocol === "https:",
        sessionToken
      })
    );

    const authorizationResult = await authorizeRequest({
      ownerPolicy: options.ownerPolicy,
      authMethod: "password",
      authorizationCodeRepository,
      clientRepository: clientsForIssuer(issuerContext),
      issuerContext,
      loginChallengeRepository,
      request: {
        clientId: challenge.clientId,
        redirectUri: challenge.redirectUri,
        responseType: "code",
        scope: challenge.scope,
        resource: challenge.resource ?? null,
        state: challenge.state.length === 0 ? null : challenge.state,
        nonce: challenge.nonce,
        codeChallenge: challenge.codeChallenge,
        codeChallengeMethod: challenge.codeChallengeMethod
      },
      session: { userId: newUser.id, tenantId: newUser.tenantId },
      resourcePolicy: mcpResourcePolicyFor(issuerContext)
    });

    if (authorizationResult.kind === "error") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: newUser.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.failed",
        targetId: authorizationResult.clientId,
        payload: {
          client_id: authorizationResult.clientId,
          reason: authorizationResult.error,
          redirect_uri: authorizationResult.redirectUri
        }
      });

      if (authorizationResult.shouldRedirect && authorizationResult.redirectUri !== null) {
        return context.json(
          {
            redirect_uri: buildClientErrorRedirectUrl({
              error: authorizationResult.error,
              errorDescription: authorizationResult.errorDescription,
              redirectUri: authorizationResult.redirectUri,
              state: authorizationResult.state
            })
          },
          200
        );
      }

      return context.json(
        authorizationResult.errorDescription === undefined
          ? { error: authorizationResult.error }
          : {
            error: authorizationResult.error,
            error_description: authorizationResult.errorDescription
          },
        400
      );
    }

    if (authorizationResult.kind === "consent_required") {
      await recordAuthorizeAuditEvent({
        actorType: "end_user",
        actorId: newUser.id,
        tenantId: issuerContext.tenant.id,
        eventType: "oidc.authorization.deferred",
        targetId: authorizationResult.request.clientId,
        payload: {
          client_id: authorizationResult.request.clientId,
          reason: "consent_required",
          redirect_uri: authorizationResult.request.redirectUri
        }
      });

      const redirectUri = consentUiEnabled
        ? await createConsentChallenge(issuerContext, authorizationResult.request, newUser.id)
        : buildClientErrorRedirectUrl({
            error: "consent_required",
            redirectUri: authorizationResult.request.redirectUri,
            state: authorizationResult.request.state
          });

      return context.json({ redirect_uri: redirectUri }, 200);
    }

    if (authorizationResult.kind !== "authorization_granted") {
      return context.json({ error: "authorization_failed" }, 500);
    }

    await recordAuthorizeAuditEvent({
      actorType: "end_user",
      actorId: newUser.id,
      tenantId: issuerContext.tenant.id,
      eventType: "oidc.authorization.succeeded",
      targetId: authorizationResult.request.clientId,
      payload: {
        user_id: newUser.id,
        redirect_uri: authorizationResult.request.redirectUri
      }
    });

    const redirectUrl = new URL(authorizationResult.request.redirectUri);
    redirectUrl.searchParams.set("code", authorizationResult.code);
    if (authorizationResult.request.state !== null) {
      redirectUrl.searchParams.set("state", authorizationResult.request.state);
    }
    return context.json({ redirect_uri: redirectUrl.toString() }, 200);
  });

  const tenantToWire = (tenant: Tenant) => ({
    id: tenant.id,
    slug: tenant.slug,
    display_name: tenant.displayName,
    status: tenant.status,
    issuer: tenant.issuers.find((i) => i.isPrimary)?.issuerUrl ?? null
  });

  app.post("/admin/login", async (context) => {
    const payload = await context.req.json<{ email?: string; password?: string }>();
    const result = await loginAdmin({
      adminBootstrapPasswordHash,
      adminWhitelist,
      adminRepository,
      email: payload.email ?? "",
      password: payload.password ?? ""
    });

    if (!result.ok) {
      await auditRepository.record({
        id: crypto.randomUUID(),
        actorType: "admin_login_attempt",
        actorId: payload.email ?? null,
        tenantId: null,
        eventType: "admin.login.failed",
        targetType: "admin_user",
        targetId: payload.email ?? null,
        payload: null,
        occurredAt: new Date().toISOString()
      });
      return context.json({ error: result.reason }, result.reason === "forbidden" ? 403 : 401);
    }

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: "admin_user",
      actorId: result.user.id,
      tenantId: null,
      eventType: "admin.login.succeeded",
      targetType: "admin_user",
      targetId: result.user.id,
      payload: {
        email: result.user.email
      },
      occurredAt: new Date().toISOString()
    });

    return context.json({
      email: result.user.email,
      session_token: result.sessionToken
    });
  });

  app.get("/admin/service-principals", async (context) => {
    const humanGate = await requireHumanAdmin(context.req.header("authorization"));
    if (!humanGate.ok) {
      return context.json({ error: humanGate.error }, humanGate.status);
    }

    const principals = await adminRepository.listServicePrincipals();
    return context.json({
      service_principals: principals.map(toPublicServicePrincipal)
    });
  });

  app.post("/admin/service-principals", async (context) => {
    const humanGate = await requireHumanAdmin(context.req.header("authorization"));
    if (!humanGate.ok) {
      return context.json({ error: humanGate.error }, humanGate.status);
    }
    const session = humanGate.session;

    const payload = await context.req.json<{ label?: string; scopes?: unknown; ttl_seconds?: unknown }>();
    const label = payload.label?.trim() ?? "";
    const scopes = parseServicePrincipalScopes(payload.scopes);

    const incidentScopeRequested = scopes?.includes(OAUTH_INCIDENT_SCOPE) === true;
    const incidentTemporary = incidentScopeRequested && scopes?.length === 1 && payload.ttl_seconds === 900;
    const provisioningTemporary = scopes?.length === 2 && scopes.includes("tenant.read") &&
      scopes.includes("user.provision") && payload.ttl_seconds === 900;
    if (label.length === 0 || scopes === null ||
        (incidentScopeRequested && !incidentTemporary) ||
        (payload.ttl_seconds !== undefined && !incidentTemporary && !provisioningTemporary)) {
      return context.json({ error: "invalid_request" }, 400);
    }

    const { principal, token } = await mintServicePrincipal({
      adminRepository,
      label,
      scopes,
      temporary: payload.ttl_seconds === 900,
      createdBy: session.adminUserId
    });

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: "admin_user",
      actorId: session.adminUserId,
      tenantId: null,
      eventType: "admin.service_principal.minted",
      targetType: "service_principal",
      targetId: principal.id,
      payload: {
        label: principal.label,
        scopes: principal.scopes
      },
      occurredAt: new Date().toISOString()
    });

    return context.json(
      {
        ...toPublicServicePrincipal(principal),
        token
      },
      201
    );
  });

  app.post("/admin/service-principals/:principalId/revoke", async (context) => {
    const humanGate = await requireHumanAdmin(context.req.header("authorization"));
    if (!humanGate.ok) {
      return context.json({ error: humanGate.error }, humanGate.status);
    }
    const session = humanGate.session;

    const principalId = context.req.param("principalId");
    const existing = await adminRepository.findServicePrincipalById(principalId);
    if (existing === null) {
      return context.json({ error: "not_found" }, 404);
    }

    const revokedAt = new Date().toISOString();
    const revoked =
      existing.status === "revoked"
        ? existing
        : await adminRepository.revokeServicePrincipal(principalId, revokedAt);

    if (revoked === null) {
      return context.json({ error: "not_found" }, 404);
    }

    if (existing.status !== "revoked") {
      await auditRepository.record({
        id: crypto.randomUUID(),
        actorType: "admin_user",
        actorId: session.adminUserId,
        tenantId: null,
        eventType: "admin.service_principal.revoked",
        targetType: "service_principal",
        targetId: principalId,
        payload: {
          label: revoked.label
        },
        occurredAt: revokedAt
      });
    }

    return context.json(toPublicServicePrincipal(revoked));
  });

  app.get("/admin/self-host-deliveries/capabilities", async (context) => {
    context.header("Cache-Control", "no-store");
    if (new URL(context.req.url).origin !== `https://${oidcHost}`) return context.notFound();
    // Capability discovery is for install operators, not general discovery or read-only service principals.
    const gate = await requireAdminScope(context.req.header("authorization"), "delivery.identity.provision");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    if (gate.auth.kind !== "service_principal") return context.json({ error: "forbidden" }, 403);
    return context.json({ installation_audience: true });
  });

  app.route("/admin/self-host-deliveries", createSelfHostDeliveryRoutes({
    authorize: (header, readOnly) => requireAdminScope(header, readOnly
      ? ["delivery.identity.provision", "delivery.identity.read"]
      : "delivery.identity.provision"),
    oidcHost,
    tenantRepository,
    clientRepository,
    accessTokenClaimsRepository,
    clientAuthMethodPolicyRepository,
    userRepository,
    defaultPolicy: createDefaultClientAuthMethodPolicy,
    audit: recordAuditEventBestEffort
  }));

  app.route("/", createOAuthIncidentRoute({adminRepository, oidcHost, auditRepository: options.auditRepository, store: options.oauthIncidentStore}));

  app.route("/", createCloudAgentRoutes({
    requireAdminScope,
    audit: recordAuditEventBestEffort,
    tenantRepository,
    userRepository,
    browserSessionRepository,
    refreshTokenRepository,
    accessTokenRevocationRepository,
    cloudAgentRepository,
    accessTokenIssuanceRepository,
    authDomain,
    oidcHost,
    ...(options.cloudAgentLoginOrigins === undefined
      ? {}
      : { allowedLoginOrigins: options.cloudAgentLoginOrigins })
  }));

  app.post("/admin/tenants", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "tenant.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);

    const payload = await context.req.json<{ display_name?: string; slug?: string }>();
    const slug = payload.slug?.trim() ?? "";
    const displayName = payload.display_name?.trim() ?? "";

    if (slug.length === 0 || displayName.length === 0) {
      return context.json({ error: "invalid_request" }, 400);
    }

    if ((await tenantRepository.findBySlug(slug)) !== null) {
      return context.json({ error: "conflict" }, 409);
    }

    const tenantId = crypto.randomUUID();
    await tenantRepository.create({
      id: tenantId,
      slug,
      displayName,
      status: "active",
      issuers: [
        {
          id: crypto.randomUUID(),
          issuerType: "platform_path",
          issuerUrl: `https://${oidcHost}/t/${slug}`,
          domain: null,
          isPrimary: true,
          verificationStatus: "verified"
        }
      ]
    });

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "tenant.created",
      targetType: "tenant",
      targetId: tenantId,
      payload: {
        slug
      },
      occurredAt: new Date().toISOString()
    });

    // 新租户即时引导签名密钥（替代原先每请求全量巡检；signer 缺省的测试环境跳过）
    if (signer !== undefined) {
      await signer.ensureActiveSigningKeyMaterial(tenantId);
    }

    return context.json(
      {
        id: tenantId,
        slug,
        display_name: displayName,
        issuer: `https://${oidcHost}/t/${slug}`
      },
      201
    );
  });

  /** 管理 API 返回的用户形状；kind 缺省视为 human（存量行）。 */
  const userAdminWire = (user: User) => ({
    id: user.id,
    tenant_id: user.tenantId,
    email: user.email,
    username: user.username,
    display_name: user.displayName,
    status: user.status,
    email_verified: user.emailVerified,
    kind: user.kind ?? "human"
  });

  // user.provision 与 user.write 均可开户、重发激活（前者为旧有 scope，保持兼容）。
  app.post("/admin/tenants/:tenantId/users", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), [
      "user.provision",
      "user.write"
    ]);
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);

    const tenantId = context.req.param("tenantId");
    const payload = await context.req.json<{
      display_name?: string;
      email?: string;
      kind?: unknown;
      username?: string | null;
      cancellation_token_hash?: unknown;
      send_invitation?: unknown;
      recipient_locale?: unknown;
    }>();
    const email = payload.email?.trim() ?? "";
    const displayName = payload.display_name?.trim() ?? "";
    const username = payload.username?.trim();
    const requestedKind = payload.kind ?? "human";
    const cancellationTokenHash = payload.cancellation_token_hash;
    const sendInvitation = payload.send_invitation === true;
    if (payload.send_invitation !== undefined && typeof payload.send_invitation !== "boolean") {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (sendInvitation && !invitationMail) return context.json({ error: "email_delivery_disabled" }, 409);
    if (sendInvitation && privateRecipient) {
      return context.json({ error: "email_delivery_disabled" }, 409);
    }
    const inviteTenant = sendInvitation ? await tenantRepository.findById(tenantId) : undefined;
    if (sendInvitation && !invitationMail?.tenants.has(inviteTenant?.slug ?? "")) {
      return context.json({ error: "email_delivery_disabled" }, 409);
    }
    if (sendInvitation && (requestedKind !== "human" || cancellationTokenHash !== undefined || !normalizeEmailInput(email))) {
      return context.json({ error: "invalid_request" }, 400);
    }
    // dot 复核终版：普通开户入口一律无测试标记——推断（主体+邮箱形状）不等于来源证明。
    // 测试标记只由专用入口 /users/test-provision 显式写入。
    const testOrigin: string | null = null;
    // 创建来源：开户时由 IdP 记下创建它的服务主体 id——调用方事后不可自填。
    const createdByPrincipal = scopeGate.auth.kind === "service_principal" ? scopeGate.auth.principal.id : null;

    if (
      email.length === 0 ||
      displayName.length === 0 ||
      (requestedKind !== "human" && requestedKind !== "agent") ||
      (cancellationTokenHash !== undefined &&
        (requestedKind !== "human" || typeof cancellationTokenHash !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(cancellationTokenHash)))
    ) {
      return context.json({ error: "invalid_request" }, 400);
    }
    const kind: UserKind = requestedKind;

    const tenant = inviteTenant === undefined ? await tenantRepository.findById(tenantId) : inviteTenant;
    if (tenant === null || (sendInvitation && tenant.status !== "active")) {
      return context.json({ error: "tenant_not_found" }, 404);
    }

    if (sendInvitation && invitationMail
      && !(await invitationMail.transport.allowRequest(email, connectingIp(context)))) {
      return context.json({ error: "email_rate_limited" }, 429);
    }
    let provisioned: { user: User; invitationToken: string | null };

    try {
      if (kind === "agent") {
        const { user } = await provisionAgentUser({
          userRepository,
          tenantId,
          email,
          username,
          displayName,
          createdByPrincipal,
          testOrigin
        });
        provisioned = { user, invitationToken: null };
      } else {
        const result = await provisionUser({
          cancellationTokenHash: typeof cancellationTokenHash === "string" ? cancellationTokenHash : undefined,
          userRepository,
          tenantId,
          email,
          username,
          displayName,
          createdByPrincipal,
          testOrigin
        });
        provisioned = { user: result.user, invitationToken: result.invitationToken };
      }
    } catch (error) {
      await recordAuditEventBestEffort({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "user.provision.failed",
        targetType: "user",
        targetId: null,
        payload: {
          ...(sendInvitation ? {} : {
            error: error instanceof Error ? error.message : "unknown_error", email
          }),
          kind
        }
      });

      const conflict = isAdminProvisionConflictError(error);
      return context.json({ error: conflict ? "conflict" : "internal_error" }, conflict ? 409 : 500);
    }

    if (sendInvitation && invitationMail && provisioned.invitationToken !== null) {
      const token = provisioned.invitationToken;
      const delivery = await deliverInvitation(invitationMail.transport, authDomain,
        tenant.slug, provisioned.user, token, payload.recipient_locale);
      await recordAuditEventBestEffort({
        actorType: actor.actorType, actorId: actor.actorId, tenantId,
        eventType: "user.invitation.delivery", targetType: "user",
        targetId: provisioned.user.id, payload: { delivery }
      });
      context.header("Cache-Control", "no-store");
      const activationLink = new URL("/activate-account", context.req.url);
      activationLink.searchParams.set("token", token);
      activationLink.searchParams.set("tenant", tenant.slug);
      return context.json({
        user: userAdminWire(provisioned.user),
        user_id: provisioned.user.id,
        email_delivery: delivery,
        activation_url: activationLink.toString()
      }, 201);
    }
    let activationUrl: string | null = null;

    if (provisioned.invitationToken !== null) {
      const activationLink = new URL("/activate-account", context.req.url);

      activationLink.searchParams.set("token", provisioned.invitationToken);
      activationLink.searchParams.set("tenant", tenant.slug);
      activationUrl = activationLink.toString();
    }

    await recordAuditEventBestEffort({
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "user.provisioned",
      targetType: "user",
      targetId: provisioned.user.id,
      payload: {
        email: provisioned.user.email,
        kind
      }
    });

    context.header("Cache-Control", "no-store");
    return context.json(
      {
        user: userAdminWire(provisioned.user),
        invitation_token: provisioned.invitationToken,
        activation_url: activationUrl,
        ...(cancellationTokenHash ? { cancellable: true } : {})
      },
      201
    );
  });

  // 专用 test-kit 开户入口（dot 复核终版）：显式来源证明——走这个路径本身就是
  // 「这是测试账号」的声明，服务端据此写固定标记 test_origin="test-kit"，不做任何
  // 主体/邮箱形状推断。普通入口 /users 永不打标，同主体走普通入口即使邮箱命中规则也无标记。
  // 约束：仅服务主体 + user.provision scope；邮箱必须命中服务端配置的测试邮箱规则
  // （规则未配置 = 入口整体关闭，fail closed）——标记与受限停用的邮箱条件保持同源。
  app.post("/admin/tenants/:tenantId/users/test-provision", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), ["user.provision"]);
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    if (scopeGate.auth.kind !== "service_principal") {
      return context.json({ error: "forbidden" }, 403);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");

    const configuredRule = typeof options.testUserDisableEmailPattern === "function"
      ? await options.testUserDisableEmailPattern().catch(() => null)
      : options.testUserDisableEmailPattern ?? null;
    if (typeof configuredRule !== "string" || configuredRule.length === 0) {
      return context.json({ error: "test_provision_disabled" }, 403);
    }

    const payload = await context.req.json<{
      display_name?: string;
      email?: string;
      username?: string | null;
      cancellation_token_hash?: unknown;
    }>();
    const email = payload.email?.trim() ?? "";
    const displayName = payload.display_name?.trim() ?? "";
    const username = payload.username?.trim();
    const cancellationTokenHash = payload.cancellation_token_hash;

    let emailMatches = false;
    try {
      emailMatches = new RegExp(`^(?:${configuredRule})$`, "i").test(email);
    } catch {
      emailMatches = false;
    }
    if (
      email.length === 0 ||
      displayName.length === 0 ||
      !emailMatches ||
      (cancellationTokenHash !== undefined &&
        (typeof cancellationTokenHash !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(cancellationTokenHash)))
    ) {
      return context.json({ error: "invalid_request" }, 400);
    }

    // 限定 ck 租户（dot 复核）：测试物料只存在于 ck 产品线——非 ck 租户一律 403 零落盘，
    // 避免该入口成为其他租户批量开户的旁路。
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.json({ error: "tenant_not_found" }, 404);
    }
    if (tenant.slug !== "ck") {
      return context.json({ error: "forbidden" }, 403);
    }

    const createdByPrincipal = scopeGate.auth.principal.id;

    let provisioned: { user: User; invitationToken: string | null };
    try {
      const result = await provisionUser({
        cancellationTokenHash: typeof cancellationTokenHash === "string" ? cancellationTokenHash : undefined,
        userRepository,
        tenantId,
        email,
        username,
        displayName,
        createdByPrincipal,
        testOrigin: "test-kit"
      });
      provisioned = { user: result.user, invitationToken: result.invitationToken };
    } catch (error) {
      await recordAuditEventBestEffort({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "user.provision.failed",
        targetType: "user",
        targetId: null,
        payload: {
          error: error instanceof Error ? error.message : "unknown_error",
          email,
          kind: "human",
          test_provision: true
        }
      });
      const conflict = isAdminProvisionConflictError(error);
      return context.json({ error: conflict ? "conflict" : "internal_error" }, conflict ? 409 : 500);
    }

    let activationUrl: string | null = null;
    if (provisioned.invitationToken !== null) {
      const activationLink = new URL("/activate-account", context.req.url);
      activationLink.searchParams.set("token", provisioned.invitationToken);
      activationLink.searchParams.set("tenant", tenant.slug);
      activationUrl = activationLink.toString();
    }

    await recordAuditEventBestEffort({
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "user.provisioned",
      targetType: "user",
      targetId: provisioned.user.id,
      payload: {
        email: provisioned.user.email,
        kind: "human",
        test_provision: true
      }
    });

    context.header("Cache-Control", "no-store");
    return context.json(
      {
        user: userAdminWire(provisioned.user),
        invitation_token: provisioned.invitationToken,
        activation_url: activationUrl,
        ...(cancellationTokenHash ? { cancellable: true } : {})
      },
      201
    );
  });

  app.post("/admin/tenants/:tenantId/users/cancel-provision", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), ["user.provision", "user.write"]);
    if (!scopeGate.ok) return context.json({ error: scopeGate.error }, scopeGate.status);

    const tenantId = context.req.param("tenantId");
    const payload = await context.req.json<{ cancellation_token?: unknown; user_id?: unknown }>().catch(() => null);
    const proof = payload?.cancellation_token;
    const userId = typeof payload?.user_id === "string" ? payload.user_id.trim() : "";
    const hasProof = typeof proof === "string" && proof.length > 0;
    if (hasProof === (userId.length > 0)) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if ((await tenantRepository.findById(tenantId)) === null) return context.json({ error: "tenant_not_found" }, 404);

    let result: { userId: string } | "reserved" | "absent" | "not_provisioned";
    if (hasProof) {
      const validatedProof = z.guid().safeParse(proof);
      if (!validatedProof.success) {
        return context.json({ error: "invalid_request" }, 400);
      }
      result = await userRepository.cancelProvisionedUser(tenantId, await sha256Base64Url(validatedProof.data));
    } else {
      // user.provision 本来就能重签发/使旧激活链接失效；按同租户 user_id 撤销
      // provisioned 用户不扩大该 scope 的能力边界，但让邀请方无需保存撤销凭证。
      result = await userRepository.cancelProvisionedUserById(tenantId, userId);
    }
    if (result === "not_provisioned") return context.json({ error: "invalid_state" }, 409);
    if (typeof result === "object" || result === "reserved") {
      const actor = auditActorFromAuthorization(scopeGate.auth);
      await recordAuditEventBestEffort({
        actorType: actor.actorType, actorId: actor.actorId, tenantId,
        eventType: result === "reserved" ? "user.provision_cancellation_reserved" : "user.provision_cancelled",
        targetType: "user", targetId: result === "reserved" ? null : result.userId, payload: {}
      });
    }
    return context.body(null, 204);
  });

  app.post("/admin/tenants/:tenantId/users/:userId/reissue-activation", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), [
      "user.provision",
      "user.write"
    ]);
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);

    const tenantId = context.req.param("tenantId");
    const userId = context.req.param("userId");

    const body = context.req.header("content-type")?.startsWith("application/json")
      ? await context.req.json<{ send_invitation?: unknown; recipient_locale?: unknown; require_email?: unknown }>().catch(() => null)
      : {};
    if (!body || (body.send_invitation !== undefined && typeof body.send_invitation !== "boolean")) {
      return context.json({ error: "invalid_request" }, 400);
    }
    const sendInvitation = body.send_invitation === true;
    if (sendInvitation && !invitationMail) return context.json({ error: "email_delivery_disabled" }, 409);
    const tenant = await tenantRepository.findById(tenantId);
    if (sendInvitation && !invitationMail?.tenants.has(tenant?.slug ?? "")) {
      return context.json({ error: "email_delivery_disabled" }, 409);
    }
    if (tenant === null || (sendInvitation && tenant.status !== "active")) {
      return context.json({ error: "tenant_not_found" }, 404);
    }
    if (sendInvitation && invitationMail) {
      const recipient = await userRepository.findUserById(tenantId, userId);
      if (!recipient) return context.json({ error: "user_not_found" }, 404);
      if (privateRecipient
        ? recipient.email !== privateRecipient || recipient.testOrigin !== "test-kit" || body.require_email !== true
        : recipient.testOrigin && body.require_email !== true) {
        return context.json({ error: "email_delivery_disabled" }, 409);
      }
      if (!(await invitationMail.transport.allowRequest(recipient.email, connectingIp(context)))) {
        return context.json({ error: "email_rate_limited" }, 429);
      }
      if (body.require_email === true) {
        const delivery = await mailReplacementInvitation(userRepository, tenantId, recipient,
          token => deliverInvitation(invitationMail.transport, authDomain, tenant.slug, recipient, token, body.recipient_locale),
          tenant.slug === "ck" ? privateRecipient : undefined);
        await recordAuditEventBestEffort({
          actorType: actor.actorType, actorId: actor.actorId, tenantId, eventType: "user.invitation.delivery",
          targetType: "user", targetId: recipient.id, payload: { delivery }
        });
        context.header("Cache-Control", "no-store");
        return context.json({ user: userAdminWire(recipient), email_delivery: delivery === "ineligible" ? "suppressed" : delivery });
      }
    }

    const result = await reissueUserActivation({
      userRepository,
      tenantId,
      userId
    });

    if (!result.ok) {
      await recordAuditEventBestEffort({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "user.activation.resend_failed",
        targetType: "user",
        targetId: userId,
        payload: {
          reason: result.reason
        }
      });

      return result.reason === "user_not_found"
        ? context.json({ error: "user_not_found" }, 404)
        : context.json({ error: "invalid_state" }, 409);
    }

    if (sendInvitation && invitationMail) {
      const token = result.invitationToken;
      const delivery = await deliverInvitation(invitationMail.transport, authDomain,
        tenant.slug, result.user, token, body.recipient_locale);
      await recordAuditEventBestEffort({
        actorType: actor.actorType, actorId: actor.actorId, tenantId,
        eventType: "user.invitation.delivery", targetType: "user",
        targetId: result.user.id, payload: { delivery }
      });
      context.header("Cache-Control", "no-store");
      const activationUrl = new URL("/activate-account", context.req.url);
      activationUrl.searchParams.set("token", token);
      activationUrl.searchParams.set("tenant", tenant.slug);
      return context.json({
        user: userAdminWire(result.user),
        user_id: result.user.id,
        email_delivery: delivery,
        activation_url: activationUrl.toString()
      });
    }

    const activationUrl = new URL("/activate-account", context.req.url);

    activationUrl.searchParams.set("token", result.invitationToken);
    activationUrl.searchParams.set("tenant", tenant.slug);

    await recordAuditEventBestEffort({
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "user.activation.resent",
      targetType: "user",
      targetId: result.user.id,
      payload: {
        email: result.user.email
      }
    });

    context.header("Cache-Control", "no-store");
    return context.json(
      {
        user: userAdminWire(result.user),
        invitation_token: result.invitationToken,
        activation_url: activationUrl.toString()
      },
      200
    );
  });

  // Maintenance-only: caller never supplies the tenant, creator or marker to write. Readiness has no side effects.
  // No user.write fallback: even an admin session or a generic writer cannot use this route.
  app.on(["GET", "POST"], "/admin/tenants/:tenantId/users/:userId/test-kit-expiry", async (context) => {
    context.header("Cache-Control", "no-store");
    const gate = await requireAdminScope(context.req.header("authorization"), ["user.provision"]);
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    if (gate.auth.kind !== "service_principal") return context.json({ error: "forbidden" }, 403);
    const tenantId = context.req.param("tenantId");
    const userId = context.req.param("userId");
    const creator = gate.auth.principal.id;
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant?.slug !== "ck") return context.json({ error: "forbidden" }, 403);
    const configured = typeof options.testUserDisableEmailPattern === "function"
      ? await options.testUserDisableEmailPattern().catch(() => null) : options.testUserDisableEmailPattern;
    let re: RegExp | null = null;
    try { if (configured) re = new RegExp(`^(?:${configured})$`, "i"); } catch { /* closed */ }
    const user = await userRepository.findUserById(tenantId, userId);
    const eligible = user !== null && re !== null && re.test(user.email) && user.email.split("@").pop()?.toLowerCase() === "qa.maplayer.top"
      && user.kind !== "agent" && user.createdByPrincipal === creator && user.testOrigin === "test-kit";
    if (context.req.method === "GET") return context.json({ eligible });
    if (!eligible || !user) return context.json({ error: "not_eligible" }, 403);
    if (!userRepository.disableMatchingTestKitUser) return context.json({ error: "unavailable" }, 503);
    // Compare immutable provenance AND current identity again inside the D1 update; write only status.
    const ok = await userRepository.disableMatchingTestKitUser(tenantId, userId, creator, user.email);
    if (!ok) return context.json({ error: "eligibility_changed" }, 409);
    await recordAuditEventBestEffort({
      actorType: auditActorFromAuthorization(gate.auth).actorType, actorId: creator, tenantId, eventType: "user.test_kit_expiry.disabled",
      targetType: "user", targetId: userId, payload: { source: "test_kit_expiry" }
    });
    return context.json({ disabled: true });
  });

  app.patch("/admin/tenants/:tenantId/users/:userId", async (context) => {
    // 最小能力（老板裁决 2026-12-10）：production provision 主体不授予 user.write——
    // 该 scope 无租户与用户范围，等于能停用/恢复任意租户任意用户。
    // 持 user.provision 的服务主体只允许：body 精确为 {"status":"disabled"}、
    // ck 租户、目标由本主体创建（开户时 IdP 记录来源）+ 开户测试标记 +
    // 邮箱整串命中服务端配置的测试邮箱规则；规则未配置或来源缺失即全拒。
    // 恢复 active、其它邮箱、其它租户一律 403。人类 admin 与 user.write 主体不受影响。
    const writeGate = await requireAdminScope(context.req.header("authorization"), "user.write");
    let constrainedByProvisionScope = false;
    let patchAuth;
    if (writeGate.ok) {
      patchAuth = writeGate.auth;
    } else {
      const provisionGate = await requireAdminScope(context.req.header("authorization"), "user.provision");
      if (!provisionGate.ok) {
        return context.json({ error: writeGate.error }, writeGate.status);
      }
      patchAuth = provisionGate.auth;
      // requireAdminScope 只对 service_principal 校验 scope；人类 admin 走到这里说明
      // writeGate 因其它原因失败——不落入受限路径（其失败原样返回，见上）。
      constrainedByProvisionScope = provisionGate.auth.kind === "service_principal";
    }
    const actor = auditActorFromAuthorization(patchAuth);

    const tenantId = context.req.param("tenantId");
    const userId = context.req.param("userId");
    const payload = await context.req.json<{ kind?: unknown; status?: unknown }>();

    // kind 只在开户时指定，之后不可改，防止人与 agent 之间互相转换。
    if (payload.kind !== undefined) {
      return context.json({ error: "kind_immutable" }, 400);
    }

    const requestedStatus = payload.status;

    if (requestedStatus !== "active" && requestedStatus !== "disabled") {
      return context.json({ error: "invalid_request" }, 400);
    }

    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.json({ error: "tenant_not_found" }, 404);
    }

    if (constrainedByProvisionScope) {
      const exactKeys = Object.keys(payload).filter((key) => (payload as Record<string, unknown>)[key] !== undefined);
      const bodyAllowed = exactKeys.length === 1 && exactKeys[0] === "status" && requestedStatus === "disabled";
      let emailAllowed = false;
      let ruleConfigured = false;
      const configuredRule = typeof options.testUserDisableEmailPattern === "function"
        ? await options.testUserDisableEmailPattern().catch(() => null)
        : options.testUserDisableEmailPattern ?? null;
      // dot 复核项：ck 内只凭邮箱样式不够——同形邮箱的普通客户或管理员会被误停。
      // 必须三重同时成立：目标由本主体创建（IdP 开户时记录，调用方不可自填）
      // + 开户写入的测试标记 + 邮箱整串命中规则。存量无来源记录的一律拒绝。
      let provenanceDeniedReason: "not_created_by_this_principal" | "missing_test_marker" | null = null;
      if (bodyAllowed && tenant.slug === "ck" && typeof configuredRule === "string" && configuredRule.length > 0) {
        ruleConfigured = true;
        try {
          const rule = new RegExp(`^(?:${configuredRule})$`, "i");
          const target = await userRepository.findUserById(tenantId, userId);
          const principalId = patchAuth.kind === "service_principal" ? patchAuth.principal.id : null;
          emailAllowed = target !== null && rule.test(target.email.trim());
          if (target !== null && emailAllowed) {
            if (principalId === null || target.createdByPrincipal !== principalId) {
              emailAllowed = false;
              provenanceDeniedReason = "not_created_by_this_principal";
            } else if (!target.testOrigin) {
              emailAllowed = false;
              provenanceDeniedReason = "missing_test_marker";
            }
          }
        } catch {
          emailAllowed = false;
        }
      }
      if (!bodyAllowed || tenant.slug !== "ck" || !ruleConfigured || !emailAllowed) {
        await recordAuditEventBestEffort({
          actorType: actor.actorType,
          actorId: actor.actorId,
          tenantId,
          eventType: "user.status_change.denied",
          targetType: "user",
          targetId: userId,
          payload: {
            via: "provision_constrained",
            reason: !bodyAllowed
              ? "only_status_disabled_allowed"
              : tenant.slug !== "ck"
                ? "tenant_not_ck"
                : !ruleConfigured
                  ? "disable_rule_unconfigured"
                  : provenanceDeniedReason ?? "email_not_test_material"
          }
        });
        return context.json({ error: "forbidden" }, 403);
      }
    }

    const result = await changeUserStatus({
      status: requestedStatus,
      tenantId,
      userId,
      userRepository
    });

    if (!result.ok) {
      await recordAuditEventBestEffort({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "user.status_change.failed",
        targetType: "user",
        targetId: userId,
        payload: {
          reason: result.reason,
          requested_status: requestedStatus
        }
      });

      return result.reason === "user_not_found"
        ? context.json({ error: "user_not_found" }, 404)
        : context.json({ error: "invalid_state" }, 409);
    }

    if (result.previousStatus !== result.user.status) {
      await recordAuditEventBestEffort({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "user.status_changed",
        targetType: "user",
        targetId: result.user.id,
        payload: {
          from: result.previousStatus,
          to: result.user.status,
          ...(constrainedByProvisionScope ? { via: "provision_constrained" } : {})
        }
      });
    }

    return context.json({ user: userAdminWire(result.user) }, 200);
  });

  app.get("/admin/tenants", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "tenant.read");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const allTenants = await tenantRepository.list();
    return context.json({ tenants: allTenants.map(tenantToWire) });
  });

  app.get("/admin/tenants/:tenantId", async (context) => {
    const humanGate = await requireHumanAdmin(context.req.header("authorization"));
    if (!humanGate.ok) {
      return context.json({ error: humanGate.error }, humanGate.status);
    }
    const session = humanGate.session;
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    return context.json(tenantToWire(tenant));
  });

  app.patch("/admin/tenants/:tenantId", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "tenant.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    const payload = await context.req.json<{
      display_name?: string;
      status?: string;
      primary_issuer_url?: string;
    }>();
    const input: import("../domain/tenants/repository").TenantUpdateInput = {};
    if (payload.display_name !== undefined) {
      const v = payload.display_name.trim();
      if (v.length === 0) return context.json({ error: "invalid_request" }, 400);
      input.displayName = v;
    }
    if (payload.status !== undefined) {
      if (payload.status !== "active" && payload.status !== "disabled") {
        return context.json({ error: "invalid_request" }, 400);
      }
      input.status = payload.status;
    }
    if (payload.primary_issuer_url !== undefined) {
      const v = payload.primary_issuer_url.trim();
      if (v.length === 0) return context.json({ error: "invalid_request" }, 400);
      input.primaryIssuerUrl = v;
    }
    await tenantRepository.update(tenantId, input);

    const changed: Record<string, unknown> = {};
    if (input.displayName !== undefined) changed.display_name = input.displayName;
    if (input.status !== undefined) changed.status = input.status;
    if (input.primaryIssuerUrl !== undefined) changed.primary_issuer_url = input.primaryIssuerUrl;
    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "tenant.updated",
      targetType: "tenant",
      targetId: tenantId,
      payload: changed,
      occurredAt: new Date().toISOString()
    });

    const updated = await tenantRepository.findById(tenantId);
    return context.json(tenantToWire(updated!));
  });

  // This read-only capability check never authenticates, queries R2, or returns key metadata.
  app.get("/admin/identity-material/export", (context) => {
    context.header("Cache-Control", "no-store");
    return context.json({ enabled: options.identityMaterialExport !== undefined });
  });

  app.post("/admin/identity-material/export", async (context) => {
    context.header("Cache-Control", "no-store");
    context.header("X-Content-Type-Options", "nosniff");
    const gate = await requireHumanAdmin(context.req.header("authorization"));
    // Uniform rejection for non-human sessions, regardless of the feature state.
    if (!gate.ok) return context.json({ error: "forbidden" }, 403);
    const issued = Date.parse(gate.session.createdAt ?? "");
    if (!Number.isFinite(issued) || issued > Date.now() || Date.now() - issued >= 5 * 60_000 ||
        !await options.isCurrentRecoveryAdmin?.(gate.session.adminUserId).catch(() => false)) {
      return context.json({ error: "forbidden" }, 403);
    }
    if (!options.identityMaterialExport) return context.json({ error: "identity_export_disabled" }, 404);

    const body = await readRecoveryExportRequest(context.req.raw);
    if (body === null) return context.json({ error: "invalid_snapshot_reference" }, 400);
    const eventId = crypto.randomUUID();
    const record = (eventType: string) => auditRepository.record({
      id: crypto.randomUUID(), actorType: "admin_user", actorId: gate.session.adminUserId,
      tenantId: null, eventType, targetType: "identity_material_export", targetId: eventId,
      payload: null, occurredAt: new Date().toISOString()
    });

    try {
      // If auditing is not available, do not read from the key store or return the archive.
      await record("identity_material_export.started");
      const ciphertext = await options.identityMaterialExport(body);
      await record("identity_material_export.completed");
      return new Response(ciphertext as Uint8Array<ArrayBuffer>, { headers: {
        "Content-Type": "application/octet-stream",
        "Content-Disposition": 'attachment; filename="identity-material.json.age"',
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"
      } });
    } catch {
      await record("identity_material_export.failed").catch(() => undefined);
      return context.json({ error: "identity_export_unavailable" }, 503);
    }
  });

  app.get("/admin/tenants/:tenantId/keys", async (context) => {
    const gate = await requireAdminScope(context.req.header("authorization"), "key.rotate");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const tenantId = context.req.param("tenantId");
    if (await tenantRepository.findById(tenantId) === null) return context.notFound();
    if (!options.keyRotation) return context.json({ error: "key_rotation_unavailable" }, 503);
    return context.json({ keys: await options.keyRotation.list(tenantId) });
  });

  // Legacy route is now only prepare. It must never immediately change the signer.
  app.post("/admin/tenants/:tenantId/keys/rotate", async (context) => {
    const gate = await requireAdminScope(context.req.header("authorization"), "key.rotate");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const tenantId = context.req.param("tenantId");
    if (await tenantRepository.findById(tenantId) === null) return context.notFound();
    if (!options.keyRotation) return context.json({ error: "key_rotation_unavailable" }, 503);
    try {
      const row = await options.keyRotation.prepare(tenantId);
      await recordAuditEventBestEffort({
        ...auditActorFromAuthorization(gate.auth), tenantId, eventType: "signing_key.prepublished",
        targetType: "signing_key", targetId: row.kid, payload: { published_at: row.published_at }
      });
      return context.json(row);
    } catch {
      return context.json({ error: "key_prepare_failed" }, 503);
    }
  });

  app.post("/admin/tenants/:tenantId/keys/:kid/activate", async (context) => {
    const gate = await requireAdminScope(context.req.header("authorization"), "key.rotate");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const { tenantId, kid } = context.req.param();
    if (await tenantRepository.findById(tenantId) === null) return context.notFound();
    if (!options.keyRotation) return context.json({ error: "key_rotation_unavailable" }, 503);
    const parsed = z.strictObject({
      max_token_ttl_seconds: z.number().int(),
      cache_window_seconds: z.number().int().default(MIN_KEY_CACHE_SECONDS)
    }).safeParse(await context.req.json().catch(() => null));
    if (!parsed.success) return context.json({ error: "invalid_rotation_window" }, 400);
    const { max_token_ttl_seconds: maxTtl, cache_window_seconds: cacheWindow } = parsed.data;
    try {
      if (!await options.keyRotation.activate(tenantId, kid, maxTtl, cacheWindow)) {
        return context.json({ error: "key_activation_precondition_failed" }, 409);
      }
      await recordAuditEventBestEffort({
        ...auditActorFromAuthorization(gate.auth), tenantId, eventType: "signing_key.activated",
        targetType: "signing_key", targetId: kid,
        payload: { max_token_ttl_seconds: maxTtl, cache_window_seconds: cacheWindow }
      });
      return context.json({ kid, status: "active" });
    } catch {
      return context.json({ error: "key_activation_outcome_unknown" }, 503);
    }
  });

  // Private-key compromise is not a planned rotation and never waits out overlap.
  app.post("/admin/tenants/:tenantId/keys/:kid/revoke", async (context) => {
    const gate = await requireHumanAdmin(context.req.header("authorization"));
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const { tenantId, kid } = context.req.param();
    if (await tenantRepository.findById(tenantId) === null) return context.notFound();
    if (!options.keyRotation) return context.json({ error: "key_rotation_unavailable" }, 503);
    const parsed = z.strictObject({
      confirm_kid: z.literal(kid),
      replacement_kid: z.string().min(1).max(256).nullable().optional()
    }).safeParse(await context.req.json().catch(() => null));
    if (!parsed.success) return context.json({ error: "invalid_revocation_confirmation" }, 400);
    const replacement = parsed.data.replacement_kid ?? null;
    try {
      if (!await options.keyRotation.revoke(tenantId, kid, replacement)) {
        return context.json({ error: "key_revocation_precondition_failed" }, 409);
      }
      await recordAuditEventBestEffort({
        actorType: "admin_user", actorId: gate.session.adminUserId, tenantId,
        eventType: "signing_key.revoked", targetType: "signing_key", targetId: kid,
        payload: { replacement_kid: replacement }
      });
      return context.json({ kid, status: "revoked", replacement_kid: replacement });
    } catch {
      return context.json({ error: "key_revocation_outcome_unknown" }, 503);
    }
  });

  app.delete("/admin/tenants/:tenantId", async (context) => {
    const humanGate = await requireHumanAdmin(context.req.header("authorization"));
    if (!humanGate.ok) {
      return context.json({ error: humanGate.error }, humanGate.status);
    }
    const session = humanGate.session;
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    await tenantRepository.delete(tenantId);
    await recordAuditEventBestEffort({
      actorType: "admin_user",
      actorId: session.adminUserId,
      tenantId: null,
      eventType: "tenant.deleted",
      targetType: "tenant",
      targetId: tenantId,
      payload: { slug: tenant.slug }
    });
    return context.json({ deleted: true });
  });

  app.get("/admin/tenants/:tenantId/users", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "user.read");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const kindFilter = context.req.query("kind");
    if (kindFilter !== undefined && kindFilter !== "human" && kindFilter !== "agent") {
      return context.json({ error: "invalid_request" }, 400);
    }
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    const userList = (await userRepository.listByTenantId(tenantId)).filter(
      (u) => kindFilter === undefined || (u.kind ?? "human") === kindFilter
    );
    return context.json({
      users: userList.map((u) => ({
        id: u.id,
        email: u.email,
        display_name: u.displayName,
        status: u.status,
        kind: u.kind ?? "human"
      }))
    });
  });

  app.get("/admin/tenants/:tenantId/clients", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.read");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    const clients = await clientRepository.listByTenantId(tenantId);

    // Fetch policies for all clients in parallel
    const [policies, claimLists] = await Promise.all([
      Promise.all(
        clients.map((c) => clientAuthMethodPolicyRepository.findByClientId(c.id))
      ),
      Promise.all(
        clients.map((c) => accessTokenClaimsRepository.listByClientId(c.id))
      )
    ]);

    return context.json({
      clients: clients.map((c, i) => ({
        id: c.id,
        client_id: c.clientId,
        client_name: c.clientName,
        application_type: c.applicationType,
        client_profile: c.clientProfile,
        access_token_audience: c.accessTokenAudience,
        initiate_login_uri: c.initiateLoginUri ?? null,
        claim_hook_url: c.claimHookUrl ?? null,
        claim_hook_auth_header_name: c.claimHookAuthHeaderName ?? null,
        claim_hook_auth_header_value: null,
        access_token_custom_claims_count: claimLists[i]?.length ?? 0,
        redirect_uris: c.redirectUris,
        grant_types: c.grantTypes,
        response_types: c.responseTypes,
        token_endpoint_auth_method: c.tokenEndpointAuthMethod,
        trust_level: c.trustLevel,
        consent_policy: c.consentPolicy,
        agent_token_exchange_enabled: c.agentTokenExchangeEnabled ?? false,
        agent_claim_source_client_id: c.agentClaimSourceClientId ?? null,
        auth_method_policy: policyToWire(policies[i])
      }))
    });
  });

  app.get("/admin/tenants/:tenantId/clients/:clientId", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.read");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const tenantId = context.req.param("tenantId");
    const clientId = context.req.param("clientId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) return context.notFound();

    const client = await clientRepository.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId) return context.notFound();

    let policy = await clientAuthMethodPolicyRepository.findByClientId(client.id);
    const claims = await accessTokenClaimsRepository.listByClientId(client.id);
    if (policy === null) {
      // Synthesize and persist default all-disabled policy on first access (handles pre-migration clients)
      policy = createDefaultClientAuthMethodPolicy(client.id, client.tenantId);
      await clientAuthMethodPolicyRepository.create(policy);
    }

    return context.json({
      id: client.id,
      client_id: client.clientId,
      client_name: client.clientName,
      application_type: client.applicationType,
      client_profile: client.clientProfile,
      access_token_audience: client.accessTokenAudience,
      initiate_login_uri: client.initiateLoginUri ?? null,
      claim_hook_url: client.claimHookUrl ?? null,
      claim_hook_auth_header_name: client.claimHookAuthHeaderName ?? null,
      claim_hook_auth_header_value: null,
      access_token_custom_claims_count: claims.length,
      access_token_custom_claims: claims.map((c) => ({
        claim_name: c.claimName,
        source_type: c.sourceType,
        fixed_value: c.fixedValue,
        value_type: c.valueType ?? "string",
        user_field: c.userField,
        hook_field: c.hookField
      })),
      machine_token_ttl_seconds: client.machineTokenTtlSeconds ?? null,
      agent_token_exchange_enabled: client.agentTokenExchangeEnabled ?? false,
      agent_claim_source_client_id: client.agentClaimSourceClientId ?? null,
      redirect_uris: client.redirectUris,
      grant_types: client.grantTypes,
      response_types: client.responseTypes,
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
      trust_level: client.trustLevel,
      consent_policy: client.consentPolicy,
      auth_method_policy: policyToWire(policy)
    });
  });

  app.patch("/admin/tenants/:tenantId/clients/:clientId/auth-method-policy", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const clientId = context.req.param("clientId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) return context.notFound();

    const client = await clientRepository.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId) return context.notFound();

    const existingOrNull = await clientAuthMethodPolicyRepository.findByClientId(client.id);
    const existing =
      existingOrNull ?? createDefaultClientAuthMethodPolicy(client.id, client.tenantId);

    let body: Record<string, unknown>;
    try {
      body = await context.req.json();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    // Partial merge — only override fields that are present in the body
    const pw = typeof body.password === "object" && body.password !== null
      ? body.password as Record<string, unknown> : {};
    const ml = typeof body.magic_link === "object" && body.magic_link !== null
      ? body.magic_link as Record<string, unknown> : {};
    const pk = typeof body.passkey === "object" && body.passkey !== null
      ? body.passkey as Record<string, unknown> : {};
    const go = typeof body.google === "object" && body.google !== null
      ? body.google as Record<string, unknown> : {};
    const ap = typeof body.apple === "object" && body.apple !== null
      ? body.apple as Record<string, unknown> : {};
    const fb = typeof body.facebook === "object" && body.facebook !== null
      ? body.facebook as Record<string, unknown> : {};
    const wc = typeof body.wechat === "object" && body.wechat !== null
      ? body.wechat as Record<string, unknown> : {};

    const merged: ClientAuthMethodPolicy = {
      clientId: existing.clientId,
      tenantId: existing.tenantId,
      password: {
        enabled: typeof pw.enabled === "boolean" ? pw.enabled : existing.password.enabled,
        allowRegistration: typeof pw.allow_registration === "boolean"
          ? pw.allow_registration : existing.password.allowRegistration,
        tokenTtlSeconds: resolveTokenTtl(
          pw.token_ttl_seconds,
          existing.password.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      emailMagicLink: {
        enabled: typeof ml.enabled === "boolean" ? ml.enabled : existing.emailMagicLink.enabled,
        allowRegistration: typeof ml.allow_registration === "boolean"
          ? ml.allow_registration : existing.emailMagicLink.allowRegistration,
        tokenTtlSeconds: resolveTokenTtl(
          ml.token_ttl_seconds,
          existing.emailMagicLink.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      passkey: {
        enabled: typeof pk.enabled === "boolean" ? pk.enabled : existing.passkey.enabled,
        allowRegistration: typeof pk.allow_registration === "boolean"
          ? pk.allow_registration : existing.passkey.allowRegistration,
        tokenTtlSeconds: resolveTokenTtl(
          pk.token_ttl_seconds,
          existing.passkey.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      google: {
        enabled: typeof go.enabled === "boolean" ? go.enabled : existing.google.enabled,
        tokenTtlSeconds: resolveTokenTtl(
          go.token_ttl_seconds,
          existing.google.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      apple: {
        enabled: typeof ap.enabled === "boolean" ? ap.enabled : existing.apple.enabled,
        tokenTtlSeconds: resolveTokenTtl(
          ap.token_ttl_seconds,
          existing.apple.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      facebook: {
        enabled: typeof fb.enabled === "boolean" ? fb.enabled : existing.facebook.enabled,
        tokenTtlSeconds: resolveTokenTtl(
          fb.token_ttl_seconds,
          existing.facebook.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      wechat: {
        enabled: typeof wc.enabled === "boolean" ? wc.enabled : existing.wechat.enabled,
        tokenTtlSeconds: resolveTokenTtl(
          wc.token_ttl_seconds,
          existing.wechat.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS
        )
      },
      mfaRequired: typeof body.mfa_required === "boolean" ? body.mfa_required : existing.mfaRequired
    };

    // Fail-closed：部署没有邮件投递通道时不允许启用 magic_link。
    if (merged.emailMagicLink.enabled && emailSender === undefined) {
      return context.json({ error: "magic_link_requires_email_delivery" }, 422);
    }

    if (existingOrNull === null) {
      await clientAuthMethodPolicyRepository.create(merged);
    } else {
      await clientAuthMethodPolicyRepository.update(merged);
    }

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "oidc.client.auth_method_policy.updated",
      targetType: "oidc_client",
      targetId: client.clientId,
      payload: policyToWire(merged),
      occurredAt: new Date().toISOString()
    });

    return context.json({ auth_method_policy: policyToWire(merged) });
  });

  app.post("/admin/tenants/:tenantId/clients", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.notFound();
    }
    const issuerContext = await resolveIssuerContextBySlug({
      slug: tenant.slug,
      oidcHost,
      tenantRepository
    });
    if (issuerContext === null) {
      return context.json({ error: "issuer_not_found" }, 422);
    }
    let payload: unknown;
    try {
      payload = await context.req.json();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }
    try {
      const result = await registerClientFromAdmin({
        accessTokenClaimsRepository,
        clientRepository,
        input: payload,
        issuerContext
      });
      const tokenHash = await sha256Base64Url(result.registrationAccessToken);
      try {
        await registrationAccessTokenRepository.store({
          clientId: result.client.clientId,
          expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString(),
          issuer: issuerContext.issuer,
          tenantId,
          tokenHash
        });
        // Create default all-disabled auth method policy
        await clientAuthMethodPolicyRepository.create(
          createDefaultClientAuthMethodPolicy(result.client.id, result.client.tenantId)
        );
        await auditRepository.record({
          id: crypto.randomUUID(),
          actorType: actor.actorType,
          actorId: actor.actorId,
          tenantId,
          eventType: "oidc.client.registered",
          targetType: "oidc_client",
          targetId: result.client.clientId,
          payload: {
            application_type: result.client.applicationType,
            client_name: result.client.clientName,
            client_profile: result.client.clientProfile,
            access_token_audience: result.client.accessTokenAudience,
            initiate_login_uri: result.client.initiateLoginUri ?? null,
            claim_hook_url: result.client.claimHookUrl ?? null,
            claim_hook_auth_header_name: result.client.claimHookAuthHeaderName ?? null
          },
          occurredAt: new Date().toISOString()
        });
      } catch (error) {
        await Promise.allSettled([
          clientRepository.deleteByClientId(result.client.clientId),
          registrationAccessTokenRepository.deleteByTokenHash(tokenHash)
        ]);
        throw error;
      }
      return context.json(
        {
          client_id: result.client.clientId,
          client_secret: result.clientSecret,
          client_name: result.client.clientName,
          redirect_uris: result.client.redirectUris,
          application_type: result.client.applicationType,
          token_endpoint_auth_method: result.client.tokenEndpointAuthMethod,
          grant_types: result.client.grantTypes,
          response_types: result.client.responseTypes,
          trust_level: result.client.trustLevel,
          consent_policy: result.client.consentPolicy,
          client_profile: result.client.clientProfile,
          access_token_audience: result.client.accessTokenAudience,
          initiate_login_uri: result.client.initiateLoginUri ?? null,
          claim_hook_url: result.client.claimHookUrl ?? null,
          claim_hook_auth_header_name: result.client.claimHookAuthHeaderName ?? null,
          claim_hook_auth_header_value: null,
          machine_token_ttl_seconds: result.client.machineTokenTtlSeconds ?? null,
          agent_token_exchange_enabled: result.client.agentTokenExchangeEnabled ?? false,
          agent_claim_source_client_id: result.client.agentClaimSourceClientId ?? null
        },
        201
      );
    } catch (error) {
      if (error instanceof DuplicateDbClientError) {
        return context.json({ error: "db_client_already_exists" }, 409);
      }

      if (error instanceof AgentClaimSourceError) {
        return context.json({ error: "invalid_client_metadata", message: error.message }, 400);
      }

      if (error instanceof ZodError) {
        return context.json({ error: "invalid_client_metadata", issues: error.issues }, 400);
      }
      throw error;
    }
  });

  app.delete("/admin/tenants/:tenantId/clients/:clientId", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const clientId = context.req.param("clientId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) return context.notFound();

    const client = await clientRepository.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId) return context.notFound();

    // Cascade deletes in DB handle client_access_token_claims and client_auth_method_policies
    await clientRepository.deleteByClientId(clientId);

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "oidc.client.deleted",
      targetType: "oidc_client",
      targetId: clientId,
      payload: { client_name: client.clientName },
      occurredAt: new Date().toISOString()
    });

    return context.json({ deleted: true });
  });

  app.post("/admin/tenants/:tenantId/clients/:clientId/secret/reset", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const clientId = context.req.param("clientId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) return context.notFound();

    const client = await clientRepository.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId) return context.notFound();

    if (!clientAuthMethodRequiresSecret(client.tokenEndpointAuthMethod)) {
      return context.json({ error: "client_secret_not_supported" }, 400);
    }

    const clientSecret = createOpaqueToken();
    const updated: Client = {
      ...client,
      clientSecretHash: await sha256Base64Url(clientSecret)
    };

    await clientRepository.update(updated);

    await auditRepository.record({
      id: crypto.randomUUID(),
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "oidc.client.secret.reset",
      targetType: "oidc_client",
      targetId: clientId,
      payload: {
        token_endpoint_auth_method: client.tokenEndpointAuthMethod
      },
      occurredAt: new Date().toISOString()
    });

    return context.json({
      client_id: client.clientId,
      client_secret: clientSecret
    });
  });

  app.patch("/admin/tenants/:tenantId/clients/:clientId", async (context) => {
    const scopeGate = await requireAdminScope(context.req.header("authorization"), "client.write");
    if (!scopeGate.ok) {
      return context.json({ error: scopeGate.error }, scopeGate.status);
    }
    const actor = auditActorFromAuthorization(scopeGate.auth);
    const tenantId = context.req.param("tenantId");
    const clientId = context.req.param("clientId");
    const tenant = await tenantRepository.findById(tenantId);
    if (tenant === null) return context.notFound();

    const client = await clientRepository.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId) return context.notFound();

    let body: unknown;
    try {
      body = await context.req.json();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    try {
      const parsed = adminClientUpdateSchema.parse(body);

      // Apply updates to client fields
      const updated = { ...client };
      if (parsed.client_name !== undefined) updated.clientName = parsed.client_name;
      if (parsed.client_profile !== undefined) updated.clientProfile = parsed.client_profile;
      if (parsed.application_type !== undefined) updated.applicationType = parsed.application_type;
      if (parsed.token_endpoint_auth_method !== undefined) {
        updated.tokenEndpointAuthMethod = parsed.token_endpoint_auth_method;
      }
      if (parsed.redirect_uris !== undefined) updated.redirectUris = parsed.redirect_uris;
      if (parsed.grant_types !== undefined) updated.grantTypes = parsed.grant_types;
      if (parsed.response_types !== undefined) updated.responseTypes = parsed.response_types;
      if (parsed.access_token_audience !== undefined) {
        updated.accessTokenAudience = parsed.access_token_audience;
      }
      if (parsed.initiate_login_uri !== undefined) {
        updated.initiateLoginUri = parsed.initiate_login_uri;
      }
      if (parsed.claim_hook_url !== undefined) updated.claimHookUrl = parsed.claim_hook_url;
      if (parsed.claim_hook_auth_header_name !== undefined) {
        updated.claimHookAuthHeaderName = parsed.claim_hook_auth_header_name;
      }
      if (parsed.claim_hook_auth_header_value !== undefined) {
        updated.claimHookAuthHeaderValue = parsed.claim_hook_auth_header_value;
      }
      if (parsed.machine_token_ttl_seconds !== undefined) {
        updated.machineTokenTtlSeconds = parsed.machine_token_ttl_seconds;
      }
      if (parsed.agent_token_exchange_enabled !== undefined) {
        updated.agentTokenExchangeEnabled = parsed.agent_token_exchange_enabled;
      }
      if (parsed.agent_claim_source_client_id !== undefined) {
        updated.agentClaimSourceClientId = parsed.agent_claim_source_client_id;
      }

      const validationError = validateClientConfiguration(updated);
      if (validationError !== null) {
        return context.json(
          { error: "invalid_client_metadata", message: validationError },
          400
        );
      }

      if (
        !(await isValidAgentClaimSource({
          clientId: updated.agentClaimSourceClientId ?? null,
          clientRepository,
          tenantId
        }))
      ) {
        return context.json(
          {
            error: "invalid_client_metadata",
            message: "agent_claim_source_client_id must reference a client in this tenant"
          },
          400
        );
      }

      if (updated.clientProfile === "db") {
        const existingDbClient = await clientRepository.findDbClientByTenantId(tenantId);

        if (existingDbClient !== null && existingDbClient.clientId !== client.clientId) {
          return context.json({ error: "db_client_already_exists" }, 409);
        }
      }

      if (
        updated.clientProfile === "db" &&
        parsed.access_token_custom_claims?.some((c) => c.source_type !== "fixed") === true
      ) {
        return context.json(
          {
            error: "invalid_client_metadata",
            message: "DB client custom claims must use fixed values"
          },
          400
        );
      }

      const claimUpdatedAt = new Date().toISOString();
      const nextClaims: AccessTokenCustomClaim[] =
        parsed.access_token_custom_claims === undefined
          ? await accessTokenClaimsRepository.listByClientId(client.id)
          : parsed.access_token_custom_claims.map((c) => ({
              id: crypto.randomUUID(),
              clientId: client.id,
              tenantId,
              claimName: c.claim_name,
              sourceType: c.source_type,
              fixedValue: c.source_type === "fixed" ? (c.fixed_value ?? null) : null,
              valueType: c.value_type ?? "string",
              userField:
                c.source_type === "user_field"
                  ? ((c.user_field ?? null) as AccessTokenClaimUserField | null)
                  : null,
              hookField: c.source_type === "hook" ? (c.hook_field ?? null) : null,
              createdAt: claimUpdatedAt,
              updatedAt: claimUpdatedAt
            }));

      // Checked against the merged state: grant types may change without claims in the body.
      if (
        updated.grantTypes.includes(CLIENT_CREDENTIALS_GRANT_TYPE) &&
        nextClaims.some((claim) => claim.sourceType !== "fixed")
      ) {
        return context.json(
          {
            error: "invalid_client_metadata",
            message: "client_credentials clients may only use fixed custom claims"
          },
          400
        );
      }

      const claimHookValidationError = validateClaimHookConfiguration(updated, nextClaims);
      if (claimHookValidationError !== null) {
        return context.json(
          { error: "invalid_client_metadata", message: claimHookValidationError },
          400
        );
      }

      let generatedClientSecret: string | null = null;
      if (clientAuthMethodRequiresSecret(updated.tokenEndpointAuthMethod)) {
        if (updated.clientSecretHash === null) {
          generatedClientSecret = createOpaqueToken();
          updated.clientSecretHash = await sha256Base64Url(generatedClientSecret);
        }
      } else {
        updated.clientSecretHash = null;
      }

      await clientRepository.update(updated);

      // Replace custom claims if provided
      if (parsed.access_token_custom_claims !== undefined) {
        await accessTokenClaimsRepository.replaceAllForClient(client.id, nextClaims);
      }

      const claims = await accessTokenClaimsRepository.listByClientId(client.id);
      const policy = await clientAuthMethodPolicyRepository.findByClientId(client.id);

      await auditRepository.record({
        id: crypto.randomUUID(),
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "oidc.client.updated",
        targetType: "oidc_client",
        targetId: clientId,
        payload: parsed,
        occurredAt: new Date().toISOString()
      });

      return context.json({
        id: updated.id,
        client_id: updated.clientId,
        client_name: updated.clientName,
        application_type: updated.applicationType,
        client_profile: updated.clientProfile,
        access_token_audience: updated.accessTokenAudience,
        initiate_login_uri: updated.initiateLoginUri ?? null,
        claim_hook_url: updated.claimHookUrl ?? null,
        claim_hook_auth_header_name: updated.claimHookAuthHeaderName ?? null,
        claim_hook_auth_header_value: null,
        access_token_custom_claims_count: claims.length,
        machine_token_ttl_seconds: updated.machineTokenTtlSeconds ?? null,
        agent_token_exchange_enabled: updated.agentTokenExchangeEnabled ?? false,
        agent_claim_source_client_id: updated.agentClaimSourceClientId ?? null,
        redirect_uris: updated.redirectUris,
        grant_types: updated.grantTypes,
        response_types: updated.responseTypes,
        token_endpoint_auth_method: updated.tokenEndpointAuthMethod,
        client_secret: generatedClientSecret,
        trust_level: updated.trustLevel,
        consent_policy: updated.consentPolicy,
        auth_method_policy: policyToWire(policy)
      });
    } catch (error) {
      if (error instanceof ZodError) {
        return context.json({ error: "invalid_client_metadata", issues: error.issues }, 400);
      }
      throw error;
    }
  });

  // ---------------------------------------------------------------------------
  // POST /db/execTemplate
  // Reads a SQL template from R2, substitutes parameters (token context
  // overrides caller-supplied params), and executes it against SurrealDB.
  // ---------------------------------------------------------------------------
  app.post("/db/execTemplate", async (context) => {
    // 1. Resolve tenant: x-mp-tenant header (slug) or parse Bearer token
    const tenantSlug = context.req.header("x-mp-tenant")?.trim() ?? null;
    const authorizationHeader = context.req.header("authorization") ?? "";

    let issuerContext: Awaited<ReturnType<typeof resolveIssuerContextBySlug>> | null = null;

    if (tenantSlug !== null && tenantSlug.length > 0) {
      issuerContext = await resolveIssuerContextBySlug({
        slug: tenantSlug,
        oidcHost,
        tenantRepository
      });
    } else {
      // Try to derive tenant from the Bearer token's issuer claim
      const bearerMatch = authorizationHeader.match(/^Bearer\s+(.+)$/i);
      if (bearerMatch) {
        try {
          // Decode header/payload without verification first to extract issuer
          const [, payloadB64] = bearerMatch[1].split(".");
          const payloadJson = JSON.parse(atob(payloadB64.replace(/-/g, "+").replace(/_/g, "/")));
          const iss: string = payloadJson.iss ?? "";
          // issuer looks like https://o.{domain}/t/{slug} — extract slug
          const slugFromIss = iss.split("/t/")[1]?.split("/")[0] ?? null;
          if (slugFromIss) {
            issuerContext = await resolveIssuerContextBySlug({
              slug: slugFromIss,
              oidcHost,
              tenantRepository
            });
          }
        } catch {
          // fall through — issuerContext stays null
        }
      }
    }

    if (issuerContext === null) {
      return context.json({ error: "tenant_not_found" }, 404);
    }

    // 2. Validate Bearer token against tenant JWKS
    const bearerTokenMatch = authorizationHeader.match(/^Bearer\s+(.+)$/i);
    if (!bearerTokenMatch) {
      return context.json({ error: "unauthorized" }, 401);
    }
    const rawToken = bearerTokenMatch[1];

    let tokenClaims: Record<string, unknown> = {};
    try {
      const jwks = await buildJwks(keyRepository, issuerContext.tenant.id);
      if (jwks.keys.length === 0) {
        return context.json({ error: "no_signing_keys" }, 503);
      }
      const keySet = createLocalJWKSet(jwks as Parameters<typeof createLocalJWKSet>[0]);
      const { payload } = await jwtVerify(rawToken, keySet, {
        issuer: issuerContext.issuer
      });
      tokenClaims = payload as Record<string, unknown>;
    } catch {
      return context.json({ error: "invalid_token" }, 401);
    }

    // 在线校验侧即时吊销：撤销名单命中（含管理端吊销会话/主体写入）必须拒绝。
    if (await accessTokenRevocationRepository.isRevoked(await sha256Base64Url(rawToken))) {
      return context.json({ error: "invalid_token" }, 401);
    }

    // 3. Parse request body
    let body: { id?: unknown; params?: unknown };
    try {
      body = await context.req.json();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }

    const templateId = typeof body.id === "string" ? body.id.trim() : "";
    if (templateId.length === 0) {
      return context.json({ error: "missing_template_id" }, 400);
    }
    // Reject path traversal attempts in template id
    if (!/^[a-zA-Z0-9_\-\.]+$/.test(templateId)) {
      return context.json({ error: "invalid_template_id" }, 400);
    }

    const callerParams: Record<string, unknown> =
      body.params !== null && typeof body.params === "object" && !Array.isArray(body.params)
        ? (body.params as Record<string, unknown>)
        : {};

    // 4. Load SQL template from R2
    if (keyMaterialBucket === null) {
      return context.json({ error: "storage_not_configured" }, 503);
    }

    const templateKey = `db-templates/${templateId}.sql`;
    const templateObject = await keyMaterialBucket.get(templateKey);
    if (templateObject === null) {
      return context.json({ error: "template_not_found", template_key: templateKey }, 404);
    }
    const templateSql = await templateObject.text();

    // 5. Load SurrealDB connection settings from R2
    const credsKey = "db-config/surrealdb.json";
    const credsObject = await keyMaterialBucket.get(credsKey);
    if (credsObject === null) {
      return context.json({ error: "db_config_not_configured" }, 503);
    }
    let dbConfig: { url: string; ns?: string; db?: string };
    try {
      dbConfig = await credsObject.json<typeof dbConfig>();
    } catch {
      return context.json({ error: "db_config_invalid" }, 503);
    }

    if (typeof dbConfig.url !== "string" || dbConfig.url.trim().length === 0) {
      return context.json({ error: "db_config_invalid" }, 503);
    }

    // 6. Merge params: token context fields override caller-supplied params
    // Map well-known JWT claims to parameter names
    const tokenContext: Record<string, unknown> = {};
    if (typeof tokenClaims.sub === "string") tokenContext["sub"] = tokenClaims.sub;
    if (typeof tokenClaims.email === "string") tokenContext["email"] = tokenClaims.email;
    // Copy any extra non-reserved claims from the token
    const reservedClaims = new Set(["iss", "aud", "exp", "iat", "nbf", "jti", "nonce"]);
    for (const [k, v] of Object.entries(tokenClaims)) {
      if (!reservedClaims.has(k)) {
        tokenContext[k] = v;
      }
    }
    // Token claims override caller-provided params with the same name
    const mergedParams: Record<string, unknown> = { ...callerParams, ...tokenContext };

    // 7. Substitute $param placeholders in the SQL template
    // Parameters in SurrealDB SQL use $name syntax — we pass them as query vars
    // We also do a simple string substitution for non-SurrealDB contexts
    // For SurrealDB we pass params via the query string (age=value style)
    // Build the endpoint URL with query params for simple scalar values
    let queryUrl: URL;
    try {
      queryUrl = new URL(dbConfig.url);
    } catch {
      return context.json({ error: "db_config_invalid" }, 503);
    }

    for (const [k, v] of Object.entries(mergedParams)) {
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        queryUrl.searchParams.set(k, String(v));
      }
    }

    // 8. Issue a tenant DB-client token for SurrealDB and execute the query.
    if (signer === undefined) {
      return context.json({ error: "token_signing_unavailable" }, 503);
    }

    const dbClient = await clientRepository.findDbClientByTenantId(issuerContext.tenant.id);

    if (dbClient === null) {
      return context.json({ error: "db_client_not_configured" }, 503);
    }

    const fixedDbClaims = Object.fromEntries(
      (
        await accessTokenClaimsRepository.listByClientIdAndTenantId(
          dbClient.id,
          issuerContext.tenant.id
        )
      )
        .filter((claim) => claim.sourceType === "fixed" && claim.fixedValue !== null)
        .map((claim) => [claim.claimName, resolveFixedClaimValue(claim)])
    );
    const surrealAccessToken = await issueClientAccessToken({
      client: dbClient,
      extraClaims: fixedDbClaims,
      issuer: issuerContext.issuer,
      scope: "surrealdb",
      signer,
      subject: "admin",
      tenantId: issuerContext.tenant.id,
      username: "admin"
    }).catch((error: unknown) => {
      if (error instanceof OwnerGrantDenied) return null;
      throw error;
    });
    if (surrealAccessToken === null) {
      context.header("Cache-Control", "no-store");
      return context.json({ error: "invalid_grant" }, 400);
    }

    let surrealResponse: Response;
    try {
      surrealResponse = await fetch(queryUrl.toString(), {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${surrealAccessToken}`,
          "Surreal-NS": dbConfig.ns ?? "main",
          "Surreal-DB": dbConfig.db ?? "docs",
          "Accept": "application/json",
          "Content-Type": "text/plain"
        },
        body: templateSql
      });
    } catch (err) {
      return context.json({ error: "db_request_failed" }, 502);
    }

    if (!surrealResponse.ok && surrealResponse.status >= 500) {
      return context.json({ error: "db_error", status: surrealResponse.status }, 502);
    }

    let result: unknown;
    try {
      result = await surrealResponse.json();
    } catch {
      const text = await surrealResponse.text();
      return context.json({ error: "db_response_invalid", body: text }, 502);
    }

    return context.json({ result }, surrealResponse.ok ? 200 : 400);
  });

  // 邀请链接的浏览器落地页（激活交接物是 GET 链接）：纯表单 POST 回本路由，
  // 浏览器请求回 HTML、JSON 请求维持原 API 契约。
  const activationHtml = (
    context: Context,
    page: string | Promise<string>,
    status: 200 | 400 | 403 | 409 = 200,
    referrerPolicy: "no-referrer" | "same-origin" = "no-referrer"
  ) => {
    for (const [name, value] of Object.entries(ACTIVATION_PAGE_HEADERS)) {
      context.header(name, value);
    }
    context.header("Referrer-Policy", referrerPolicy);
    return context.html(page, status);
  };

  app.get("/t/:tenant/email/invitation/availability", c => {
    c.header("Cache-Control", "no-store");
    return c.json({ available: publicInvitations?.tenants.has(c.req.param("tenant")) === true });
  });

  app.get("/activate-account/resend", (c) => {
    const tenant = c.req.query("tenant") ?? "ck";
    const locale = requestMailLocale(c);
    if (!publicInvitations?.tenants.has(tenant)) return activationHtml(c, renderMailUnavailable(locale));
    // 表单不含激活令牌。同源提交需要浏览器保留 Origin，跨站不发送 Referer。
    return activationHtml(c, renderResend(locale, tenant), 200, "same-origin");
  });

  app.post("/activate-account/resend", bodyLimit({ maxSize: 4096 }), async (c) => {
    if (c.req.header("origin") !== new URL(c.req.url).origin ||
        !c.req.header("content-type")?.startsWith("application/x-www-form-urlencoded")) return c.body(null, 400);
    const fields = await c.req.parseBody();
    const locale = requestMailLocale(c);
    const slug = typeof fields.tenant === "string" ? fields.tenant : "";
    if (!publicInvitations?.tenants.has(slug)) return activationHtml(c, renderMailUnavailable(locale));
    const email = normalizeEmailInput(fields.email);
    const ip = connectingIp(c);
    await backgroundEmailWork(c, async () => {
      if (!email ||
          !await publicInvitations.transport.allowRequest(email, ip)) return;
      const tenant = await tenantRepository.findBySlug(slug);
      if (tenant?.status !== "active") return;
      const user = await userRepository.findUserByEmail(tenant.id, email);
      if (!user) return;
      const delivery = await mailReplacementInvitation(userRepository, tenant.id, user,
        token => deliverInvitation(publicInvitations.transport, authDomain, slug, user, token, locale));
      if (delivery !== "ineligible") await recordAuditEventBestEffort({
        actorType: "anonymous", actorId: null, tenantId: tenant.id, eventType: "user.invitation.delivery",
        targetType: "user", targetId: user.id, payload: { delivery, source: "self" }
      });
    });
    return activationHtml(c, renderResend(locale, undefined, true));
  });

  app.get("/activate-account", (context) => {
    const query = new URL(context.req.url).searchParams;
    const token = query.get("token")?.trim() ?? "";
    const locale = resolveUiLocale(query.get("ui_locales") ?? query.get("lang"), context.req.header("accept-language"));
    return activationHtml(context, renderActivationForm({ token, locale, tenant: query.get("tenant") ?? "ck" }));
  });

  app.post("/activate-account", async (context) => {
    const contentType = context.req.header("content-type") ?? "";
    const browserForm = !contentType.includes("application/json");
    const fields = browserForm
      ? ((await context.req.parseBody()) as Record<string, unknown>)
      : ((await context.req.json().catch(() => ({}))) as Record<string, unknown>);
    // This is a presentation preference only; the activation contract and
    // invitation verification do not depend on it.
    const locale = resolveUiLocale(
      browserForm && typeof fields.ui_locales === "string" ? fields.ui_locales : undefined,
      context.req.header("accept-language")
    );
    const tenantHint = typeof fields.tenant === "string" ? fields.tenant : "ck";
    const invitationTokenFromBody = String(fields.invitation_token ?? "").trim();
    const invitationTokenFromQuery = new URL(context.req.url).searchParams.get("token")?.trim() ?? "";
    const invitationToken =
      invitationTokenFromBody.length > 0 ? invitationTokenFromBody : invitationTokenFromQuery;
    const password = String(fields.password ?? "");
    const invitedEmail = normalizeEmailInput(fields.email);

    if (invitationToken.length === 0) {
      return browserForm
        ? activationHtml(
            context,
            renderActivationForm({ tenant: tenantHint, token: "", locale, error: "missingToken" }),
            400
          )
        : context.json({ error: "invalid_request" }, 400);
    }

    if (invitedEmail === null) {
      return browserForm
        ? activationHtml(
            context,
            renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "missingEmail" }),
            400
          )
        : context.json({ error: "invalid_request" }, 400);
    }

    // 密码下限与注册一致（>=8）；表单模式先校验两次输入一致。
    if (browserForm && password !== String(fields.password_confirm ?? "")) {
      return activationHtml(
        context,
        renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "differentPasswords" }),
        400
      );
    }

    if (password.length < 8) {
      return browserForm
        ? activationHtml(
            context,
            renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "shortPassword" }),
            400
          )
        : context.json({ error: "invalid_request" }, 400);
    }

    const result = await activateUser({
      email: invitedEmail,
      userRepository,
      invitationToken,
      password
    });

    if (!result.ok) {
      await recordAuditEventBestEffort({
        actorType: "anonymous",
        actorId: null,
        tenantId: null,
        eventType: "user.activation.failed",
        targetType: "activation_invitation",
        targetId: null,
        payload: {
          reason: result.reason
        }
      });

      if (result.reason === "email_mismatch") {
        return browserForm
          ? activationHtml(
              context,
              renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "emailMismatch" }),
              403
            )
          : context.json({ error: result.reason }, 403);
      }

      if (result.reason === "invalid_invitation" || result.reason === "invitation_expired") {
        return browserForm
          ? activationHtml(
              context,
              renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "invalidInvitation" }),
              400
            )
          : context.json({ error: result.reason }, 400);
      }

      if (result.reason === "invitation_already_used" || result.reason === "user_already_initialized") {
        return browserForm
          ? activationHtml(
              context,
              renderActivationForm({ tenant: tenantHint,
                token: invitationToken,
                locale, error: "usedInvitation"
              }),
              409
            )
          : context.json({ error: result.reason }, 409);
      }

      return browserForm
        ? activationHtml(
            context,
            renderActivationForm({ tenant: tenantHint, token: invitationToken, locale, error: "disabled" }),
            403
          )
        : context.json({ error: result.reason }, 403);
    }

    await recordAuditEventBestEffort({
      actorType: "end_user",
      actorId: result.user.id,
      tenantId: result.user.tenantId,
      eventType: "user.activation.succeeded",
      targetType: "user",
      targetId: result.user.id,
      payload: null
    });

    if (browserForm) {
      // Activation has already succeeded. A temporary client-directory error
      // must not turn this completed action into a failed activation.
      const clients = await clientRepository.listByTenantId(result.user.tenantId).catch(() => []);
      const entry = activationAppEntry(clients, result.user.tenantId, locale);
      // A per-activation account check, never an authentication credential.
      // The fragment stays in the browser. No email or subject in the URL.
      const nonce = crypto.randomUUID();
      const digest = await sha256Base64Url(nonce + ":" + result.user.id);
      return activationHtml(context, renderActivationDone(locale, entry && entry + "#activated=" + nonce + "." + digest));
    }
    return context.json({
          user: {
            id: result.user.id,
            tenant_id: result.user.tenantId,
            email: result.user.email,
            username: result.user.username,
            display_name: result.user.displayName,
            status: result.user.status,
            email_verified: result.user.emailVerified
          }
        });
  });

  return app;
};
