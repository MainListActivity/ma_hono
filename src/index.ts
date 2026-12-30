import { createWorkspaceScopeReceiptRuntime, isWorkspaceScopeReceiptRequest, mountWorkspaceScopeReceiptRoutes, observeScheduledWorkspaceScopeReceiptSweep } from "./app/workspace-scope-receipts";
import { dispatchIdentitySchedule } from "./app/identity-schedule";
import { observeW5Readiness, type W5ReadinessTrace } from "./app/workspace-receipt-readiness-log";
import { issueScopeToken } from "./domain/tokens/token-service";
import { OwnerGrantDenied } from "./domain/tokens/owner-policy";
import { resolveIssuerContext } from "./domain/tenants/issuer-resolution";
import { readOwnerPolicy } from "./domain/tokens/owner-policy";
import { Hono } from "hono";
import { browserAuthorizationRedirect } from "./app/browser-authorization-redirect";
import { createApp } from "./app/app";
import { createMetadataResolver, type MetadataResolver } from "./domain/clients/client-id-metadata";
import { createSetupApp } from "./app/setup-app";
import { createRuntimeRepositories } from "./adapters/db/drizzle/runtime";
import { createD1OAuthIncidentStore } from "./adapters/db/drizzle/oauth-incident-store";
import { readRuntimeConfig } from "./config/env";
import { createIdentityMaterialExport, readExportRecipient } from "./domain/keys/identity-material-export";
import { isCurrentRecoveryAdmin, readRecoveryInventory } from "./adapters/db/drizzle/recovery-inventory";
import {
  loadContentReaderIssuancePolicy,
  loadPlatformConfig,
  loadTestUserDisableEmailPattern
} from "./config/platform-config";
import { createKvBrowserSessionRepository, pruneBrowserSessionEndings } from "./domain/authentication/browser-session-lifecycle";
import {
  browserSessionCookieName
} from "./domain/authentication/session-service";
import { sha256Base64Url } from "./lib/hash";
import { activeCloudAgentEnrollment } from "./domain/cloud-agent/session-verification";
import type { User } from "./domain/users/types";
import { receiveDelivery } from "./domain/transactional-email/delivery";
import { resolveMailOptions, unavailableMailSetupTenants } from "./app/mail-policy";
import { runMailSmoke } from "./domain/transactional-email/smoke";
import { drainMailAlerts, readMailAlertConfig } from "./domain/transactional-email/company-alert";
import { RequestTiming, wrapWithTiming } from "./lib/request-timing";
import { classifyLoginFlowTiming, observeLoginFlow } from "./lib/login-flow-timing";
import { cachedMetadataRead, invalidateCacheNamespace, wrapWithMetadataCache } from "./lib/metadata-cache";
import { createRequestMetricsRecorder, type RequestMetricsRecorder } from "./lib/request-metrics";
import { createD1AuthRateLimiter } from "./domain/security/auth-rate-limit";

type RuntimeEnv = Record<string, unknown>;

let requestMetricsRecorder: RequestMetricsRecorder | undefined;
let metadataResolver: MetadataResolver | undefined;
let metadataRoot: string | undefined;


const getCookieValue = (cookieHeader: string | null | undefined, name: string) => {
  if (cookieHeader === undefined || cookieHeader === null) {
    return null;
  }

  for (const part of cookieHeader.split(";")) {
    const [rawName, ...rawValueParts] = part.trim().split("=");

    if (rawName === name) {
      return rawValueParts.join("=");
    }
  }

  return null;
};

const runtime = {
  async fetch(
    request: Request, env: RuntimeEnv, executionContext: ExecutionContext,
    timing: RequestTiming, traceLogin: boolean, w5Trace?: W5ReadinessTrace
  ) {
    const runtimeConfig = readRuntimeConfig(env);
    requestMetricsRecorder ??= createRequestMetricsRecorder(runtimeConfig.db);
    const loadPlatform = () => loadPlatformConfig(runtimeConfig.db);
    const platformConfig = await timing.measure("cfg.platform", () =>
      cachedMetadataRead("platform-config", "singleton",
        traceLogin ? () => timing.measure("cfg.platform-d1", loadPlatform, "private") : loadPlatform,
        runtimeConfig.db)
    );

    if (platformConfig === null) {
      return createSetupApp(runtimeConfig.db).fetch(request);
    }

    const oidcHost = `o.${platformConfig.rootDomain}`;
    const authDomain = `auth.${platformConfig.rootDomain}`;
    const identityRecipient = readExportRecipient(env);
    const urlForDelivery = new URL(request.url);
    if (urlForDelivery.hostname === authDomain && urlForDelivery.pathname === "/api/webhooks/resend") {
      return receiveDelivery(request, env, runtimeConfig.db, executionContext);
    }
    const browserRedirect = browserAuthorizationRedirect(request, oidcHost, authDomain);
    if (browserRedirect) return browserRedirect;

    const rawRepositories = await createRuntimeRepositories(runtimeConfig);
    const repositories = Object.fromEntries(
      Object.entries(rawRepositories).map(([key, value]) => [
        key,
        typeof value === "object" && value !== null
          ? wrapWithTiming(value, `r.${key}`, timing)
          : value
      ])
    ) as typeof rawRepositories;
    // 公开非用户元数据缓存（护栏 3）：租户/客户端/认证策略元数据，30s TTL +
    // isolate 内写后即失效；用户/会话/授权码相关仓储一律不经过此层。
    const timedMetadataCache = <T extends object>(repo: T, ns: string, reads: readonly string[]): T => {
      const cached = wrapWithMetadataCache(repo, ns, reads, runtimeConfig.db);
      // Includes a coalesced cache miss started by a different request. Do not
      // interpret "no D1 call by this invocation" as "no wait for D1".
      return traceLogin ? wrapWithTiming(cached, `wait.${ns}`, timing, "private") : cached;
    };
    if (typeof repositories.tenantRepository === "object" && repositories.tenantRepository !== null) {
      repositories.tenantRepository = timedMetadataCache(
        repositories.tenantRepository,
        "tenant-meta",
        ["findById", "findBySlug", "findByCustomDomain", "list"]
      );
    }
    if (typeof repositories.clientRepository === "object" && repositories.clientRepository !== null) {
      repositories.clientRepository = timedMetadataCache(
        repositories.clientRepository,
        "client-meta",
        ["findByClientId", "findDbClientByTenantId", "listByTenantId"]
      );
    }
    if (
      typeof repositories.clientAuthMethodPolicyRepository === "object" &&
      repositories.clientAuthMethodPolicyRepository !== null
    ) {
      repositories.clientAuthMethodPolicyRepository = timedMetadataCache(
        repositories.clientAuthMethodPolicyRepository,
        "client-policy-meta",
        ["findByClientId"]
      );
    }
    const browserSessionRepository = wrapWithTiming(
      createKvBrowserSessionRepository(runtimeConfig.userSessionsKv, runtimeConfig.db, traceLogin ? timing : undefined),
      "kv.session",
      timing
    );

    const loadTotpEncryptionKey = async () => {
      let totpKeyObject = await timing.measure("r2.totp-key", () =>
        runtimeConfig.keyMaterialBucket.get("totp-encryption-key")
      );
      if (totpKeyObject === null) {
        const newKey = crypto.getRandomValues(new Uint8Array(32));
        await timing.measure("r2.totp-key-init", () =>
          runtimeConfig.keyMaterialBucket.put("totp-encryption-key", newKey.buffer)
        );
        totpKeyObject = await timing.measure("r2.totp-key-reget", () =>
          runtimeConfig.keyMaterialBucket.get("totp-encryption-key")
        );
      }
      return new Uint8Array(await totpKeyObject!.arrayBuffer());
    };

    const transactionalEmail = resolveMailOptions(env, runtimeConfig.db, platformConfig.rootDomain, executionContext);
    let receiptApp: Hono | undefined;
    if (isWorkspaceScopeReceiptRequest(urlForDelivery, oidcHost)) {
      const receiptRuntime = createWorkspaceScopeReceiptRuntime({
        env, platformRoot: platformConfig.rootDomain, identityDb: runtimeConfig.db,
        clients: rawRepositories.clientRepository, revocations: rawRepositories.accessTokenRevocationRepository,
      });
      receiptApp = new Hono();
      receiptApp.use("*", async (c, next) => {
        c.header("Cache-Control", "no-store");
        c.header("X-Content-Type-Options", "nosniff");
        c.header("Content-Security-Policy", "frame-ancestors 'none'");
        await next();
      });
      const resolveOne = (requestUrl: string) => resolveIssuerContext({
        requestUrl, oidcHost, tenantRepository: rawRepositories.tenantRepository,
      });
      mountWorkspaceScopeReceiptRoutes(receiptApp, {
        runtime: receiptRuntime, oidcHost, trace: w5Trace,
        async resolveTenant(url) {
          const issuer = await resolveOne(url);
          return issuer?.tenant.slug === "ck" ? issuer.tenant.id : null;
        },
        async issue(context, request, workspaceReceipt) {
          const issuerContext = await resolveOne(context.req.url);
          if (issuerContext === null || issuerContext.tenant.slug !== "ck") return null;
          return issueScopeToken({
            ownerPolicy: readOwnerPolicy(env), accessTokenClaimsRepository: rawRepositories.accessTokenClaimsRepository,
            clientRepository: rawRepositories.clientRepository, issuerContext, request, signer: repositories.signer,
            userRepository: rawRepositories.userRepository, workspaceReceipt,
          }).catch((error: unknown) => {
            if (error instanceof OwnerGrantDenied) return null;
            throw error;
          });
        },
        record(outcome, status) {
          // Fixed categories only: no bearer, address, browser proof, original
          // operation ID, or full error. Replay is not a new mint.
          console.info(JSON.stringify({ event: "workspace_scope_receipt_v1", outcome, status }));
          if (outcome === "minted" && receiptRuntime.sweep) {
            executionContext.waitUntil(receiptRuntime.sweep().catch(() => {
              console.warn(JSON.stringify({ event: "workspace_scope_receipt_cleanup", result: "unavailable" }));
            }));
          }
        },
      });
    }
    // Production deployment explicitly opts in. No default fetch in local workerd
    // because its network policy is not equivalent to Cloudflare edge egress.
    if (env.CIMD_PUBLIC_FETCH === "1" && metadataRoot !== platformConfig.rootDomain) {
      metadataRoot = platformConfig.rootDomain;
      metadataResolver = createMetadataResolver((url, signal) => fetch(url, {
        method: "GET", headers: { Accept: "application/json" },
        redirect: "manual", cache: "no-store", signal,
      }), metadataRoot);
    }
    const app = receiptApp ?? createApp({
      clientIdMetadataResolver: env.CIMD_PUBLIC_FETCH === "1" ? metadataResolver : undefined,
      // Discovery can direct new clients to DCR without revoking or changing
      // any existing CIMD clients' resolution, code or refresh behavior.
      advertiseClientIdMetadata: env.CIMD_ADVERTISE === "1",
      transactionalEmail,
      unavailableMailSetupTenants: transactionalEmail ? undefined : unavailableMailSetupTenants(env),
      testUserDisableEmailPattern: () =>
        cachedMetadataRead("test-user-disable-pattern", "singleton", () => loadTestUserDisableEmailPattern(runtimeConfig.db), runtimeConfig.db),
      adminBootstrapPasswordHash: platformConfig.adminBootstrapPasswordHash,
      adminWhitelist: platformConfig.adminWhitelist,
      adminRepository: repositories.adminRepository,
      authDomain,
      auditRepository: repositories.auditRepository,
      oauthIncidentStore: createD1OAuthIncidentStore(runtimeConfig.db, `https://company.${platformConfig.rootDomain}/api/mcp`),
      authorizationCodeRepository: repositories.authorizationCodeRepository,
      consentChallengeRepository: repositories.consentChallengeRepository,
      accessTokenClaimsRepository: repositories.accessTokenClaimsRepository,
      frameAncestors: typeof env.FRAME_ANCESTORS === "string" && env.FRAME_ANCESTORS.trim().length > 0
        ? env.FRAME_ANCESTORS.trim()
        : "'none'",
      ownerPolicy: readOwnerPolicy(env),
      noRefreshTokenClientIds: typeof env.NO_REFRESH_TOKEN_CLIENT_IDS === "string"
        ? env.NO_REFRESH_TOKEN_CLIENT_IDS.split(",").map((v) => v.trim()).filter((v) => v.length > 0)
        : [],
      authorizeSessionResolver: async (context) => {
        const sessionToken = getCookieValue(context.req.header("cookie"), browserSessionCookieName);

        if (sessionToken === null || sessionToken.length === 0) {
          return null;
        }

        const tokenHash = await sha256Base64Url(sessionToken);
        const session = await browserSessionRepository.findByTokenHash(tokenHash);

        if (session === null) {
          return null;
        }

        if (new Date(session.expiresAt).getTime() <= Date.now()) {
          return null;
        }
        // 合成 agent 会话可由管理端立即吊销：已吊销/不存在的登记会话不再被授权解析。
        let sessionUser: User | null = null;
        try {
          sessionUser = await repositories.userRepository.findUserById(
            session.tenantId,
            session.userId
          );
        } catch {
          sessionUser = null;
        }
        // 失败即拒（dot 复核 2026-12-11）：用户行缺失或读库异常（sessionUser === null）
        // 一律视为无会话——不得因依赖故障把票签给无法核实状态的身份。
        if (
          sessionUser === null ||
          sessionUser.status !== "active" ||
          (sessionUser.expiresAt != null && Date.parse(sessionUser.expiresAt) <= Date.now())
        ) {
          return null;
        }
        const browserSessionId = session.id ?? null;
        // 只有经单次免密登录网址登记过的合成 agent 会话才能进入受控授权码流程。
        const isCloudAgentSession = sessionUser.kind === "agent";
        if (isCloudAgentSession && (browserSessionId === null || !await activeCloudAgentEnrollment({
          repository: rawRepositories.cloudAgentRepository, user: sessionUser,
          tenantId: session.tenantId, userId: session.userId, sessionId: browserSessionId,
          now: new Date(), browser: session, cookieDigest: tokenHash
        }))) {
          return null;
        }

        return {
          tenantId: session.tenantId,
          userId: session.userId,
          ...(isCloudAgentSession ? { browserSessionId, cloudAgent: true } : {})
        };
      },
      clientAuthMethodPolicyRepository: repositories.clientAuthMethodPolicyRepository,
      remoteGrantRepository: repositories.remoteGrantRepository,
      clientRepository: repositories.clientRepository,
      keyMaterialBucket: runtimeConfig.keyMaterialBucket,
      keyRepository: repositories.keyRepository,
      keyRotation: repositories.keyRotation,
      isCurrentRecoveryAdmin: (id) => isCurrentRecoveryAdmin(runtimeConfig.db, id),
      identityMaterialExport: identityRecipient === null ? undefined : createIdentityMaterialExport({
        inventory: () => readRecoveryInventory(runtimeConfig.db),
        bucket: runtimeConfig.keyMaterialBucket,
        recipient: identityRecipient
      }),
      loginChallengeLookupRepository: repositories.authenticationLoginChallengeRepository,
      loginChallengeRepository: repositories.loginChallengeRepository,
      managementApiToken: platformConfig.managementApiToken,
      // The protected-resource identifier is the actual MCP endpoint, not the
      // OIDC audience used to validate its bearer token.  Codex and other MCP
      // clients require the metadata resource to match the URL they connect to.
      mcpResource: `https://l.${platformConfig.rootDomain}/api/ops/mcp`,
      // company 租户挂独立 MCP 资源，精确支持三场景 scope 并兼容旧 company.work；
      // 新注册的省略 scope 使用全部公司场景；旧客户端已存 allowedScopes 不变。
      mcpResourcesByTenant: {
        company: {
          resource: `https://company.${platformConfig.rootDomain}/api/mcp`,
          scopes: ["company.work", "company.self_upgrade", "product.iterate", "product.ops"]
        }
      },
      contentReaderPolicy: () =>
        timing.measure("cfg.content-policy", () =>
          loadContentReaderIssuancePolicy(runtimeConfig.db)
        ),
      oidcHost,
      browserSessionRepository,
      registrationAccessTokenRepository: repositories.registrationAccessTokenRepository,
      accessTokenRevocationRepository: repositories.accessTokenRevocationRepository,
      cloudAgentRepository: repositories.cloudAgentRepository,
      accessTokenIssuanceRepository: repositories.accessTokenIssuanceRepository,
      cloudAgentLoginOrigins: (() => {
        const configured = typeof env.CLOUD_AGENT_LOGIN_ORIGINS === "string"
          ? env.CLOUD_AGENT_LOGIN_ORIGINS.split(",").map((v) => v.trim()).filter((v) => v.length > 0)
          : [];
        return configured.length > 0
          ? configured
          : [
              `https://${authDomain}`,
              `https://${oidcHost}`,
              `https://l.${platformConfig.rootDomain}`,
              `https://company.${platformConfig.rootDomain}`
            ];
      })(),
      refreshTokenRepository: repositories.refreshTokenRepository,
      signer: repositories.signer,
      tenantRepository: repositories.tenantRepository,
      totpRepository: repositories.totpRepository,
      mfaPasskeyChallengeRepository: repositories.mfaPasskeyChallengeRepository,
      passkeyRepository: repositories.passkeyRepository,
      totpEncryptionKey: loadTotpEncryptionKey,
      userRepository: repositories.userRepository,
      requestMetrics: requestMetricsRecorder,
      authRateLimiter: createD1AuthRateLimiter(runtimeConfig.db, platformConfig.managementApiToken)
    });

    // o.{domain} receives OIDC protocol traffic without any prefix.
    // auth.{domain}/api/* receives all API traffic; the Cloudflare route
    // delivers the full path so we strip the /api prefix here.
    const requestHost = new URL(request.url).hostname;
    const customDomainTenant =
      requestHost === oidcHost || requestHost === authDomain
        ? null
        : await repositories.tenantRepository.findByCustomDomain(requestHost);
    const root = receiptApp ?? (
      requestHost === oidcHost || customDomainTenant?.status === "active"
        ? app
        : new Hono().route("/api", app));

    try {
      const response = await root.fetch(request, env, executionContext);
      // 分段明细暴露内部结构（D1/R2/KV 分段名），默认不输出；
      // 仅在显式诊断开关 SERVER_TIMING_DETAIL=1（wrangler dev / 排障）时出现。
      const timingDetailEnabled =
        (env as Record<string, unknown>).SERVER_TIMING_DETAIL === "1";
      const timingHeader = timing.headerValue();
      if (timingDetailEnabled && timingHeader.length > 0) {
        response.headers.append("Server-Timing", timingHeader);
      }
      return response;
    } finally {
      await repositories.close();
    }
  }
,
  async scheduled(event: unknown, env: RuntimeEnv, _ctx: unknown) {
    return dispatchIdentitySchedule(event, {
      emailDrill: async () => { await runMailSmoke(env); },
      workspaceReceipts: scheduledTime => observeScheduledWorkspaceScopeReceiptSweep(env, scheduledTime),
      async daily(beforeUserPurge) {
        const runtimeConfig = readRuntimeConfig(env);
        await runtimeConfig.db.prepare("DELETE FROM request_metrics_minute WHERE minute_ts < ?")
          .bind(Date.now() - 7 * 24 * 3600 * 1000)
          .run();
        try { await pruneBrowserSessionEndings(runtimeConfig.db); }
        catch { console.warn("Browser session ending maintenance delayed"); }
        await drainMailAlerts(runtimeConfig.db, readMailAlertConfig(env));
        await beforeUserPurge();
        const repositories = await createRuntimeRepositories(runtimeConfig);
        const { purgeExpiredTestUsers } = await import("./domain/users/expired-user-purge");
        await purgeExpiredTestUsers({
          auditRepository: repositories.auditRepository,
          purger: repositories.expiredUserPurger
        });
        // 稳态下空转，只为极端情况（如签名密钥材料丢失）兜底。
        const { ensureTenantSigningKeys } = await import("./adapters/db/drizzle/runtime");
        await ensureTenantSigningKeys({
          signer: repositories.signer,
          tenantRepository: repositories.tenantRepository
        });
      },
    });
  }
};

let firstFetchInIsolate = true;

export default {
  ...runtime,
  async fetch(request: Request, env: RuntimeEnv, executionContext: ExecutionContext) {
    // Mark the first actual fetch even if it is not a measured route. This is
    // not a timer for isolate boot, which happens before this entry point.
    const firstFetch = firstFetchInIsolate;
    firstFetchInIsolate = false;
    const route = request.method === "GET"
      ? classifyLoginFlowTiming(request.method, new URL(request.url).pathname)
      : null;
    const timing = new RequestTiming();
    const w5Trace = observeW5Readiness(request, env.WORKSPACE_SCOPE_RECEIPT_MODE);
    const respond = () => runtime.fetch(request, env, executionContext, timing, route !== null, w5Trace);
    const result = route === null ? respond() : observeLoginFlow(route, firstFetch, timing, respond);
    if (w5Trace === undefined) return result;
    try {
      return await result;
    } catch (error) {
      w5Trace.finish("worker_failed_before_result");
      throw error;
    } finally {
      w5Trace.finish("worker_returned_without_result");
    }
  }
};
