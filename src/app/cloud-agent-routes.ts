import { Hono } from "hono";
import { z } from "zod";
import {
  auditActorFromAuthorization
} from "../domain/admin-auth/service";
import type { AdminAuthorization, ServicePrincipalScope } from "../domain/admin-auth/types";
import type { AuditEvent } from "../domain/audit/types";
import type { AccessTokenIssuanceRepository, CloudAgentRepository } from "../domain/cloud-agent/repository";
import {
  CLOUD_AGENT_BROWSER_SESSION_LIFETIME_MS,
  CLOUD_AGENT_LOGIN_LINK_TTL_SECONDS,
  consumeCloudAgentLoginLink,
  isValidCloudAgentIdentityKey,
  issueCloudAgentLoginLink,
  provisionCloudAgentIdentity,
  resolveCloudAgentLoginLink,
  revokeCloudAgentSession,
  revokeCloudAgentSubjectSessions
} from "../domain/cloud-agent/service";
import type { CloudAgentSessionRecord } from "../domain/cloud-agent/types";
import {
  browserSessionCookieName,
  buildBrowserSessionCookie,
  createBrowserSession
} from "../domain/authentication/session-service";
import { getCookie } from "hono/cookie";
import { BrowserSessionUnavailable, type BrowserSessionRepository } from "../domain/authentication/repository";
import type { TenantRepository } from "../domain/tenants/repository";
import type { AccessTokenRevocationRepository } from "../domain/tokens/access-token-revocation-repository";
import type { RefreshTokenRepository } from "../domain/tokens/refresh-token-repository";
import type { UserRepository } from "../domain/users/repository";
import type { User } from "../domain/users/types";
import { encodeBase64Url } from "../lib/base64url";

type AdminGateResult =
  | { ok: true; auth: AdminAuthorization }
  | { ok: false; status: 401 | 403; error: "unauthorized" | "forbidden" };

export interface CloudAgentRouteDeps {
  requireAdminScope(
    header: string | undefined,
    scope: ServicePrincipalScope | readonly ServicePrincipalScope[]
  ): Promise<AdminGateResult>;
  audit(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void>;
  tenantRepository: TenantRepository;
  userRepository: UserRepository;
  browserSessionRepository: BrowserSessionRepository;
  refreshTokenRepository: RefreshTokenRepository;
  accessTokenRevocationRepository: Pick<AccessTokenRevocationRepository, "revoke">;
  cloudAgentRepository: CloudAgentRepository;
  accessTokenIssuanceRepository: AccessTokenIssuanceRepository;
  authDomain: string;
  oidcHost: string;
  allowedLoginOrigins?: readonly string[];
  now?: () => Date;
}

const identityBodySchema = z.strictObject({
  identity_key: z.string().trim().min(2).max(128),
  display_name: z.string().trim().min(1).max(200).optional()
});

const loginLinkBodySchema = z.strictObject({
  destination: z.string().trim().min(1).max(2048)
});

const CSRF_COOKIE = "agent_login_csrf";

const userWire = (user: User, identityKey: string | null) => ({
  id: user.id,
  user_id: user.id,
  tenant_id: user.tenantId,
  identity_key: identityKey,
  email: user.email,
  display_name: user.displayName,
  status: user.status,
  kind: user.kind ?? "human",
  email_verified: user.emailVerified,
  created_at: user.createdAt
});

const destinationOrigin = (destination: string): string => {
  try {
    return new URL(destination).origin;
  } catch {
    return "";
  }
};

/** 脱敏会话视图：不返回 token/token hash/邮箱等敏感值。 */
const sessionWire = (session: CloudAgentSessionRecord) => ({
  session_id: session.id,
  tenant_id: session.tenantId,
  user_id: session.userId,
  status: session.revokedAt === null ? "active" : "revoked",
  created_at: session.createdAt,
  expires_at: session.expiresAt,
  destination_origin: destinationOrigin(session.destination),
  ...(session.revokedAt === null ? {} : { revoked_at: session.revokedAt })
});

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const cookieHeaderValue = (cookieHeader: string | undefined, name: string): string | null => {
  if (cookieHeader === undefined) return null;
  for (const part of cookieHeader.split(";")) {
    const [rawName, ...rawValue] = part.trim().split("=");
    if (rawName === name) return rawValue.join("=");
  }
  return null;
};

const secureFlagFor = (requestUrl: string): string =>
  new URL(requestUrl).protocol === "https:" ? "; Secure" : "";

export const createCloudAgentRoutes = (deps: CloudAgentRouteDeps): Hono => {
  const routes = new Hono();
  const now = () => (deps.now ? deps.now() : new Date());
  const allowedOrigins = deps.allowedLoginOrigins ?? [
    `https://${deps.authDomain}`,
    `https://${deps.oidcHost}`
  ];

  routes.use("/admin/tenants/:tenantId/agent-identities/*", async (context, next) => {
    context.header("Cache-Control", "no-store");
    await next();
  });

  // ── 幂等创建或复用独立无密码合成 Agent 用户 ──────────────────────────────
  routes.post("/admin/tenants/:tenantId/agent-identities", async (context) => {
    const gate = await deps.requireAdminScope(context.req.header("authorization"), [
      "user.provision",
      "user.write"
    ]);
    if (!gate.ok) {
      return context.json({ error: gate.error }, gate.status);
    }
    const tenantId = context.req.param("tenantId");
    const parsed = identityBodySchema.safeParse(await context.req.json().catch(() => null));
    if (!parsed.success || !isValidCloudAgentIdentityKey(parsed.data.identity_key)) {
      return context.json({ error: "invalid_request" }, 400);
    }
    const tenant = await deps.tenantRepository.findById(tenantId);
    if (tenant === null) {
      return context.json({ error: "tenant_not_found" }, 404);
    }

    const actor = auditActorFromAuthorization(gate.auth);
    const createdByPrincipal = gate.auth.kind === "service_principal" ? gate.auth.principal.id : null;
    const result = await provisionCloudAgentIdentity({
      cloudAgentRepository: deps.cloudAgentRepository,
      userRepository: deps.userRepository,
      tenantId,
      identityKey: parsed.data.identity_key,
      displayName: parsed.data.display_name,
      createdByPrincipal,
      now: now()
    });
    if (result.kind === "conflict") {
      return context.json({ error: "conflict" }, 409);
    }
    if (result.kind === "created") {
      await deps.audit({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "cloud_agent.provisioned",
        targetType: "user",
        targetId: result.user.id,
        payload: { user_id: result.user.id, identity_key: parsed.data.identity_key, kind: "agent" }
      });
    }
    context.header("Cache-Control", "no-store");
    return context.json(
      {
        user: userWire(result.user, result.binding.identityKey),
        identity_key: result.binding.identityKey,
        reused: result.kind === "reused"
      },
      result.kind === "created" ? 201 : 200
    );
  });

  routes.get("/admin/tenants/:tenantId/agent-identities/:identityKey", async (context) => {
    const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.read");
    if (!gate.ok) {
      return context.json({ error: gate.error }, gate.status);
    }
    const tenantId = context.req.param("tenantId");
    const identityKey = context.req.param("identityKey");
    const tenant = await deps.tenantRepository.findById(tenantId);
    if (tenant === null) return context.json({ error: "tenant_not_found" }, 404);
    const binding = await deps.cloudAgentRepository.findBinding(tenantId, identityKey);
    if (binding === null) return context.json({ error: "not_found" }, 404);
    const user = await deps.userRepository.findUserById(tenantId, binding.userId);
    if (user === null || user.kind !== "agent") return context.json({ error: "not_found" }, 404);
    return context.json({ user: userWire(user, binding.identityKey), identity_key: binding.identityKey });
  });

  // ── 签发 10 分钟单次免密登录网址（仅签发响应交付随机码，只存哈希） ────────
  routes.post(
    "/admin/tenants/:tenantId/agent-identities/:identityKey/login-links",
    async (context) => {
      const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.write");
      if (!gate.ok) {
        return context.json({ error: gate.error }, gate.status);
      }
      const tenantId = context.req.param("tenantId");
      const identityKey = context.req.param("identityKey");
      const parsed = loginLinkBodySchema.safeParse(await context.req.json().catch(() => null));
      if (!parsed.success) {
        return context.json({ error: "invalid_request" }, 400);
      }
      const tenant = await deps.tenantRepository.findById(tenantId);
      if (tenant === null) return context.json({ error: "tenant_not_found" }, 404);
      const actor = auditActorFromAuthorization(gate.auth);
      const issued = await issueCloudAgentLoginLink({
        allowedOrigins,
        cloudAgentRepository: deps.cloudAgentRepository,
        userRepository: deps.userRepository,
        tenantId,
        identityKey,
        destination: parsed.data.destination,
        issuerType: actor.actorType,
        issuerId: actor.actorId,
        now: now()
      });
      if (issued.kind === "not_found") return context.json({ error: "not_found" }, 404);
      if (issued.kind === "destination_not_allowed") {
        return context.json({ error: "destination_not_allowed" }, 400);
      }
      if (issued.kind === "user_unavailable") {
        return context.json({ error: "user_unavailable" }, 409);
      }
      const loginUrl = `https://${deps.authDomain}/api/agent-login?code=${encodeURIComponent(issued.code)}`;
      await deps.audit({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "cloud_agent.login_link.issued",
        targetType: "user",
        targetId: issued.grant.userId,
        payload: {
          grant_id: issued.grant.id,
          user_id: issued.grant.userId,
          identity_key: identityKey,
          destination: issued.grant.destination,
          expires_at: issued.grant.expiresAt
        }
      });
      context.header("Cache-Control", "no-store");
      return context.json(
        {
          grant_id: issued.grant.id,
          user_id: issued.grant.userId,
          login_url: loginUrl,
          expires_at: issued.grant.expiresAt,
          expires_in: CLOUD_AGENT_LOGIN_LINK_TTL_SECONDS
        },
        201
      );
    }
  );

  // ── 浏览器打开登录网址：GET 仅渲染确认页（不消费，防预览误触） ────────────
  routes.get("/agent-login", async (context) => {
    context.header("Cache-Control", "no-store");
    // same-origin 而非 no-referrer：后者会让浏览器在提交确认表单时发送 Origin: null，
    // 使下面的 Origin 校验拒绝合法提交。跨源请求（含 303 到目的地）仍不带 Referer。
    context.header("Referrer-Policy", "same-origin");
    context.header("X-Content-Type-Options", "nosniff");

    const code = context.req.query("code") ?? "";
    const resolved = await resolveCloudAgentLoginLink({
      cloudAgentRepository: deps.cloudAgentRepository,
      code,
      now: now()
    });
    if (resolved.kind !== "ok") {
      return context.json({ error: "invalid_login_link" }, 400);
    }
    // Chromium 对表单提交后的整条 302/303 重定向链执行 form-action：只写 'self'
    // 会让跨源跳转到已批准目的地（如 company./l./o. 域）被浏览器拦截。这里显式
    // 放行签发白名单中的全部 https 源（目的地签发时已校验必须命中白名单），
    // 以覆盖目的地应用内部的后续跳转；不写 https: 泛放行，也不放宽其它指令。
    const destinationOrigin = new URL(resolved.grant.destination).origin;
    const approvedFormActionOrigins = allowedOrigins
      .map((origin: string) => {
        try {
          const url = new URL(origin);
          return url.protocol === "https:" ? url.origin : null;
        } catch {
          return null;
        }
      })
      .filter((origin: string | null): origin is string => origin !== null);
    const formAction = [
      ...new Set(["'self'", destinationOrigin, ...approvedFormActionOrigins])
    ].join(" ");
    context.header(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'unsafe-inline'; form-action ${formAction}; frame-ancestors 'none'`
    );
    const tenant = await deps.tenantRepository.findById(resolved.grant.tenantId);
    const csrfBytes = new Uint8Array(32);
    crypto.getRandomValues(csrfBytes);
    const csrf = encodeBase64Url(csrfBytes);
    const secure = secureFlagFor(context.req.url);
    context.header(
      "Set-Cookie",
      `${CSRF_COOKIE}=${csrf}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${CLOUD_AGENT_LOGIN_LINK_TTL_SECONDS}${secure}`
    );
    const pathname = new URL(context.req.url).pathname;
    const action = `${pathname}/consume`;
    context.header("Content-Type", "text/html; charset=utf-8");
    return context.html(`<!doctype html>
<html lang="zh">
<head><meta charset="utf-8"><meta name="referrer" content="same-origin"><title>Continue sign in</title>
<style>body{font-family:system-ui,sans-serif;margin:3rem auto;max-width:28rem;padding:0 1rem}button{padding:.6rem 1.2rem;font-size:1rem}</style></head>
<body>
<h1>Cloud Agent sign in</h1>
<p>Tenant: ${escapeHtml(tenant?.displayName ?? resolved.grant.tenantId)}</p>
<p>Click continue to establish a browser session for this synthetic agent.</p>
<form method="post" action="${escapeHtml(action)}">
<input type="hidden" name="code" value="${escapeHtml(code)}">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<button type="submit">Continue</button>
</form>
</body></html>`);
  });

  // ── 浏览器确认消费：原子单次消费并建立 auth 域浏览器会话 ─────────────────
  routes.post("/agent-login/consume", async (context) => {
    context.header("Cache-Control", "no-store");
    context.header("Referrer-Policy", "no-referrer");

    const expectedOrigin = new URL(context.req.url).origin;
    const origin = context.req.header("origin");
    if (origin !== undefined && origin !== expectedOrigin) {
      return context.json({ error: "invalid_request" }, 400);
    }
    if (context.req.header("sec-fetch-site") === "cross-site") {
      return context.json({ error: "invalid_request" }, 400);
    }

    let formData: FormData;
    try {
      formData = await context.req.formData();
    } catch {
      return context.json({ error: "invalid_request" }, 400);
    }
    const code = String(formData.get("code") ?? "");
    const csrf = String(formData.get("csrf") ?? "");
    const tenantHint = String(formData.get("tenant") ?? "");
    const cookieCsrf = cookieHeaderValue(context.req.header("cookie"), CSRF_COOKIE);
    if (csrf.length === 0 || cookieCsrf === null || csrf !== cookieCsrf) {
      await deps.audit({
        actorType: "anonymous",
        actorId: null,
        tenantId: null,
        eventType: "cloud_agent.login_link.failed",
        targetType: null,
        targetId: null,
        payload: { reason: "csrf" }
      });
      return context.json({ error: "invalid_csrf" }, 400);
    }

    const consumed = await consumeCloudAgentLoginLink({
      cloudAgentRepository: deps.cloudAgentRepository,
      userRepository: deps.userRepository,
      code,
      now: now(),
      ...(tenantHint.length > 0 ? { tenantId: tenantHint } : {})
    });
    if (consumed.kind !== "consumed") {
      await deps.audit({
        actorType: "anonymous",
        actorId: null,
        tenantId: null,
        eventType: "cloud_agent.login_link.failed",
        targetType: null,
        targetId: null,
        payload: { reason: consumed.kind }
      });
      return context.json({ error: "invalid_login_link" }, 400);
    }

    const { grant, user } = consumed;
    let created: Awaited<ReturnType<typeof createBrowserSession>>;
    try {
      created = await createBrowserSession({
        sessionRepository: deps.browserSessionRepository,
        currentSessionToken: getCookie(context, browserSessionCookieName),
        tenantId: grant.tenantId,
        userId: user.id,
        lifetimeMs: CLOUD_AGENT_BROWSER_SESSION_LIFETIME_MS,
        now: now()
      });
    } catch (error) {
      if (!(error instanceof BrowserSessionUnavailable)) throw error;
      context.header("Retry-After", "3");
      return context.json({ error: "temporarily_unavailable" }, 503);
    }
    const { session, sessionToken } = created;
    try {
      await deps.cloudAgentRepository.createSession({
        id: session.id,
        tenantId: grant.tenantId,
        userId: user.id,
        sessionTokenHash: session.tokenHash,
        destination: grant.destination,
        createdAt: session.createdAt,
        expiresAt: session.expiresAt,
        revokedAt: null,
        revokedBy: null,
        revokedReason: null
      });
    } catch {
      // 注册失败或结果不确定时不交付会话；若写入已经生效则作废该记录，并结束缓存会话。
      // 登录授权码已单次消费，不恢复、不重放。仅返回通用错误，不暴露任何凭据。
      await Promise.allSettled([
        deps.cloudAgentRepository.revokeSession(grant.tenantId, session.id, now().toISOString(), user.id, "registration_failed"),
        deps.browserSessionRepository.endCurrent(session.tokenHash, grant.tenantId, "logout")
      ]);
      context.header("Retry-After", "3");
      return context.json({ error: "temporarily_unavailable" }, 503);
    }

    await deps.audit({
      actorType: "cloud_agent",
      actorId: user.id,
      tenantId: grant.tenantId,
      eventType: "cloud_agent.login_link.consumed",
      targetType: "user",
      targetId: user.id,
      payload: { grant_id: grant.id, user_id: user.id, session_id: session.id }
    });

    const secure = new URL(context.req.url).protocol === "https:" ? "; Secure" : "";
    context.header(
      "Set-Cookie",
      buildBrowserSessionCookie({
        expiresAt: session.expiresAt,
        secure: new URL(context.req.url).protocol === "https:",
        sessionToken
      }),
      { append: true }
    );
    context.header(
      "Set-Cookie",
      `${CSRF_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure}`,
      { append: true }
    );
    return context.redirect(grant.destination, 303);
  });

  // ── 管理端：按用户或会话查询脱敏活跃会话 ────────────────────────────────
  routes.get("/admin/tenants/:tenantId/sessions", async (context) => {
    const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.read");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const tenantId = context.req.param("tenantId");
    const tenant = await deps.tenantRepository.findById(tenantId);
    if (tenant === null) return context.json({ error: "tenant_not_found" }, 404);

    const identityKey = context.req.query("identity_key")?.trim();
    const userId = context.req.query("user_id")?.trim();
    let targetUserId = userId && userId.length > 0 ? userId : null;
    if (identityKey !== undefined && identityKey.length > 0) {
      const binding = await deps.cloudAgentRepository.findBinding(tenantId, identityKey);
      if (binding === null) return context.json({ error: "not_found" }, 404);
      if (targetUserId !== null && targetUserId !== binding.userId) {
        return context.json({ error: "not_found" }, 404);
      }
      targetUserId = binding.userId;
    }
    const nowIso = now().toISOString();
    const sessions = targetUserId !== null
      ? await deps.cloudAgentRepository.listActiveSessionsByUser(tenantId, targetUserId, nowIso)
      : await deps.cloudAgentRepository.listActiveSessionsByTenant(tenantId, nowIso);
    return context.json({ sessions: sessions.slice(0, 200).map(sessionWire) });
  });

  routes.get("/admin/tenants/:tenantId/sessions/:sessionId", async (context) => {
    const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.read");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const tenantId = context.req.param("tenantId");
    const session = await deps.cloudAgentRepository.findSession(tenantId, context.req.param("sessionId"));
    if (session === null) return context.json({ error: "session_not_found" }, 404);
    return context.json({ session: sessionWire(session) });
  });

  // ── 管理端：立即吊销单个会话（仅该会话的刷新与访问凭据失效） ───────────────
  routes.post("/admin/tenants/:tenantId/sessions/:sessionId/revoke", async (context) => {
    const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.write");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    const tenantId = context.req.param("tenantId");
    if ((await deps.tenantRepository.findById(tenantId)) === null) {
      return context.json({ error: "tenant_not_found" }, 404);
    }
    const actor = auditActorFromAuthorization(gate.auth);
    const result = await revokeCloudAgentSession({
      accessTokenIssuanceRepository: deps.accessTokenIssuanceRepository,
      accessTokenRevocationRepository: deps.accessTokenRevocationRepository,
      actorId: actor.actorId,
      browserSessionRepository: deps.browserSessionRepository,
      cloudAgentRepository: deps.cloudAgentRepository,
      refreshTokenRepository: deps.refreshTokenRepository,
      sessionId: context.req.param("sessionId"),
      tenantId,
      now: now()
    });
    if (result.kind === "not_found") {
      return context.json({ error: "session_not_found" }, 404);
    }
    await deps.audit({
      actorType: actor.actorType,
      actorId: actor.actorId,
      tenantId,
      eventType: "cloud_agent.session.revoked",
      targetType: "session",
      targetId: result.session.id,
      payload: {
        session_id: result.session.id,
        user_id: result.session.userId,
        refresh_tokens_revoked: result.refreshTokensRevoked,
        access_tokens_revoked: result.accessTokensRevoked,
        login_grants_invalidated: result.loginGrantsInvalidated
      }
    });
    return context.json({
      revoked: true,
      session_id: result.session.id,
      refresh_tokens_revoked: result.refreshTokensRevoked,
      access_tokens_revoked: result.accessTokensRevoked,
      login_grants_invalidated: result.loginGrantsInvalidated
    });
  });

  // ── 管理端：吊销合成主体（其全部会话立即失效） ───────────────────────────
  routes.post(
    "/admin/tenants/:tenantId/agent-identities/:identityKey/sessions/revoke-all",
    async (context) => {
      const gate = await deps.requireAdminScope(context.req.header("authorization"), "user.write");
      if (!gate.ok) return context.json({ error: gate.error }, gate.status);
      const tenantId = context.req.param("tenantId");
      if ((await deps.tenantRepository.findById(tenantId)) === null) {
        return context.json({ error: "tenant_not_found" }, 404);
      }
      const identityKey = context.req.param("identityKey");
      const actor = auditActorFromAuthorization(gate.auth);
      const result = await revokeCloudAgentSubjectSessions({
        accessTokenIssuanceRepository: deps.accessTokenIssuanceRepository,
        accessTokenRevocationRepository: deps.accessTokenRevocationRepository,
        actorId: actor.actorId,
        browserSessionRepository: deps.browserSessionRepository,
        cloudAgentRepository: deps.cloudAgentRepository,
        identityKey,
        refreshTokenRepository: deps.refreshTokenRepository,
        tenantId,
        now: now()
      });
      if (result.kind === "not_found") {
        return context.json({ error: "not_found" }, 404);
      }
      await deps.audit({
        actorType: actor.actorType,
        actorId: actor.actorId,
        tenantId,
        eventType: "cloud_agent.subject.revoked",
        targetType: "user",
        targetId: result.userId,
        payload: {
          user_id: result.userId,
          identity_key: identityKey,
          sessions_revoked: result.sessionsRevoked,
          refresh_tokens_revoked: result.refreshTokensRevoked,
          access_tokens_revoked: result.accessTokensRevoked,
          login_grants_invalidated: result.loginGrantsInvalidated
        }
      });
      return context.json({
        revoked: true,
        user_id: result.userId,
        sessions_revoked: result.sessionsRevoked,
        refresh_tokens_revoked: result.refreshTokensRevoked,
        access_tokens_revoked: result.accessTokensRevoked,
        login_grants_invalidated: result.loginGrantsInvalidated
      });
    }
  );

  return routes;
};
