import type { Context, Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import {
  confirmSignedInEmailVerification, consumeAccountEmailAction, issueAccountEmailAction,
  issueSignedInEmailVerification, type PilotRecipient
} from "../domain/messaging/account-email";
import type { createTransactionalMailTransport } from "../domain/transactional-email/transport";
import { activateUser } from "../domain/users/activate-user";
import type { UserRepository } from "../domain/users/repository";
import { sha256Base64Url } from "../lib/hash";
import { warnAuthAvailability } from "../lib/auth-availability";

type Kind = "verify" | "reset" | "invite";
type MailTransport = NonNullable<ReturnType<typeof createTransactionalMailTransport>>;
type TenantTarget = { id: string; slug: string };
type Delivery =
  | { mode: "live"; tenants: ReadonlySet<string>; db: D1Database; transport: MailTransport }
  | { mode: "verify_only"; tenants: ReadonlySet<string>; db: D1Database; transport: MailTransport; recipient?: PilotRecipient }
  | { mode: "qa"; db: D1Database; transport: MailTransport; recipient: PilotRecipient };
export type TransactionalEmailOptions = Delivery | { mode: "off"; db: D1Database };
type ResolveSession = (c: Context) => { tenantId: string; userId: string } | null
  | Promise<{ tenantId: string; userId: string } | null>;

const isEmail = (email: string) => email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email);
export const normalizeEmailInput = (value: unknown) => typeof value === "string" && isEmail(value.trim().toLowerCase())
  ? value.trim().toLowerCase() : null;
export const connectingIp = (context: Context) => context.req.header("cf-connecting-ip") ?? "unknown";

export function emailActionUrl(authDomain: string, slug: string, kind: Kind, token: string, userId?: string): string {
  const url = new URL(`/api/t/${encodeURIComponent(slug)}/email/action/${kind}`, `https://${authDomain}`);
  const fragment = new URLSearchParams({ token });
  if (userId !== undefined) fragment.set("user", userId);
  url.hash = fragment.toString();
  return url.toString();
}

function sendAccountEmail(options: Delivery, authDomain: string, tenant: TenantTarget, action: { email: string; token: string }, purpose: "verify" | "reset") {
  return sha256Base64Url(action.token).then(requestId => options.transport.send({
    to: action.email, kind: purpose, url: emailActionUrl(authDomain, tenant.slug, purpose, action.token),
    requestId
  }));
}

export async function deliverAccountEmail(options: Exclude<Delivery, { mode: "verify_only" }>, authDomain: string, tenant: TenantTarget, email: string, purpose: "verify" | "reset", pendingOnly = false): Promise<void> {
  if (options.mode === "qa" && tenant.slug !== "ck") return;
  if (options.mode === "live" && !options.tenants.has(tenant.slug)) return;
  const action = await issueAccountEmailAction(options.db, {
    tenantId: tenant.id, email, purpose, pendingOnly, pilot: options.mode === "qa" ? options.recipient : undefined
  });
  if (action === null) return;
  await sendAccountEmail(options, authDomain, tenant, action, purpose);
}

/** Keep existence-dependent work out of the public request/response path in the Worker. */
export async function backgroundEmailWork(c: Context, work: () => Promise<void>) {
  const settled = () => work().catch(() => { /* never expose or log provider/DB errors or PII */ });
  let execution: ExecutionContext | undefined;
  try { execution = c.executionCtx; } catch { /* isolated app tests have no Worker context */ }
  if (execution) execution.waitUntil(settled());
  else await settled();
}

const allowedKind = (v: string): v is Kind => v === "verify" || v === "reset" || v === "invite";
const passwordBounds = (v: unknown): v is string =>
  typeof v === "string" && v.length >= 8 && v.length <= 128;
const tokenShape = (v: unknown): v is string =>
  typeof v === "string" && /^[A-Za-z0-9_-]{32,64}$/u.test(v);

function actionPage(c: Context, kind: Kind) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  const isVerification = kind === "verify";
  const title = isVerification ? "验证邮箱并设置密码" : kind === "reset" ? "重新设置密码" : "接受邀请";
  const success = isVerification ? "邮箱已验证。请返回应用退出并重新登录，再继续操作。"
    : "操作完成。请返回应用重新登录。";
  const emailField = kind === "invite"
    ? '<label>被邀请的邮箱 <input name="email" type="email" autocomplete="email" required></label><br>'
    : "";
  c.header("Cache-Control", "no-store, private");
  c.header("Referrer-Policy", "no-referrer");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  c.header("X-Robots-Tag", "noindex, nofollow");
  c.header("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`);
  // Token is in the fragment, never included in navigation or server/access logs.
  // Opening the page (including by a mailbox scanner) does not consume it.
  return c.html(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${title}</title></head><body>
  <h1>${title}</h1><form>${emailField}<label>密码 <input name="password" type="password" autocomplete="new-password" minlength="8" maxlength="128" required></label><br><label>再次输入密码 <input name="confirm" type="password" autocomplete="new-password" minlength="8" maxlength="128" required></label><br><button type="submit">确认</button></form><p role="status"></p>
  <script nonce="${nonce}">const params = new URLSearchParams(location.hash.slice(1));
  const token = params.get("token") || "";
  const user = params.get("user") || "";
  history.replaceState(null, "", location.pathname);
  const form = document.querySelector("form");
  const status = document.querySelector("[role=status]");
  const button = form.querySelector("button");
  if (!/^[A-Za-z0-9_-]{32,64}$/.test(token)) { button.disabled = true; status.textContent = "链接无效或已过期。"; }
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const fields = new FormData(form);
    const password = fields.get("password");
    if (password !== fields.get("confirm")) { status.textContent = "两次密码不一致。"; return; }
    button.disabled = true;
    let ok = false;
    try {
      const response = await fetch(location.pathname, {
        method:"POST", headers:{"Content-Type":"application/json"},
        credentials:"omit", cache:"no-store", redirect:"error",
        body:JSON.stringify({token, user, email:fields.get("email"), password})
      });
      ok = response.ok;
    } catch {}
    status.textContent = ok ? ${JSON.stringify(success)} : "未能完成操作。请重新获取链接或稍后再试。";
    if (ok) { form.reset(); form.hidden = true; } else button.disabled = false;
  });
  </script></body></html>`);
}

function signedInVerificationPage(c: Context) {
  const nonce = crypto.randomUUID().replaceAll("-", "");
  c.header("Cache-Control", "no-store, private");
  c.header("Referrer-Policy", "no-referrer");
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  c.header("X-Robots-Tag", "noindex, nofollow");
  c.header("Content-Security-Policy", `default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'`);
  // A GET or a mailbox scanner never confirms. Strip the bearer proof from the address bar;
  // browsers with a different session can sign in and reopen the original email link.
  return c.html(`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>验证登录邮箱</title></head><body>
  <h1>验证登录邮箱</h1><p>请在已登录同一吉吉账户的浏览器中确认，不需要修改密码。</p>
  <button type="button">确认验证邮箱</button><p role="status" aria-live="polite"></p>
  <script nonce="${nonce}">const token = new URLSearchParams(location.hash.slice(1)).get("token") || "";
  history.replaceState(null, "", location.pathname);
  const button = document.querySelector("button");
  const status = document.querySelector("[role=status]");
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) { button.disabled = true; status.textContent = "链接无效或已过期。请重新获取。"; }
  button.addEventListener("click", async () => {
    button.disabled = true;
    let result;
    try {
      result = await fetch(location.pathname, {
        method:"POST", headers:{"Content-Type":"application/json"},
        credentials:"same-origin", cache:"no-store", redirect:"error", body:JSON.stringify({token})
      });
    } catch {}
    if (result?.ok) {
      status.textContent = "邮箱已验证。请关闭此标签页，回原工作区设置继续结账。";
      button.hidden = true;
    } else if (result?.status === 401) {
      status.textContent = "尚未验证。请登录发起重发的同一账户，再从邮件重新打开原链接。";
    } else if (result?.status === 400 || result?.status === 404) {
      status.textContent = "此账号无法使用此链接，或链接已使用、过期。请确认已登录发起重发的账号，再打开邮件；需要时可重新发送。";
    } else {
      status.textContent = "暂时无法确认验证结果。可返回原工作区检查状态，或稍后重试。";
      button.disabled = false;
    }
  });
  </script></body></html>`);
}

export function mountTransactionalEmailRoutes(
  app: Hono, options: TransactionalEmailOptions | undefined, authDomain: string, users: UserRepository,
  findTenant: (slug: string) => Promise<TenantTarget | null>,
  resolveSession: ResolveSession = () => null,
  unavailableSetupTenants?: ReadonlySet<string>
) {
  const authOrigin = new URL(`https://${authDomain}`).origin;
  const isTrusted = (c: Context) => new URL(c.req.url).origin === authOrigin;
  const isSameOriginPost = (c: Context) => isTrusted(c)
    && c.req.header("origin") === authOrigin
    && c.req.header("content-type")?.split(";")[0]?.trim().toLowerCase() === "application/json";
  const limit = bodyLimit({ maxSize: 4096 });
  const isDeliveryTenant = (mail: Delivery, slug: string) => {
    if (mail.mode === "qa") return slug === "ck";
    return (mail.mode !== "verify_only" || slug === "ck") && mail.tenants.has(slug);
  };
  // This unauthenticated, no-store hint is configuration only and never looks up a recipient.
  // A QA-only window stays invisible to ordinary checkout users. The resend endpoint itself
  // remains authoritative and requires an exact same-origin authenticated session.
  app.get("/t/:tenant/email/verification/resend/availability", c => {
    if (!isTrusted(c)) return c.notFound();
    const origin = c.req.header("origin");
    c.header("Vary", "Origin");
    c.header("Cache-Control", "no-store");
    if (authDomain.startsWith("auth.") && origin === `https://l.${authDomain.slice(5)}`) {
      c.header("Access-Control-Allow-Origin", origin);
    }
    return c.json({ available: options?.mode === "verify_only" && !options.recipient
      && isDeliveryTenant(options, c.req.param("tenant")) });
  });
  const resend = async (c: Context) => {
    const post = c.req.method === "POST";
    if (!isTrusted(c)) return c.notFound();
    c.header("Cache-Control", "no-store");
    if (post && !isSameOriginPost(c)) return c.json({ error: "invalid_request" }, 400);
    const slug = c.req.param("tenant");
    if (!slug) return c.notFound();
    const unavailable = () => c.json({ error: "email_service_unavailable" }, 403);
    if (!options && unavailableSetupTenants?.has(slug)) {
      warnAuthAvailability("verification_resend", "initialize_mail");
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
    if (!options || options.mode === "off" || !isDeliveryTenant(options, slug)) {
      return unavailable();
    }

    try {
      const session = await resolveSession(c);
      const tenant = await findTenant(slug);
      if (!session || !tenant || session.tenantId !== tenant.id) {
        return c.json({ error: "sign_in_required" }, 401);
      }
      const pinned = options.mode === "live" ? undefined : options.recipient;
      if (pinned && session.userId !== pinned.userId) return unavailable();
      const user = await users.findUserById(tenant.id, session.userId);
      const email = normalizeEmailInput(user?.email);
      if (!user || !email || user.status !== "active" || user.kind === "agent") {
        return c.json({ error: "sign_in_required" }, 401);
      }
      if (pinned && email !== pinned.email) return unavailable();
      if (user.emailVerified) return c.json({ error: "email_already_verified" }, 409);
      if (!post) return c.json({ available: true });
      const body = await c.req.json<unknown>().catch(() => null);
      if (!body || typeof body !== "object" || Array.isArray(body) || Object.keys(body).length !== 0) {
        return c.json({ error: "invalid_request" }, 400);
      }
      const admission = await options.transport.checkRequest(email, connectingIp(c), session);
      if (admission === "unavailable") {
        warnAuthAvailability("verification_resend", "limit_check");
        return c.json({ error: "temporarily_unavailable" }, 503);
      }
      if (admission === "limited") return c.json({ error: "rate_limited" }, 429);

      const bound = { tenantId: tenant.id, userId: session.userId, email };
      const action = options.mode === "verify_only"
        ? await issueSignedInEmailVerification(options.db, bound)
        : await issueAccountEmailAction(options.db, { ...bound, purpose: "verify", pilot: pinned });
      if (!action) return c.json({ error: "email_resend_ineligible" }, 409);
      await backgroundEmailWork(c, async () => { await sendAccountEmail(options, authDomain, tenant, action, "verify"); });
      return c.json({ accepted: true }, 202);
    } catch (error) {
      warnAuthAvailability("verification_resend", "prepare_verification", error);
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
  };
  app.get("/t/:tenant/email/verification/resend", resend);
  app.post("/t/:tenant/email/verification/resend", limit, resend);
  if (!options) return;
  if (options.mode === "live") {
    app.use("/t/:tenant/email/*", async (c, next) =>
      options.tenants.has(c.req.param("tenant")) ? next() : c.notFound());
  }
  if (options.mode === "live") {
    app.post("/t/:tenant/email/password/request", limit, async (c) => {
      if (!isSameOriginPost(c)) return c.json({ error: "invalid_request" }, 400);
      c.header("Cache-Control", "no-store");
      const slug = c.req.param("tenant");
      const body = await c.req.json<{ email?: unknown }>().catch(() => null);
      const email = normalizeEmailInput(body?.email);
      const ip = connectingIp(c);
      await backgroundEmailWork(c, async () => {
        if (!email) return;
        if (!await options.transport.allowRequest(email, ip)) return;
        const tenant = await findTenant(slug);
        if (tenant) await deliverAccountEmail(options, authDomain, tenant, email, "reset");
      });
      return c.json({ accepted: true }, 202);
    });
  }
  const path = "/t/:tenant/email/action/:kind";
  const canLand = (slug: string, kind: string) => options.mode === "qa" || options.mode === "verify_only"
    ? kind === "verify" && isDeliveryTenant(options, slug)
    : true;
  app.get(path, async (c) => {
    if (!isTrusted(c) || !canLand(c.req.param("tenant"), c.req.param("kind"))) return c.notFound();
    const kind = c.req.param("kind");
    return allowedKind(kind) ? options.mode === "verify_only" ? signedInVerificationPage(c) : actionPage(c, kind) : c.notFound();
  });
  app.post(path, limit, async (c) => {
    if (!canLand(c.req.param("tenant"), c.req.param("kind"))) return c.notFound();
    c.header("Cache-Control", "no-store");
    c.header("Referrer-Policy", "no-referrer");
    if (!isSameOriginPost(c)) return c.json({ error: "invalid_request" }, 400);
    const kind = c.req.param("kind");
    const body = await c.req.json<{ token?: unknown; user?: unknown; email?: unknown; password?: unknown }>().catch(() => null);
    if (options.mode === "verify_only") {
      if (!body || !tokenShape(body.token) || Object.keys(body).length !== 1) {
        return c.json({ error: "invalid_or_expired" }, 400);
      }
      try {
        const [session, tenant] = await Promise.all([resolveSession(c), findTenant(c.req.param("tenant"))]);
        if (!session || !tenant || session.tenantId !== tenant.id
          || (options.recipient && options.recipient.userId !== session.userId)) {
          return c.json({ error: "sign_in_required" }, 401);
        }
        const user = await users.findUserById(tenant.id, session.userId);
        const email = normalizeEmailInput(user?.email);
        if (!email || user?.status !== "active" || user.kind === "agent"
          || (options.recipient && options.recipient.email !== email)) {
          return c.json({ error: "sign_in_required" }, 401);
        }
        const completed = await confirmSignedInEmailVerification(options.db, { ...session, email, token: body.token });
        return completed ? c.json({ completed: true }) : c.json({ error: "invalid_or_expired" }, 400);
      } catch (error) {
        warnAuthAvailability("verification_resend", "prepare_verification", error);
        return c.json({ error: "temporarily_unavailable" }, 503);
      }
    }
    if (!allowedKind(kind) || !tokenShape(body?.token) || !passwordBounds(body?.password)) {
      return c.json({ error: "invalid_or_expired" }, 400);
    }
    try {
      const tenant = await findTenant(c.req.param("tenant"));
      if (!tenant) return c.json({ error: "invalid_or_expired" }, 400);
      if (kind === "invite") {
        if (typeof body.user !== "string" || !/^[0-9a-f-]{36}$/u.test(body.user)) {
          return c.json({ error: "invalid_or_expired" }, 400);
        }
        const invitation = await users.findActivationInvitation(tenant.id, body.user, await sha256Base64Url(body.token));
        if (!invitation || invitation.consumedAt || Date.parse(invitation.expiresAt) <= Date.now()) {
          return c.json({ error: "invalid_or_expired" }, 400);
        }
        const invitedEmail = normalizeEmailInput(body.email);
        if (!invitedEmail) return c.json({ error: "invalid_or_expired" }, 400);
        const result = await activateUser({ email: invitedEmail, userRepository: users, invitationToken: body.token, password: body.password });
        return result.ok ? c.json({ completed: true }) : c.json({ error: "invalid_or_expired" }, 400);
      }
      const completed = await consumeAccountEmailAction(options.db, {
        tenantId: tenant.id, purpose: kind, token: body.token, password: body.password,
        pilot: options.mode === "qa" ? options.recipient : undefined
      });
      return completed ? c.json({ completed: true }) : c.json({ error: "invalid_or_expired" }, 400);
    } catch {
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
  });
}
