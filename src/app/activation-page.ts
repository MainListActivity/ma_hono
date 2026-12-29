import { html } from "hono/html";
import type { Client } from "../domain/clients/types";
import type { UiLocale } from "../lib/ui-locale";

/**
 * `/activate-account` 的浏览器落地页：一次性邀请链接（?token=…）打开后，
 * 用户在此自设密码完成激活。纯表单 POST（无 JS），与 POST /activate-account
 * 的 form-encoded 分支配套；该分支对浏览器请求回 HTML、对 JSON 请求维持原 API 契约。
 */

export const ACTIVATION_PAGE_HEADERS: Record<string, string> = {
  "cache-control": "no-store",
  "content-security-policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff"
};

const shell = (title: string, body: ReturnType<typeof html>, locale: UiLocale = "zh") =>
  html`<!DOCTYPE html>
<html lang="${locale === "zh" ? "zh-CN" : "en"}">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title}</title>
  <style>
    *, *::before, *::after { box-sizing: border-box; }
    body { font-family: system-ui, -apple-system, "PingFang SC", sans-serif; background: #f5f5f5; margin: 0; padding: 2rem; }
    .card { max-width: 440px; margin: 0 auto; background: #fff; border-radius: 8px; padding: 2rem; box-shadow: 0 1px 4px rgba(0,0,0,.12); }
    h1 { margin: 0 0 .5rem; font-size: 1.4rem; }
    p.subtitle { color: #666; margin: 0 0 1.5rem; font-size: .9rem; line-height: 1.5; }
    label { display: block; font-size: .85rem; font-weight: 600; margin-bottom: .25rem; }
    input[type=text], input[type=email], input[type=password] { width: 100%; padding: .5rem .75rem; border: 1px solid #ccc; border-radius: 4px; font-size: .95rem; }
    .field { margin-bottom: 1.25rem; }
    .hint { color: #888; font-size: .8rem; margin-top: .25rem; }
    button { width: 100%; padding: .65rem; background: #1a56db; color: #fff; border: none; border-radius: 4px; font-size: 1rem; cursor: pointer; }
    input, button, .resend { min-height: 44px; }
    .resend { display: block; padding: .8rem 0; color: #1448c8; }
    @media (max-width: 480px) { body { padding: 1rem; } .card { padding: 1.25rem; } input { font-size: 16px !important; } }
    button:hover { background: #1448c8; }
    .done .app-link { display: block; padding: .75rem; margin-top: 1rem; background: #1a56db; color: #fff; border-radius: 4px; text-decoration: none; font-weight: 600; }
    .done .app-link:focus-visible { outline: 2px solid #1448c8; outline-offset: 3px; }
    .banner { background: #fef2c0; border: 1px solid #d4a800; border-radius: 4px; padding: .75rem 1rem; margin-bottom: 1.5rem; font-size: .88rem; }
    .banner.error { background: #fde8e8; border-color: #c00; color: #7f1d1d; }
    .done { text-align: center; }
    .done .mark { font-size: 2.4rem; color: #1a7f37; margin-bottom: .75rem; }
  </style>
</head>
<body>
  <div class="card">
    ${body}
  </div>
</body>
</html>`;

const formCopy = {
  zh: {
    title: "激活账号",
    subtitle: "请输入被邀请的邮箱并设置登录密码。链接仅可使用一次，有效期 24 小时。",
    token: "激活码", tokenHint: "请粘贴邀请方提供的一次性激活码",
    email: "被邀请的邮箱", emailHint: "请输入收到邀请的邮箱",
    password: "登录密码", passwordHint: "至少 8 位", confirm: "确认密码",
    after: "激活后请返回应用，用你的邮箱和刚设置的密码登录。",
    activated: "如果已经激活，请直接打开应用登录，无需再次填写此表。",
    errors: {
      missingToken: "缺少激活码，请从邀请链接打开本页。",
      missingEmail: "请输入收到邀请的邮箱。",
      differentPasswords: "两次输入的密码不一致，请重新输入。",
      shortPassword: "密码至少需要 8 位。",
      emailMismatch: "邮箱与邀请不匹配，请确认输入的是收到邀请的邮箱。",
      invalidInvitation: "激活链接无效或已过期，请在下方申请重发。",
      usedInvitation: "此激活链接已被使用或账号已激活，请直接用邮箱和密码登录。",
      disabled: "账号已停用，无法激活，请联系邀请方。"
    }
  },
  en: {
    title: "Activate account",
    subtitle: "Enter the invited email address and choose a password. The link can be used once and is valid for 24 hours.",
    token: "Activation code", tokenHint: "Paste the one-time activation code from the inviter",
    email: "Invited email address", emailHint: "Enter the email address that received the invitation",
    password: "Password", passwordHint: "At least 8 characters", confirm: "Confirm password",
    after: "After activation, return to the application and sign in with your email and new password.",
    activated: "If you have already activated your account, open the application and sign in directly. You do not need to complete this form again.",
    errors: {
      missingToken: "Activation code is missing. Open this page from your invitation link.",
      missingEmail: "Enter the email address that received the invitation.",
      differentPasswords: "The passwords do not match. Enter them again.",
      shortPassword: "The password must be at least 8 characters.",
      emailMismatch: "This email address does not match the invitation. Check the invited email address.",
      invalidInvitation: "The activation link is invalid or expired. Request a new link below.",
      usedInvitation: "This activation link has already been used or the account is already active. Sign in with your email and password.",
      disabled: "This account is disabled and cannot be activated. Contact the inviter."
    }
  }
};

type ActivationFormError = keyof typeof formCopy.zh.errors;

export const renderActivationForm = (input: { token: string; tenant?: string; locale?: UiLocale; error?: ActivationFormError }) => {
  const locale = input.locale ?? "zh";
  const copy = formCopy[locale];
  return shell(
    copy.title,
    html`
    <h1>${copy.title}</h1>
    <p class="subtitle">${copy.subtitle}</p>
    <p class="subtitle">${copy.activated}</p>
    ${input.error ? html`<div class="banner error">${copy.errors[input.error]}</div>` : ""}
    <form method="POST" action="/activate-account">
      <input type="hidden" name="tenant" value="${input.tenant ?? "ck"}" />
      <input type="hidden" name="ui_locales" value="${locale}" />
      ${input.token.length > 0
        ? html`<input type="hidden" name="invitation_token" value="${input.token}" />`
        : html`<div class="field">
            <label for="invitation_token">${copy.token}</label>
            <input type="text" id="invitation_token" name="invitation_token" required
              autocomplete="off" placeholder="${copy.tokenHint}" />
          </div>`}
      <div class="field">
        <label for="email">${copy.email}</label>
        <input type="email" id="email" name="email" required autocomplete="email"
          placeholder="${copy.emailHint}" />
      </div>
      <div class="field">
        <label for="password">${copy.password}</label>
        <input type="password" id="password" name="password" required minlength="8"
          autocomplete="new-password" placeholder="${copy.passwordHint}" />
      </div>
      <div class="field">
        <label for="password_confirm">${copy.confirm}</label>
        <input type="password" id="password_confirm" name="password_confirm" required minlength="8"
          autocomplete="new-password" />
      </div>
      <button type="submit">${copy.title}</button>
      <div class="hint">${copy.after}</div>
    </form>
    <a class="resend" href="activate-account/resend?ui_locales=${locale}&amp;tenant=${encodeURIComponent(input.tenant ?? "ck")}">${resendLabel(locale)}</a>`,
    locale
  );
};

/**
 * A display link only; it is never an OIDC redirect or a caller-supplied
 * return target. If the activated tenant has no unique application origin
 * registered for the existing browser callback, retain the manual instruction.
 */
export function activationAppEntry(clients: readonly Client[], tenantId: string, locale: UiLocale): string | undefined {
  const origins = new Set<string>();
  for (const client of clients) {
    if (client.tenantId !== tenantId || client.trustLevel !== "first_party_trusted" ||
        client.applicationType !== "web" || !["web", "spa"].includes(client.clientProfile) ||
        !client.grantTypes.includes("authorization_code")) continue;
    for (const value of client.redirectUris) {
      try {
        const url = new URL(value);
        if (url.protocol === "https:" && url.pathname === "/auth/callback" &&
            !url.username && !url.password && !url.search && !url.hash) origins.add(url.origin);
      } catch {
        // An invalid registered URI is not a navigation destination.
      }
    }
  }
  if (origins.size !== 1) return undefined;
  const entry = new URL("/auth/login", [...origins][0]);
  entry.searchParams.set("lang", locale);
  return entry.href;
}

const doneCopy = {
  zh: {
    title: "激活完成", heading: "账号已激活",
    summary: "请回到应用页面，用你的邮箱和刚设置的密码登录。此链接已失效，可关闭本页。",
    entry: "进入工作区",
    switchReminder: "请使用刚激活的账号登录。"
  },
  en: {
    title: "Activation complete", heading: "Your account is active",
    summary: "Return to the application and sign in with your email and new password. This activation link has expired; you can close this page.",
    entry: "Enter workspace",
    switchReminder: "Sign in with the account you just activated."
  }
};

export const renderActivationDone = (locale: UiLocale = "zh", appEntry?: string) => {
  const copy = doneCopy[locale];
  return shell(
    copy.title,
    html`
    <div class="done">
      <div class="mark" aria-hidden="true">✓</div>
      <h1>${copy.heading}</h1>
      <p class="subtitle">${copy.summary}</p>
      <p class="subtitle">${copy.switchReminder}</p>
      ${appEntry ? html`<a class="app-link" href="${appEntry}" rel="noreferrer">${copy.entry}</a>` : ""}
    </div>`,
    locale
  );
};

export const resendLabel = (locale: UiLocale) => locale === "zh"
  ? "没收到邀请或链接已过期？申请重发" : "Missing or expired invite? Request a new link";

export function renderMailUnavailable(locale: UiLocale) {
  const title = locale === "zh" ? "重发激活邮件" : "Resend activation email";
  return shell(title, html`<h1>${title}</h1><p role="status">${locale === "zh"
    ? "邮件暂不可用，请管理员复制激活链接"
    : "Email is temporarily unavailable. Ask an administrator to copy the activation link."}</p>`, locale);
}

export function renderResend(locale: UiLocale, tenant: string | undefined, accepted = false) {
  const zh = locale === "zh";
  const title = zh ? "重发激活邮件" : "Resend activation email";
  return shell(title, html`<h1>${title}</h1>
    ${accepted ? html`<p role="status">${zh
      ? "如果该邮箱有待激活的邀请且未超过发送次数，我们会发送新链接。请检查垃圾邮件并使用最新链接。"
      : "If a pending invitation is eligible, we’ll email a new link. Check your spam folder and use the latest link."}</p>`
    : html`<p class="subtitle">${zh ? "请输入收到邀请的邮箱。新链接发出后，旧链接将失效。" :
      "Enter the invited email address. The new link replaces the previous one."}</p>
    <form method="post">
      <input type="hidden" name="ui_locales" value="${locale}">
      <input type="hidden" name="tenant" value="${tenant}">
      <div class="field"><label for="email">${formCopy[locale].email}</label>
      <input id="email" name="email" type="email" autocomplete="email" maxlength="254" required></div>
      <button type="submit">${title}</button>
    </form>`}`, locale);
}
