import type { EmailLocale, EmailMessage } from "./types";

export interface MagicLinkEmailParams {
  locale: EmailLocale;
  link: string;
  tenantDisplayName: string;
  expiresMinutes: number;
}

export interface VerificationEmailParams {
  locale: EmailLocale;
  link: string;
  tenantDisplayName: string;
  expiresMinutes: number;
}

export interface PasswordResetEmailParams {
  locale: EmailLocale;
  link: string;
  tenantDisplayName: string;
  expiresMinutes: number;
}

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");

const renderHtml = (body: string, link: string, linkLabel: string): string =>
  `<!doctype html><html><body style="font-family:system-ui,sans-serif;line-height:1.6;color:#1a1a1a">` +
  `<p>${body}</p>` +
  `<p><a href="${escapeHtml(link)}" style="display:inline-block;padding:10px 18px;background:#1a7f4b;color:#ffffff;text-decoration:none;border-radius:6px">${linkLabel}</a></p>` +
  `<p style="font-size:12px;color:#666;word-break:break-all">${escapeHtml(link)}</p>` +
  `</body></html>`;

export const renderMagicLinkEmail = (
  params: MagicLinkEmailParams
): Pick<EmailMessage, "subject" | "text" | "html"> => {
  const link = params.link;
  if (params.locale === "zh") {
    const body = `你正在登录 ${escapeHtml(params.tenantDisplayName)}。点击下方按钮完成登录，链接 ${params.expiresMinutes} 分钟内有效。如果这不是你的操作，请忽略本邮件。`;
    return {
      subject: `${params.tenantDisplayName} 登录链接`,
      text: `你正在登录 ${params.tenantDisplayName}。\n\n打开以下链接完成登录（${params.expiresMinutes} 分钟内有效）：\n${params.link}\n\n如果这不是你的操作，请忽略本邮件。`,
      html: renderHtml(body, link, "登录")
    };
  }
  const body = `You are signing in to ${escapeHtml(params.tenantDisplayName)}. Click the button below to finish signing in. The link expires in ${params.expiresMinutes} minutes. If this wasn't you, you can ignore this email.`;
  return {
    subject: `Your ${params.tenantDisplayName} sign-in link`,
    text: `You are signing in to ${params.tenantDisplayName}.\n\nOpen this link to finish signing in (valid for ${params.expiresMinutes} minutes):\n${params.link}\n\nIf this wasn't you, you can ignore this email.`,
    html: renderHtml(body, link, "Sign in")
  };
};

export const renderVerificationEmail = (
  params: VerificationEmailParams
): Pick<EmailMessage, "subject" | "text" | "html"> => {
  const link = params.link;
  if (params.locale === "zh") {
    const body = `感谢你注册 ${escapeHtml(params.tenantDisplayName)}。点击下方按钮验证你的邮箱地址，链接 ${params.expiresMinutes} 分钟内有效。如果这不是你的操作，请忽略本邮件。`;
    return {
      subject: `验证你的 ${params.tenantDisplayName} 邮箱`,
      text: `感谢你注册 ${params.tenantDisplayName}。\n\n打开以下链接验证你的邮箱地址（${params.expiresMinutes} 分钟内有效）：\n${params.link}\n\n如果这不是你的操作，请忽略本邮件。`,
      html: renderHtml(body, link, "验证邮箱")
    };
  }
  const body = `Thanks for signing up for ${escapeHtml(params.tenantDisplayName)}. Click the button below to verify your email address. The link expires in ${params.expiresMinutes} minutes. If this wasn't you, you can ignore this email.`;
  return {
    subject: `Verify your email for ${params.tenantDisplayName}`,
    text: `Thanks for signing up for ${params.tenantDisplayName}.\n\nOpen this link to verify your email address (valid for ${params.expiresMinutes} minutes):\n${params.link}\n\nIf this wasn't you, you can ignore this email.`,
    html: renderHtml(body, link, "Verify email")
  };
};

export const renderPasswordResetEmail = (
  params: PasswordResetEmailParams
): Pick<EmailMessage, "subject" | "text" | "html"> => {
  const link = params.link;
  if (params.locale === "zh") {
    const body = `我们收到了你在 ${escapeHtml(params.tenantDisplayName)} 的重置密码请求。点击下方按钮设置新密码，链接 ${params.expiresMinutes} 分钟内有效。如果这不是你的操作，请忽略本邮件，你的密码不会改变。`;
    return {
      subject: `重置你的 ${params.tenantDisplayName} 密码`,
      text: `我们收到了你在 ${params.tenantDisplayName} 的重置密码请求。\n\n打开以下链接设置新密码（${params.expiresMinutes} 分钟内有效）：\n${params.link}\n\n如果这不是你的操作，请忽略本邮件，你的密码不会改变。`,
      html: renderHtml(body, link, "重置密码")
    };
  }
  const body = `We received a password reset request for your ${escapeHtml(params.tenantDisplayName)} account. Click the button below to choose a new password. The link expires in ${params.expiresMinutes} minutes. If this wasn't you, you can ignore this email — your password won't change.`;
  return {
    subject: `Reset your ${params.tenantDisplayName} password`,
    text: `We received a password reset request for your ${params.tenantDisplayName} account.\n\nOpen this link to choose a new password (valid for ${params.expiresMinutes} minutes):\n${params.link}\n\nIf this wasn't you, you can ignore this email — your password won't change.`,
    html: renderHtml(body, link, "Reset password")
  };
};
