import type { UiLocale } from "../../lib/ui-locale";
import type { TransactionalEmailKind } from "./transport";

// Only fixed strings reach mail headers or HTML. Do not use an address, a
// display name, or the caller's unparsed language header as template input.
const copy = {
  zh: {
    sender: "吉吉账户",
    verify: ["验证你的吉吉账户邮箱", "你刚刚在吉吉请求验证此邮箱。请在 30 分钟内完成验证，链接仅可使用一次。如果不是你发起的请求，可以忽略这封邮件。"],
    reset: ["重设密码", "请打开以下链接以重设你的密码。"],
    invite: ["接受邀请", "请打开以下链接查看并接受邀请。"],
    footer: "链接仅可使用一次，请勿转发。如非本人操作，请忽略本邮件。",
    button: "验证邮箱"
  },
  en: {
    sender: "Jiji Accounts",
    verify: ["Verify your Jiji email address", "You asked to verify this email address for your Jiji account. Use the link below within 30 minutes. It works only once. If you didn’t request this, you can ignore this email."],
    reset: ["Reset your Jiji password", "Use the link below to reset your password."],
    invite: ["Accept your Jiji invitation", "Use the link below to review and accept your invitation."],
    footer: "This link works only once. Don’t forward it. If you weren’t expecting this email, you can ignore it.",
    button: "Verify email"
  }
} as const;

const escapeHtml = (value: string) => value
  .replaceAll("&", "&amp;")
  .replaceAll("<", "&lt;")
  .replaceAll(">", "&gt;")
  .replaceAll('"', "&quot;");

export function accountMailCopy(kind: TransactionalEmailKind, url: string, locale?: UiLocale) {
  // A first invitation may have no recipient preference. One bilingual message
  // with one capability, not two emails and not the inviter's browser language.
  if (kind === "invite" && locale !== "en" && locale !== "zh") {
    return {
      sender: copy.zh.sender,
      subject: `${copy.zh.invite[0]} / ${copy.en.invite[0]}`,
      text: `${copy.zh.invite[1]}\n${copy.en.invite[1]}\n\n${url}\n\n${copy.zh.footer}\n${copy.en.footer}`
    };
  }
  const messages = locale === "en" ? copy.en : copy.zh;
  const [subject, intro] = messages[kind];
  const { sender } = messages;
  if (kind !== "verify") return { sender, subject, text: `${intro}\n\n${url}\n\n${messages.footer}` };
  const lang = locale === "en" ? "en" : "zh-CN";
  return {
    sender, subject,
    text: `${intro}\n\n${url}\n`,
    html: `<!doctype html><html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${subject}</title></head><body><p>${intro}</p><p><a href="${escapeHtml(url)}" style="display:inline-block;padding:10px 18px;background:#2563eb;color:#ffffff;text-decoration:none;border-radius:6px">${messages.button}</a></p></body></html>`
  };
}
