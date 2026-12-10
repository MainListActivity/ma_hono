import { describe, expect, it } from "vitest";

import {
  renderMagicLinkEmail,
  renderPasswordResetEmail,
  renderVerificationEmail
} from "../../src/domain/messaging/email-templates";
import { MemoryEmailSender } from "../../src/adapters/messaging/memory-email-sender";

const params = {
  link: "https://auth.example.test/login/acme?token=abc&login_challenge=xyz",
  tenantDisplayName: "Acme <Corp>",
  expiresMinutes: 15
};

describe("email templates", () => {
  it("renders zh magic-link mail with the link in text and html", () => {
    const rendered = renderMagicLinkEmail({ locale: "zh", ...params });
    expect(rendered.subject).toContain("Acme");
    expect(rendered.text).toContain(params.link);
    expect(rendered.html).toContain(params.link.replaceAll("&", "&amp;"));
    expect(rendered.html).not.toContain("<Corp>");
  });

  it("renders en magic-link mail", () => {
    const rendered = renderMagicLinkEmail({ locale: "en", ...params });
    expect(rendered.subject).toContain("sign-in");
    expect(rendered.text).toContain(params.link);
  });

  it("renders verification mail in zh and en with distinct subjects", () => {
    const zh = renderVerificationEmail({ locale: "zh", ...params });
    const en = renderVerificationEmail({ locale: "en", ...params });
    expect(zh.subject).not.toBe(en.subject);
    expect(zh.text).toContain(params.link);
    expect(en.text).toContain(params.link);
    expect(zh.text).toContain("验证");
    expect(en.text).toContain("verify");
  });

  it("renders password reset mail in zh and en", () => {
    const zh = renderPasswordResetEmail({ locale: "zh", ...params });
    const en = renderPasswordResetEmail({ locale: "en", ...params });
    expect(zh.text).toContain("重置");
    expect(en.text).toContain("reset");
    expect(zh.text).toContain(params.link);
    expect(en.text).toContain(params.link);
  });

  it("escapes html-significant characters in tenant display name", () => {
    const rendered = renderMagicLinkEmail({ locale: "zh", ...params });
    expect(rendered.html).toContain("Acme &lt;Corp&gt;");
    expect(rendered.html).not.toContain("Acme <Corp>");
  });
});

describe("MemoryEmailSender", () => {
  it("captures sent messages", async () => {
    const sender = new MemoryEmailSender();
    await sender.send({ to: "a@b.test", subject: "s", text: "t", html: "h" });
    expect(sender.listMessages()).toHaveLength(1);
    expect(sender.lastMessage()?.to).toBe("a@b.test");
  });
});
