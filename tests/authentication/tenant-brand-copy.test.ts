import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { tenantBrandCopy, tenantLoginCopy } from "../../admin/src/pages/tenant-login-copy";
import { resolveUiLocale } from "../../src/lib/ui-locale";

describe("tenant sign-in brand card", () => {
  it("uses the selected OIDC locale without translating the tenant name", () => {
    expect(tenantBrandCopy(resolveUiLocale("fr en-GB zh-CN", "zh"), "吉吉")).toEqual({
      productBrand: "Jiji",
      heading: "One sign-in.",
      subheading: "All your workspaces.",
      description: "Use a sign-in method available for this app.",
      identity: "Identity",
      continueTo: "Continue to",
      tenantName: "吉吉"
    });
    expect(tenantBrandCopy(resolveUiLocale("zh-CN en", "en"), "吉吉")).toMatchObject({
      heading: "一次登录",
      identity: "身份认证",
      continueTo: "继续登录到",
      tenantName: "吉吉"
    });
  });

  it("localizes the placeholder before tenant information loads", () => {
    expect(tenantBrandCopy("en").tenantName).toBe("Workspace");
    expect(tenantBrandCopy("zh").tenantName).toBe("工作区");
    // D57-B：对外品牌名只随界面语言，不出现内部代号。
    expect(tenantBrandCopy("en").productBrand).toBe("Jiji");
    expect(tenantBrandCopy("zh").productBrand).toBe("吉吉");
  });

  it("does not promise email sign-in before the client policy is known", () => {
    const initialHtml = readFileSync(new URL("../../admin/index.html", import.meta.url), "utf8");
    expect(initialHtml).toContain(tenantBrandCopy("zh").description);
    for (const language of ["zh", "en"] as const) {
      expect(tenantBrandCopy(language).description).not.toMatch(/邮箱链接|email link/i);
    }
  });

  it("explains unavailable reset without presenting a dead link", () => {
    expect(tenantLoginCopy.zh.passwordResetUnavailable).toContain("请联系管理员");
    expect(tenantLoginCopy.en.passwordResetUnavailable).toContain("Contact your administrator");
    const page = readFileSync(new URL("../../admin/src/pages/TenantLoginPage.tsx", import.meta.url), "utf8");
    expect(page).not.toContain('href="#"');
    expect(page).toMatch(/\{transactionalEmailAvailable && \(\s*<button[^\n]*copy\.forgotPassword/);
    expect(page).toMatch(/\{!transactionalEmailAvailable && \(\s*<p id="tlf-reset-help"[^>]*>\s*\{copy\.passwordResetUnavailable\}/);
  });
});
