import { describe, expect, it } from "vitest";
import { tenantBrandCopy } from "../../admin/src/pages/tenant-login-copy";
import { resolveUiLocale } from "../../src/lib/ui-locale";

describe("tenant sign-in brand card", () => {
  it("uses the selected OIDC locale without translating the tenant name", () => {
    expect(tenantBrandCopy(resolveUiLocale("fr en-GB zh-CN", "zh"), "吉吉")).toEqual({
      productBrand: "Jiji",
      heading: "One sign-in.",
      subheading: "All your workspaces.",
      description: "Sign in securely with your password, an email link, or a passkey.",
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
});
