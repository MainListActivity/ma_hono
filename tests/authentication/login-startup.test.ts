import { readFileSync, statSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { publicTenantLogin } from "../../admin/src/public-tenant-login";
import { getChallengeInfo } from "../../admin/src/api/client";

const root = new URL("../../admin/", import.meta.url);
const html = readFileSync(new URL("index.html", root), "utf8");
const code = html.match(/<script id="login-challenge-start">([\s\S]*?)<\/script>/)?.[1];
if (!code) throw new Error("missing challenge startup");
const info = { tenant_display_name: "测试", methods: [{ method: "password", allow_registration: false }] };
const documentContext = (path: string, query: string, answer: () => Promise<Response>, timer: Pick<Performance, "now"> = performance) => {
  const fetch = vi.fn(answer);
  const window = {};
  vi.stubGlobal("window", window);
  vi.stubGlobal("fetch", fetch);
  runInNewContext(code, { window, location: { pathname: path, search: query }, URLSearchParams, fetch, performance: timer });
  return fetch;
};
const success = () => Promise.resolve(Response.json(info, { headers: { "Content-Language": "en" } }));

afterEach(() => { vi.unstubAllGlobals(); });

describe("租户登录的首屏读取", () => {
  it("在 UI 前只发一次相同的 challenge-info；仅使用服务端的方法和语言", async () => {
    const fetch = documentContext("/login/ck", "?token=unused&login_challenge=fixture&ui_locales=en", success);
    expect(fetch).toHaveBeenCalledExactlyOnceWith("/api/login/ck/challenge-info?login_challenge=fixture&ui_locales=en",
      { cache: "no-store", credentials: "same-origin", referrerPolicy: "no-referrer", priority: "high" });
    await expect(getChallengeInfo("ck", "fixture", "en")).resolves.toEqual({ info, locale: "en" });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(window.__maTakeInitialChallenge).toBeUndefined();
  });
  it("文档挂起超过上限，只信重新读取的策略，不用先前的成功结果", async () => {
    let time = 100;
    const fetch = documentContext("/login/ck", "login_challenge=fixture", success, { now: () => time });
    time += 10_001;
    fetch.mockImplementationOnce(async () => new Response(null, { status: 400 }));
    await expect(getChallengeInfo("ck", "fixture", null)).resolves.toEqual({ info: null, locale: undefined });
    expect(fetch).toHaveBeenCalledTimes(2);
  });
  it.each([["other", "fixture", "en"], ["ck", "another", "en"], ["ck", "fixture", "zh"]])(
    "不跨租户、challenge 或语言复用响应", async (tenant, challenge, language) => {
      const fetch = documentContext("/login/ck", "?login_challenge=fixture&ui_locales=en", success);
      fetch.mockImplementationOnce(async () => new Response(null, { status: 400 }));
      await expect(getChallengeInfo(tenant, challenge, language)).resolves.toEqual({ info: null, locale: undefined });
      expect(fetch).toHaveBeenCalledTimes(2);
    });
  it.each([["/login", "login_challenge=fixture"], ["/tenants", "login_challenge=fixture"],
    ["/login/ck/users", "login_challenge=fixture"], ["/login/ck", ""], ["/login/ck", "token=unused"]])(
    "不为无 challenge、管理页或其他路径预读", (path, query) => {
      const fetch = documentContext(path, query, success);
      expect(fetch).not.toHaveBeenCalled();
      expect(window.__maTakeInitialChallenge).toBeUndefined();
    });
  it.each([() => Promise.resolve(new Response(null, { status: 403 })), () => Promise.reject(new TypeError())])(
    "拒绝/网络错误时不呈现任何方法、不推断授权也不自动补发", async answer => {
      const fetch = documentContext("/login/ck", "login_challenge=fixture", answer);
      await expect(getChallengeInfo("ck", "fixture", null)).resolves.toEqual({ info: null, locale: undefined });
      expect(fetch).toHaveBeenCalledTimes(1);
    });
  it("即使服务端不允许任何方法也不补上密码或其它入口", async () => {
    documentContext("/login/ck", "login_challenge=fixture", async () => Response.json({ ...info, methods: [] }));
    expect((await getChallengeInfo("ck", "fixture", null)).info?.methods).toEqual([]);
  });
  it("登录文档 no-store；只有打指纹的构建资源声明不可变，CSP 仍在", () => {
    const headers = readFileSync(new URL("public/_headers", root), "utf8");
    for (const path of ["/login\n","/login/*\n"]) {
      const group = headers.split(path)[1]?.split(/\n\//)[0];
      expect(group).toContain("Cache-Control: no-store");
      expect(group).toContain("Referrer-Policy: no-referrer");
      expect(group).toContain("Content-Security-Policy: frame-ancestors");
    }
    expect(headers).toContain("/assets/*\n  Cache-Control: public, max-age=31536000, immutable");
    expect(statSync(new URL("src/assets/login-first.woff2", root)).size).toBeLessThan(16 * 1024);
    expect(statSync(new URL("public/fonts/noto-serif-sc-login.woff2", root)).size).toBeGreaterThan(64 * 1024);
  });
});

describe("公开表单不预载管理 Router", () => {
  it("保留原租户和挑战、语言；不把识别路由当作权限判定", () => {
    const input = publicTenantLogin("/login/ck/?login_challenge=fixture&ui_locales=en");
    expect(input?.tenantSlug).toBe("ck");
    expect(input?.searchParams.get("login_challenge")).toBe("fixture");
    expect(input?.searchParams.get("ui_locales")).toBe("en");
  });
  it.each(["/login", "/login/ck/extra", "/LOGIN/ck", "/tenants", "/email/verification/resend/ck", "/login/%63k"])(
    "其他页面仍由原 Router 处理：%s", path => expect(publicTenantLogin(path)).toBeNull());
});
