import { afterEach, expect, it, vi } from "vitest";
import { accountVerificationResend, registerUser, requestPasswordReset, requestMagicLink } from "../../admin/src/api/client";
import { tenantLoginCopy } from "../../admin/src/pages/tenant-login-copy";

afterEach(() => vi.unstubAllGlobals());

it("resend recognizes legacy/new deliberate closure, a temporary HTML error, rate limit and acceptance", async () => {
  const fetcher = vi.fn()
    .mockResolvedValueOnce(Response.json({error:"email_service_unavailable"}, {status:503}))
    .mockResolvedValueOnce(Response.json({error:"email_service_unavailable"}, {status:403}))
    .mockResolvedValueOnce(new Response("synthetic upstream body", {status:503}))
    .mockResolvedValueOnce(Response.json({error:"rate_limited"}, {status:429}))
    .mockResolvedValueOnce(Response.json({accepted:true}, {status:202}));
  vi.stubGlobal("fetch", fetcher);
  expect(await accountVerificationResend("ck", "GET")).toBe("email_service_unavailable");
  expect(await accountVerificationResend("ck", "POST")).toBe("email_service_unavailable");
  expect(await accountVerificationResend("ck", "GET")).toBe("temporarily_unavailable");
  expect(await accountVerificationResend("ck", "POST")).toBe("rate_limited");
  expect(await accountVerificationResend("ck", "POST")).toBeNull();
  expect(fetcher.mock.calls.filter(([,init])=>init.method==="POST").map(([,init])=>init.body)).toEqual(["{}","{}","{}"]);
});

it.each(["zh", "en"] as const)("passes the resolved page locale %s without relaxing the resend body", async locale => {
  const fetcher = vi.fn<typeof fetch>(async () => Response.json({ accepted: true }, { status: 202 }));
  vi.stubGlobal("fetch", fetcher);
  const email = "fixture@example.test";
  await registerUser("ck", { email, login_challenge: "fixture" }, locale);
  await requestPasswordReset("ck", email, locale);
  expect(await accountVerificationResend("ck", "POST", locale)).toBeNull();
  expect(fetcher).toHaveBeenCalledTimes(3);
  for (const [endpoint, init] of fetcher.mock.calls) {
    expect(String(endpoint).split("?")[1]).toBe("ui_locales=" + locale);
    expect(init?.method).toBe("POST");
  }
  expect(fetcher.mock.calls[2]![1]?.body).toBe("{}");
});

it("magic-link error rendering keeps deliberate closure and temporary/limit states separate", async () => {
  const fetcher=vi.fn()
    .mockResolvedValueOnce(Response.json({error:"email_delivery_unavailable"},{status:503}))
    .mockResolvedValueOnce(Response.json({error:"email_delivery_unavailable"},{status:403}))
    .mockResolvedValueOnce(Response.json({error:"temporarily_unavailable"},{status:503}))
    .mockResolvedValueOnce(Response.json({error:"too_many_requests"},{status:429}))
    .mockResolvedValueOnce(Response.json({error:"invalid_request", error_description:"synthetic private body"},{status:400}));
  vi.stubGlobal("fetch",fetcher);
  const states=[];
  for (let i=0;i<5;i++) states.push(await requestMagicLink("ck","isolated","fixture@example.invalid"));
  expect(states).toEqual(["disabled","disabled","temporarily_unavailable","too_many_requests","failed"]);
  expect(tenantLoginCopy.zh.magicLinkDisabled).toContain("联系管理员");
  expect(tenantLoginCopy.zh.loginErrors.temporarily_unavailable).toContain("重新打开登录");
  expect(tenantLoginCopy.en.loginErrors.temporarily_unavailable).toContain("restart sign-in");
});
