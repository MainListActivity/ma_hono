import { describe, expect, it, vi } from "vitest";
import { Hono } from "hono";

import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryConsentChallengeRepository } from "../../src/adapters/db/memory/memory-consent-challenge-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { createApp } from "../../src/app/app";
import type { Client } from "../../src/domain/clients/types";

const resource = "https://auth.example.test/ops";
const tenantRepository = new MemoryTenantRepository([
  {
    id: "tenant_acme",
    slug: "acme",
    displayName: "Acme",
    status: "active",
    issuers: [
      {
        id: "issuer_platform_acme",
        issuerType: "platform_path",
        issuerUrl: "https://idp.example.test/t/acme",
        domain: null,
        isPrimary: true,
        verificationStatus: "verified"
      }
    ]
  }
]);

const mcpClient: Client = {
  id: "client_record_mcp",
  tenantId: "tenant_acme",
  clientId: "mcp-client",
  clientName: "Codex",
  applicationType: "native",
  grantTypes: ["authorization_code"],
  redirectUris: ["http://127.0.0.1:43123/callback"],
  responseTypes: ["code"],
  tokenEndpointAuthMethod: "none",
  clientSecretHash: null,
  trustLevel: "third_party",
  consentPolicy: "require",
  clientProfile: "native",
  accessTokenAudience: resource,
  allowedScopes: ["content.read"],
  initiateLoginUri: null,
  claimHookUrl: null,
  claimHookAuthHeaderName: null,
  claimHookAuthHeaderValue: null
};

const createPolicyApp = (
  clientRepository = new MemoryClientRepository([mcpClient]),
  authorizationCodeRepository = new MemoryAuthorizationCodeRepository(),
  loginChallengeRepository = new MemoryLoginChallengeRepository(),
  consentChallengeRepository = new MemoryConsentChallengeRepository()
) =>
  new Hono().route("/api", createApp({
    authorizationCodeRepository,
    authorizeSessionResolver: () => ({ tenantId: "tenant_acme", userId: "user-1" }),
    clientRepository, consentChallengeRepository, loginChallengeRepository,
    adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "management-secret",
    mcpResource: resource, oidcHost: "idp.example.test", authDomain: "auth.example.test", tenantRepository,
    totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32)
  })).route("/", createApp({
    authorizationCodeRepository,
    authorizeSessionResolver: () => ({ tenantId: "tenant_acme", userId: "user-1" }),
    clientRepository,
    consentChallengeRepository,
    loginChallengeRepository,
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "management-secret",
    mcpResource: resource,
    oidcHost: "idp.example.test",
    authDomain: "auth.example.test",
    tenantRepository,
    totpRepository: new MemoryTotpRepository(),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32).fill(0)
  }));

describe("MCP resource indicators", () => {
  it("binds authorize requests to the managed resource and client scope ceiling", async () => {
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const app = createPolicyApp(
      new MemoryClientRepository([
        { ...mcpClient, trustLevel: "first_party_trusted", consentPolicy: "skip" }
      ]),
      authorizationCodeRepository
    );
    const response = await app.request(
      `https://idp.example.test/t/acme/authorize?client_id=mcp-client&redirect_uri=${encodeURIComponent(
        "http://127.0.0.1:43123/callback"
      )}&response_type=code&scope=${encodeURIComponent("openid content.read")}&resource=${encodeURIComponent(
        resource
      )}&state=state-1&code_challenge=challenge&code_challenge_method=S256`
    );

    expect(response.status).toBe(302);
    const location = new URL(response.headers.get("location") ?? "");
    expect(location.searchParams.get("code")).toBeTypeOf("string");
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.resource).toBe(resource);
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.scope).toBe(
      "openid content.read"
    );
  });

  it("rejects a different audience, missing resource, or a scope expansion", async () => {
    const cases = [
      `resource=${encodeURIComponent("https://other.example.test/ops")}&scope=${encodeURIComponent(
        "openid content.read"
      )}`,
      `scope=${encodeURIComponent("openid content.read")}`,
      `resource=${encodeURIComponent(resource)}&scope=${encodeURIComponent(
        "openid content.publish"
      )}`
    ];

    for (const suffix of cases) {
      const app = createPolicyApp();
      const response = await app.request(
        `https://idp.example.test/t/acme/authorize?client_id=mcp-client&redirect_uri=${encodeURIComponent(
          "http://127.0.0.1:43123/callback"
        )}&response_type=code&${suffix}&state=state-1&code_challenge=challenge&code_challenge_method=S256`
      );

      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location") ?? "");
      expect(location.searchParams.get("error")).toBe("invalid_scope");
    }
  });

  it("shows an explicit consent page and issues a code only after approval", async () => {
    const authorizationCodeRepository = new MemoryAuthorizationCodeRepository();
    const consentChallengeRepository = new MemoryConsentChallengeRepository();
    const app = createPolicyApp(
      undefined,
      authorizationCodeRepository,
      new MemoryLoginChallengeRepository(),
      consentChallengeRepository
    );
    const authorizeResponse = await app.request(
      `https://idp.example.test/t/acme/authorize?client_id=mcp-client&redirect_uri=${encodeURIComponent(
        "http://127.0.0.1:43123/callback"
      )}&response_type=code&scope=${encodeURIComponent("openid content.read")}&resource=${encodeURIComponent(
        resource
      )}&state=state-consent&code_challenge=challenge&code_challenge_method=S256`
    );

    expect(authorizeResponse.status).toBe(302);
    const consentLocation = new URL(authorizeResponse.headers.get("location") ?? "");
    expect(consentLocation.origin).toBe("https://auth.example.test");
    expect(consentLocation.pathname).toBe("/api/consent/acme");
    const challengeToken = consentLocation.searchParams.get("consent_challenge");
    expect(challengeToken).toBeTypeOf("string");

    const consentPage = await app.request(consentLocation.toString());
    expect(consentPage.status).toBe(200);
    expect(await consentPage.text()).toContain("Codex");

    const approval = await app.request(consentLocation.toString(), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        consent_challenge: challengeToken ?? "",
        decision: "approve"
      }).toString()
    });

    expect(approval.status).toBe(302);
    const callback = new URL(approval.headers.get("location") ?? "");
    expect(callback.searchParams.get("code")).toBeTypeOf("string");
    expect(consentChallengeRepository.listChallenges()[0]?.consumedAt).not.toBeNull();
    expect(authorizationCodeRepository.listAuthorizationCodes()[0]?.resource).toBe(resource);

    const replay = await app.request(consentLocation.toString(), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        consent_challenge: challengeToken ?? "",
        decision: "approve"
      }).toString()
    });
    expect(replay.status).toBe(400);
  });

  const beginConsent = async (app: ReturnType<typeof createPolicyApp>) => {
    const query = new URLSearchParams({
      client_id: mcpClient.clientId, redirect_uri: mcpClient.redirectUris[0]!,
      response_type: "code", scope: "openid content.read", resource,
      state: "synthetic-consent-state", code_challenge: "challenge",
      code_challenge_method: "S256"
    });
    const result = await app.request(`https://idp.example.test/t/acme/authorize?${query}`);
    expect(result.status).toBe(302);
    return new URL(result.headers.get("location")!);
  };

  const expectInvalidConsent = async (response: Response, html: boolean) => {
    expect(response.status).toBe(400);
    expect(response.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");
    expect(response.headers.get("pragma")).toBe("no-cache");
    if (html) {
      expect(response.headers.get("content-type")).toContain("text/html");
      expect(response.headers.get("content-security-policy")).toContain("form-action 'none'");
      const text = await response.text();
      expect(text).toContain("授权已处理或已过期");
      expect(text).toContain("请返回应用查看状态或重新发起授权");
      expect(text).not.toContain("consent_challenge");
    } else {
      expect(response.headers.get("content-type")).toContain("application/json");
      expect(await response.json()).toEqual({ error: "invalid_consent_challenge" });
    }
  };

  it("uses a per-response script nonce, non-secret stable page marker and strict no-cache headers", async () => {
    const challenges = new MemoryConsentChallengeRepository();
    const app = createPolicyApp(undefined, undefined, undefined, challenges);
    const location = await beginConsent(app);
    const page = await app.request(location.toString());
    expect(page.status).toBe(200);
    expect(page.headers.get("cache-control")).toBe("no-store, no-cache, must-revalidate");
    expect(page.headers.get("pragma")).toBe("no-cache");
    const html = await page.text();
    const nonce = html.match(/<script nonce="([^"]+)">/)?.[1];
    const marker = html.match(/data-page-marker="([^"]+)"/)?.[1];
    expect(nonce).toBeTruthy();
    expect(marker).toBeTruthy();
    const csp = page.headers.get("content-security-policy")!;
    expect(csp).toContain(`script-src 'nonce-${nonce}'`);
    expect(csp.match(/script-src [^;]+/)?.[0]).not.toContain("'unsafe-inline'");
    expect(csp).toContain("frame-ancestors 'none'");
    const challenge = challenges.listChallenges()[0]!;
    expect(marker).not.toBe(challenge.tokenHash);
    expect(marker).not.toBe(challenge.id);
    expect(marker).not.toBe(location.searchParams.get("consent_challenge"));
    const script = html.split(/<script nonce="[^"]+">/)[1]!.split("</script>")[0]!;
    expect(script).not.toContain(location.searchParams.get("consent_challenge")!);
    expect(script).not.toContain(challenge.tokenHash);
    const refreshed = await app.request(location.toString());
    const refreshedHtml = await refreshed.text();
    expect(refreshedHtml.match(/data-page-marker="([^"]+)"/)?.[1]).toBe(marker);
    expect(refreshedHtml.match(/<script nonce="([^"]+)">/)?.[1]).not.toBe(nonce);
    const other = await app.request((await beginConsent(app)).toString());
    expect((await other.text()).match(/data-page-marker="([^"]+)"/)?.[1]).not.toBe(marker);
  });

  it.each(["approve", "deny"])("replies to %s once, then serves HTML and JSON replay responses", async decision => {
    const codes = new MemoryAuthorizationCodeRepository();
    const app = createPolicyApp(undefined, codes);
    const location = await beginConsent(app);
    const body = new URLSearchParams({
      consent_challenge: location.searchParams.get("consent_challenge")!, decision
    });
    const post = (accept: string) => app.request(location.toString(), {
      method: "POST", headers: { "content-type": "application/x-www-form-urlencoded", accept },
      body: body.toString()
    });
    const [first, second] = await Promise.all([post("text/html"), post("text/html")]);
    const successful = [first, second].find(response => response.status === 302)!;
    const rejected = [first, second].find(response => response.status === 400)!;
    expect(successful).toBeDefined();
    expect(rejected).toBeDefined();
    const callback = new URL(successful.headers.get("location")!);
    if (decision === "approve") {
      expect(callback.searchParams.has("code")).toBe(true);
      expect(codes.listAuthorizationCodes()).toHaveLength(1);
    } else {
      expect(callback.searchParams.get("error")).toBe("access_denied");
      expect(callback.searchParams.has("code")).toBe(false);
      expect(codes.listAuthorizationCodes()).toHaveLength(0);
    }
    await expectInvalidConsent(rejected, true);
    await expectInvalidConsent(await post("application/json"), false);
    for (const [accept, html] of [["text/html,application/xhtml+xml,*/*;q=0.8", true], ["application/json", false]] as const) {
      await expectInvalidConsent(await app.request(location.toString(), { headers: { accept } }), html);
    }
  });

  it("serves expired challenge responses on GET and POST without issuing a code", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const codes = new MemoryAuthorizationCodeRepository();
      const app = createPolicyApp(undefined, codes);
      const location = await beginConsent(app);
      vi.setSystemTime(Date.now() + 11 * 60 * 1000);
      for (const [accept, html] of [["text/html", true], ["application/json", false]] as const) {
        await expectInvalidConsent(await app.request(location.toString(), { headers: { accept } }), html);
        await expectInvalidConsent(await app.request(location.toString(), {
          method: "POST",
          headers: { accept, "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            consent_challenge: location.searchParams.get("consent_challenge")!, decision: "approve"
          }).toString()
        }), html);
      }
      expect(codes.listAuthorizationCodes()).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  const consentPageCsp = async (redirectUri: string): Promise<string> => {
    const app = createPolicyApp(
      new MemoryClientRepository([{ ...mcpClient, redirectUris: [redirectUri] }])
    );
    const authorizeResponse = await app.request(
      `https://idp.example.test/t/acme/authorize?client_id=mcp-client&redirect_uri=${encodeURIComponent(
        redirectUri
      )}&response_type=code&scope=${encodeURIComponent("openid content.read")}&resource=${encodeURIComponent(
        resource
      )}&state=state-csp&code_challenge=challenge&code_challenge_method=S256`
    );
    expect(authorizeResponse.status).toBe(302);
    const consentLocation = new URL(authorizeResponse.headers.get("location") ?? "");
    const consentPage = await app.request(consentLocation.toString());
    expect(consentPage.status).toBe(200);
    return consentPage.headers.get("content-security-policy") ?? "";
  };

  it("consent CSP allows the full https redirect chain (multi-hop callbacks)", async () => {
    const csp = await consentPageCsp("https://api.devin.ai/mcp/oauth/callback");
    const formAction = csp.split(";").find(part => part.trim().startsWith("form-action"))?.trim();
    expect(formAction).toBe("form-action 'self' https: http://localhost:* http://127.0.0.1:*");
    expect(csp).not.toContain("https://api.devin.ai");
    expect(csp).toMatch(/script-src 'nonce-[^']+'/);
  });

  it("consent CSP keeps loopback http callbacks in form-action", async () => {
    const csp = await consentPageCsp("http://127.0.0.1:43123/callback");
    expect(csp.split(";").find(part => part.trim().startsWith("form-action"))?.trim())
      .toBe("form-action 'self' https: http://127.0.0.1:43123");
  });

  it("consent CSP keeps custom-scheme callbacks in form-action", async () => {
    const csp = await consentPageCsp("devin-mcp://oauth/callback");
    expect(csp.split(";").find(part => part.trim().startsWith("form-action"))?.trim())
      .toBe("form-action 'self' https: devin-mcp:");
  });
});
