import { describe, expect, it, vi } from "vitest";
import { decodeJwt } from "jose";

import {
  createCloudAgentFixture,
  extractCookie
} from "../cloud-agent/agent-onboarding.test";
import {
  MCP_ACCESS_TOKEN_TTL_SECONDS,
  MCP_REFRESH_TOKEN_ROTATION_GRACE_SECONDS
} from "../../src/domain/clients/types";
import { sha256Base64Url } from "../../src/lib/hash";

const verifier = "mcp-grace-test-code-verifier";
const resource = "https://company.example.test/api/mcp";
const redirectUri = "https://company.example.test/callback";

interface TokenPair {
  token_type: string;
  expires_in: number;
  access_token: string;
  id_token: string;
  refresh_token: string;
  scope: string;
}

const issueAndExchangeMcp = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  identityKey: string,
  clientId = "company-mcp"
) => {
  await fixture.provision(identityKey);
  const issuedResponse = await fixture.issueLoginLink(
    identityKey,
    "https://company.example.test/continue"
  );
  expect(issuedResponse.status).toBe(201);
  const issued = (await issuedResponse.json()) as { login_url: string };
  const page = await fixture.openLoginPage(issued.login_url);
  const csrf = extractCookie(page, "agent_login_csrf") ?? "";
  const consumed = await fixture.consumeLoginPage({
    loginUrl: issued.login_url,
    csrf,
    cookie: `agent_login_csrf=${csrf}`
  });
  expect(consumed.status).toBe(303);
  const sessionCookie = extractCookie(consumed, "user_session") ?? "";
  const session = fixture.browserSessionRepository.listSessions().at(-1)!;

  const authorizeUrl =
    `https://idp.example.test/t/company/authorize?client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&response_type=code&scope=${encodeURIComponent("openid company.work")}` +
    `&resource=${encodeURIComponent(resource)}` +
    `&state=state-grace` +
    `&code_challenge=${encodeURIComponent(await sha256Base64Url(verifier))}` +
    `&code_challenge_method=S256`;
  const authorize = await fixture.app.request(authorizeUrl, {
    headers: { cookie: `user_session=${sessionCookie}` }
  });
  expect(authorize.status).toBe(302);
  const code = new URL(authorize.headers.get("location") ?? "").searchParams.get("code") ?? "";

  const exchanged = await fixture.app.request("https://idp.example.test/t/company/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: verifier
    }).toString()
  });
  expect(exchanged.status).toBe(200);
  return {
    sessionId: session.id,
    tokens: (await exchanged.json()) as TokenPair
  };
};

const refreshWith = (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  refreshToken: string,
  clientId = "company-mcp"
) =>
  fixture.app.request("https://idp.example.test/t/company/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      client_id: clientId,
      refresh_token: refreshToken
    }).toString()
  });

const introspect = (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  token: string
) =>
  fixture.app.request("https://idp.example.test/t/company/introspect", {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: `Basic ${btoa("company-gateway:gateway-fixture-secret")}`
    },
    body: new URLSearchParams({ token }).toString()
  });

describe("MCP OAuth refresh_token rotation grace period and access_token TTL", () => {
  it("issues 12-hour access_tokens on initial exchange and refresh rotation for managed MCP clients", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const { tokens: initial } = await issueAndExchangeMcp(fixture, "ttl-agent");

    expect(initial.expires_in).toBe(MCP_ACCESS_TOKEN_TTL_SECONDS);
    const initialClaims = decodeJwt(initial.access_token);
    expect(Number(initialClaims.exp) - Number(initialClaims.iat)).toBe(MCP_ACCESS_TOKEN_TTL_SECONDS);

    const rotatedRes = await refreshWith(fixture, initial.refresh_token);
    expect(rotatedRes.status).toBe(200);
    const rotated = (await rotatedRes.json()) as TokenPair;
    expect(rotated.expires_in).toBe(MCP_ACCESS_TOKEN_TTL_SECONDS);
    const rotatedClaims = decodeJwt(rotated.access_token);
    expect(Number(rotatedClaims.exp) - Number(rotatedClaims.iat)).toBe(MCP_ACCESS_TOKEN_TTL_SECONDS);
  });

  it("rotates normally and stores only sealed (non-plaintext) response for grace replay", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const { tokens: gen1 } = await issueAndExchangeMcp(fixture, "normal-rotate-agent");

    const rotatedRes = await refreshWith(fixture, gen1.refresh_token);
    expect(rotatedRes.status).toBe(200);
    const gen2 = (await rotatedRes.json()) as TokenPair;
    expect(gen2.refresh_token).not.toBe(gen1.refresh_token);
    expect(gen2.access_token).not.toBe(gen1.access_token);

    const gen1Hash = await sha256Base64Url(gen1.refresh_token);
    const gen1Row = await fixture.refreshTokenRepository.findAnyByTokenHash(gen1Hash);
    expect(gen1Row?.consumedAt).not.toBeNull();
    expect(gen1Row?.replacedByTokenId).toBeTruthy();
    expect(gen1Row?.rotatedResponseSealed).toBeTruthy();
    expect(gen1Row?.rotatedResponseSealed).not.toContain(gen2.access_token);
    expect(gen1Row?.rotatedResponseSealed).not.toContain(gen2.refresh_token);
  });

  it("idempotently returns the same new token pair within grace period without creating extra rows", async () => {
    vi.useFakeTimers();
    try {
      const baseTime = new Date("2027-01-01T12:00:00.000Z");
      vi.setSystemTime(baseTime);
      const fixture = await createCloudAgentFixture({ withSigner: true });
      const { tokens: gen1 } = await issueAndExchangeMcp(fixture, "grace-retry-agent");

      const rotatedRes = await refreshWith(fixture, gen1.refresh_token);
      expect(rotatedRes.status).toBe(200);
      const gen2 = (await rotatedRes.json()) as TokenPair;
      const countAfterFirstRotation = fixture.refreshTokenRepository.listRefreshTokens().length;

      // 模拟网络超时后 30 秒内同一客户端用上一代 refresh_token 重试
      vi.setSystemTime(new Date(baseTime.getTime() + 30_000));
      const retryRes = await refreshWith(fixture, gen1.refresh_token);
      expect(retryRes.status).toBe(200);
      const retried = (await retryRes.json()) as TokenPair;

      expect(retried).toEqual(gen2);
      expect(fixture.refreshTokenRepository.listRefreshTokens().length).toBe(countAfterFirstRotation);
      expect(await (await introspect(fixture, gen2.access_token)).json()).toEqual({ active: true });
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects old refresh_token after the grace period expires", async () => {
    vi.useFakeTimers();
    try {
      const baseTime = new Date("2027-01-01T12:00:00.000Z");
      vi.setSystemTime(baseTime);
      const fixture = await createCloudAgentFixture({ withSigner: true });
      const { tokens: gen1 } = await issueAndExchangeMcp(fixture, "grace-expired-agent");

      const rotatedRes = await refreshWith(fixture, gen1.refresh_token);
      expect(rotatedRes.status).toBe(200);

      vi.setSystemTime(
        new Date(baseTime.getTime() + (MCP_REFRESH_TOKEN_ROTATION_GRACE_SECONDS + 1) * 1000)
      );
      const lateRetry = await refreshWith(fixture, gen1.refresh_token);
      expect(lateRetry.status).toBe(400);
      expect(await lateRetry.json()).toEqual({ error: "invalid_grant" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("rejects cross-client_id replay even within the grace period", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const existing = await fixture.clientRepository.findByClientId("company-mcp");
    expect(existing).not.toBeNull();
    await fixture.clientRepository.create({
      ...existing!,
      id: "client_record_company_mcp_other",
      clientId: "company-mcp-other",
      clientName: "Other MCP Client"
    });

    const { tokens: gen1 } = await issueAndExchangeMcp(fixture, "cross-client-agent");
    const rotatedRes = await refreshWith(fixture, gen1.refresh_token);
    expect(rotatedRes.status).toBe(200);

    const crossClientRetry = await refreshWith(fixture, gen1.refresh_token, "company-mcp-other");
    expect(crossClientRetry.status).toBe(400);
    expect(await crossClientRetry.json()).toEqual({ error: "invalid_grant" });
  });

  it("immediately rejects grace replay after session revocation", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const { sessionId, tokens: gen1 } = await issueAndExchangeMcp(fixture, "revoked-grace-agent");

    const rotatedRes = await refreshWith(fixture, gen1.refresh_token);
    expect(rotatedRes.status).toBe(200);
    const gen2 = (await rotatedRes.json()) as TokenPair;

    const revoked = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${sessionId}/revoke`,
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revoked.status).toBe(200);

    // 吊销后，新签发的 12h access_token 也立即失效
    expect(await (await introspect(fixture, gen2.access_token)).json()).toEqual({ active: false });

    // 吊销后，即便在宽限期内用上一代旧 refresh_token 重试也必须立即被拒
    const retryAfterRevoke = await refreshWith(fixture, gen1.refresh_token);
    expect(retryAfterRevoke.status).toBe(400);
    expect(await retryAfterRevoke.json()).toEqual({ error: "invalid_grant" });
  });

  it("rejects superseded generation N token once generation N+1 has rotated to N+2", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const { tokens: gen1 } = await issueAndExchangeMcp(fixture, "superseded-gen-agent");

    const gen2Res = await refreshWith(fixture, gen1.refresh_token);
    expect(gen2Res.status).toBe(200);
    const gen2 = (await gen2Res.json()) as TokenPair;

    const gen3Res = await refreshWith(fixture, gen2.refresh_token);
    expect(gen3Res.status).toBe(200);

    const staleGen1 = await refreshWith(fixture, gen1.refresh_token);
    expect(staleGen1.status).toBe(400);
    expect(await staleGen1.json()).toEqual({ error: "invalid_grant" });
  });
});
