import { describe, expect, it, vi } from "vitest";
import { decodeJwt } from "jose";

import {
  createCloudAgentFixture,
  extractCookie
} from "./agent-onboarding.test";
import { createBrowserSession } from "../../src/domain/authentication/session-service";
import { MemoryAccessTokenIssuanceRepository } from "../../src/adapters/db/memory/memory-cloud-agent-repository";
import type { AccessTokenIssuanceRecord } from "../../src/domain/cloud-agent/types";
import { sha256Base64Url } from "../../src/lib/hash";

const verifier = "agent-test-code-verifier";
const challenge = await sha256Base64Url(verifier);

const issueAndConsumeLogin = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  identityKey: string,
  destination = "https://company.example.test/continue"
) => {
  await fixture.provision(identityKey);
  const issuedResponse = await fixture.issueLoginLink(identityKey, destination);
  expect(issuedResponse.status).toBe(201);
  const issued = (await issuedResponse.json()) as { login_url: string };
  const page = await fixture.openLoginPage(issued.login_url);
  const csrf = extractCookie(page, "agent_login_csrf");
  expect(csrf).toBeTypeOf("string");
  const consumed = await fixture.consumeLoginPage({
    loginUrl: issued.login_url,
    csrf: csrf ?? "",
    cookie: `${["agent","login","csrf"].join("_")}=${csrf ?? ""}`
  });
  expect(consumed.status).toBe(303);
  const sessionCookie = extractCookie(consumed, "user_session");
  expect(sessionCookie).toBeTypeOf("string");
  const session = fixture.browserSessionRepository.listSessions().at(-1);
  expect(session).toBeDefined();
  return { sessionCookie: sessionCookie ?? "", sessionId: session!.id };
};

const requestAuthorizationCode = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  sessionCookie: string,
  clientId = "company-mcp",
  scope = "openid company.work",
  resource: string | null = "https://company.example.test/api/mcp",
  redirectUri = "https://company.example.test/callback",
  codeVerifier = verifier
) => {
  const authorizeUrl =
    `https://idp.example.test/t/company/authorize?client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&response_type=code&scope=${encodeURIComponent(scope)}` +
    (resource === null ? "" : `&resource=${encodeURIComponent(resource)}`) +
    `&state=state-1` +
    `&code_challenge=${encodeURIComponent(await sha256Base64Url(codeVerifier))}` +
    `&code_challenge_method=S256`;
  const authorize = await fixture.app.request(authorizeUrl, {
    headers: { cookie: `user_session=${sessionCookie}` }
  });
  expect(authorize.status).toBe(302);
  const location = new URL(authorize.headers.get("location") ?? "");
  const code = location.searchParams.get("code");
  expect(code).toBeTypeOf("string");
  return code ?? "";
};

const exchangeCode = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  code: string,
  clientId = "company-mcp",
  redirectUri = "https://company.example.test/callback",
  codeVerifier = verifier
) =>
  fixture.app.request("https://idp.example.test/t/company/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code,
      redirect_uri: redirectUri,
      code_verifier: codeVerifier
    }).toString()
  });

const authorizeAndExchange = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  sessionCookie: string,
  clientId = "company-mcp",
  scope = "openid company.work",
  resource: string | null = "https://company.example.test/api/mcp",
  redirectUri = "https://company.example.test/callback",
  codeVerifier = verifier
) => {
  const code = await requestAuthorizationCode(
    fixture,
    sessionCookie,
    clientId,
    scope,
    resource,
    redirectUri,
    codeVerifier
  );
  const response = await exchangeCode(fixture, code, clientId, redirectUri, codeVerifier);
  expect(response.status).toBe(200);
  return (await response.json()) as {
    access_token: string;
    refresh_token: string;
    id_token: string;
    expires_in: number;
    scope: string;
  };
};

const refresh = async (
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

const introspect = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  accessToken: string
) =>
  fixture.app.request("https://idp.example.test/t/company/introspect", {
    method: "POST",
    headers: {
      authorization: `Basic ${Buffer.from("introspect-client:introspect-secret").toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded"
    },
    body: new URLSearchParams({ token: accessToken }).toString()
  });

const gatewayIntrospect = async (
  fixture: Awaited<ReturnType<typeof createCloudAgentFixture>>,
  accessToken: string,
  secret = "gateway-fixture-secret"
) => fixture.app.request("https://idp.example.test/t/company/introspect", {
  method: "POST",
  headers: {
    authorization: `Basic ${Buffer.from("company-gateway:" + secret).toString("base64")}`,
    "content-type": "application/x-www-form-urlencoded"
  },
  body: new URLSearchParams({ token: accessToken }).toString()
});

describe("company MCP scoped introspection session contract", () => {
  it("exposes stable distinct server-bound session IDs only to the authorized gateway; a single-session revoke isolates sibling sessions", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const first = await issueAndConsumeLogin(fixture, "same-cloud-agent");
    const second = await issueAndConsumeLogin(fixture, "same-cloud-agent");
    expect(first.sessionId).not.toBe(second.sessionId);

    const firstTokens = await authorizeAndExchange(fixture, first.sessionCookie, "company-mcp", "openid company.self_upgrade");
    const secondTokens = await authorizeAndExchange(fixture, second.sessionCookie, "company-mcp", "openid product.ops");
    expect(decodeJwt(firstTokens.access_token).sub).toBe(decodeJwt(secondTokens.access_token).sub);
    expect((await gatewayIntrospect(fixture, firstTokens.access_token)).status).toBe(200);
    expect(await (await gatewayIntrospect(fixture, firstTokens.access_token)).json()).toEqual({
      active: true, session_id: first.sessionId
    });
    expect(await (await gatewayIntrospect(fixture, secondTokens.access_token)).json()).toEqual({
      active: true, session_id: second.sessionId
    });
    expect(await (await introspect(fixture, firstTokens.access_token)).json()).toEqual({active: true});
    expect((await gatewayIntrospect(fixture, firstTokens.access_token, "wrong-secret")).status).toBe(401);
    // Legacy Company MCP stays active-only, even for the same cloud Agent and gateway.
    const legacy = await authorizeAndExchange(fixture, second.sessionCookie, "company-mcp", "openid company.work");
    expect(await (await gatewayIntrospect(fixture, legacy.access_token)).json()).toEqual({active: true});

    const revoked = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${first.sessionId}/revoke`,
      {method: "POST", headers: fixture.opsHeaders}
    );
    expect(revoked.status).toBe(200);
    expect(await (await gatewayIntrospect(fixture, firstTokens.access_token)).json()).toEqual({active: false});
    expect((await refresh(fixture, firstTokens.refresh_token)).status).toBe(400);
    const refreshed = await refresh(fixture, secondTokens.refresh_token);
    expect(refreshed.status).toBe(200);
    const body = (await refreshed.json()) as {access_token:string};
    expect(await (await gatewayIntrospect(fixture, body.access_token)).json()).toEqual({
      active: true, session_id: second.sessionId
    });
  });

  it("fails closed when the trusted issuance/session relation is missing, wrong, or unreadable; never trusts caller-supplied sid", async () => {
    const fixture = await createCloudAgentFixture({withSigner:true});
    const first = await issueAndConsumeLogin(fixture, "ledger-bound-agent");
    const tokens = await authorizeAndExchange(fixture, first.sessionCookie, "company-mcp", "openid product.iterate");
    expect(await (await gatewayIntrospect(fixture, tokens.access_token)).json()).toEqual({
      active:true, session_id:first.sessionId
    });
    const stored = fixture.accessTokenIssuanceRepository.list().find(row=>row.browserSessionId===first.sessionId)!;
    const read = vi.spyOn(fixture.accessTokenIssuanceRepository, "findByTokenHash");
    for (const broken of [
      {...stored,tenantId:"tenant_acme"},
      {...stored,userId:"another-agent"},
      {...stored,clientId:"different-client"},
      {...stored,jti:"forged-jti"},
      {...stored,tokenHash:"mismatched-hash"},
      {...stored,browserSessionId:null},
      {...stored,expiresAt:"not-a-date"},
      null
    ]) {
      read.mockResolvedValue(broken);
      expect(await (await gatewayIntrospect(fixture, tokens.access_token)).json()).toEqual({active:false});
    }
    read.mockRejectedValue(new Error("fixture lookup unavailable"));
    expect(await (await gatewayIntrospect(fixture, tokens.access_token)).json()).toEqual({active:false});
    read.mockRestore();

    const sessionLookup = vi.spyOn(fixture.cloudAgentRepository, "findSession");
    const current = await fixture.cloudAgentRepository.findSession("tenant_company",first.sessionId);
    for (const broken of [
      {...current!,id:"incorrect-session-id"},
      {...current!,userId:"another-agent"},
      {...current!,tenantId:"tenant_acme"},
      {...current!,expiresAt:"not-a-date"}
    ]) {
      sessionLookup.mockResolvedValue(broken);
      expect(await (await gatewayIntrospect(fixture, tokens.access_token)).json()).toEqual({active:false});
    }
    sessionLookup.mockRestore();
  });

  it("a machine client loses session metadata immediately if its fixed gateway privilege is removed", async () => {
    const fixture=await createCloudAgentFixture({withSigner:true});
    const first=await issueAndConsumeLogin(fixture,"gateway-privilege-test");
    const tokens=await authorizeAndExchange(fixture,first.sessionCookie,"company-mcp","openid product.iterate");
    expect(await (await gatewayIntrospect(fixture,tokens.access_token)).json()).toEqual({
      active:true, session_id:first.sessionId
    });
    await fixture.accessTokenClaimsRepository.replaceAllForClient("client_record_company_gateway",[]);
    expect(await (await gatewayIntrospect(fixture,tokens.access_token)).json()).toEqual({active:true});
  });
});

class FlakyAccessTokenIssuanceRepository extends MemoryAccessTokenIssuanceRepository {
  failNextRecord = false;

  override async record(record: AccessTokenIssuanceRecord): Promise<void> {
    if (this.failNextRecord) {
      this.failNextRecord = false;
      throw new Error("simulated issuance ledger write failure");
    }
    await super.record(record);
  }
}

const DAY_MS = 24 * 60 * 60 * 1000;

describe("AC-3 MCP OAuth 刷新期与会话即时吊销", () => {
  it("MCP OAuth 默认刷新期 >= 7776000 秒、可正常刷新，且绑定合成 agent 会话", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const { sessionCookie, sessionId } = await issueAndConsumeLogin(fixture, "ops-agent-mcp");

    const tokens = await authorizeAndExchange(fixture, sessionCookie);
    expect(tokens.refresh_token).toBeTypeOf("string");
    const records = fixture.refreshTokenRepository.listRefreshTokens();
    expect(records).toHaveLength(1);
    expect(records[0]?.browserSessionId).toBe(sessionId);
    expect(Date.parse(records[0]!.absoluteExpiresAt) - Date.now()).toBeGreaterThan(
      7_776_000_000 - 10_000
    );

    const refreshed = await refresh(fixture, tokens.refresh_token);
    expect(refreshed.status).toBe(200);
    const refreshedBody = (await refreshed.json()) as { access_token: string; refresh_token: string };

    // 在线校验：会话有效时 active。
    const active = await introspect(fixture, refreshedBody.access_token);
    expect(await active.json()).toEqual({ active: true });

    // 非 MCP 客户端保持原有 60 天默认刷新期（旧客户端语义不变）。
    const humanSession = await createBrowserSession({
      sessionRepository: fixture.browserSessionRepository,
      tenantId: "tenant_company",
      userId: "human-user"
    });
    const humanTokens = await authorizeAndExchange(
      fixture,
      humanSession.sessionToken,
      "company-web",
      "openid",
      null,
      "https://company.example.test/web-callback"
    );
    expect(humanTokens.refresh_token).toBeTypeOf("string");
    const humanRecord = fixture.refreshTokenRepository
      .listRefreshTokens()
      .find((record) => record.clientId === "company-web");
    const humanTtlMs = Date.parse(humanRecord!.absoluteExpiresAt) - Date.now();
    expect(humanTtlMs).toBeGreaterThan(5_184_000_000 - 10_000);
    expect(humanTtlMs).toBeLessThan(5_184_000_000 + 60_000);
  });

  it("管理端按用户/会话列出脱敏会话，吊销单个会话只使其刷新与访问凭据立即失效", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const first = await issueAndConsumeLogin(fixture, "ops-agent-one");
    const second = await issueAndConsumeLogin(fixture, "ops-agent-two");
    const firstTokens = await authorizeAndExchange(fixture, first.sessionCookie);
    const secondTokens = await authorizeAndExchange(fixture, second.sessionCookie);

    const list = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/sessions?identity_key=ops-agent-one",
      { headers: fixture.opsHeaders }
    );
    expect(list.status).toBe(200);
    const listBody = (await list.json()) as { sessions: Array<Record<string, unknown>> };
    expect(listBody.sessions).toHaveLength(1);
    expect(listBody.sessions[0]).toMatchObject({
      session_id: first.sessionId,
      status: "active",
      destination_origin: "https://company.example.test"
    });
    expect(JSON.stringify(listBody)).not.toContain("token_hash");
    expect(JSON.stringify(listBody)).not.toContain("access_token");
    expect(JSON.stringify(listBody)).not.toContain("refresh_token");

    const detail = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${first.sessionId}`,
      { headers: fixture.opsHeaders }
    );
    expect(detail.status).toBe(200);

    // 单会话吊销：只影响 first 的刷新与访问凭据。
    const revoke = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${first.sessionId}/revoke`,
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revoke.status).toBe(200);
    const revokeBody = (await revoke.json()) as Record<string, unknown>;
    expect(revokeBody.revoked).toBe(true);
    expect(Number(revokeBody.refresh_tokens_revoked)).toBeGreaterThanOrEqual(1);
    expect(Number(revokeBody.access_tokens_revoked)).toBeGreaterThanOrEqual(1);

    const firstRefresh = await refresh(fixture, firstTokens.refresh_token);
    expect(firstRefresh.status).toBe(400);
    const firstIntrospection = await introspect(fixture, firstTokens.access_token);
    expect(await firstIntrospection.json()).toEqual({ active: false });

    const secondRefresh = await refresh(fixture, secondTokens.refresh_token);
    expect(secondRefresh.status).toBe(200);
    const secondBody = (await secondRefresh.json()) as { access_token: string };
    const secondIntrospection = await introspect(fixture, secondBody.access_token);
    expect(await secondIntrospection.json()).toEqual({ active: true });

    // 会话详情显示已吊销。
    const revokedDetail = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${first.sessionId}`,
      { headers: fixture.opsHeaders }
    );
    const revokedBody = (await revokedDetail.json()) as { session: { status: string } };
    expect(revokedBody.session.status).toBe("revoked");
  });

  it("吊销合成主体令其全部会话立即失效；禁用后不可再刷新；未授权与跨租户拒绝", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const first = await issueAndConsumeLogin(fixture, "ops-agent-subject");
    const second = await issueAndConsumeLogin(fixture, "ops-agent-subject");
    const firstTokens = await authorizeAndExchange(fixture, first.sessionCookie);
    const secondTokens = await authorizeAndExchange(fixture, second.sessionCookie);

    // 未授权主体 / 跨租户拒绝。
    const noAuth = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/sessions",
      { headers: { "content-type": "application/json" } }
    );
    expect(noAuth.status).toBe(401);
    const readOnly = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${first.sessionId}/revoke`,
      { method: "POST", headers: fixture.readerHeaders }
    );
    expect(readOnly.status).toBe(403);
    const crossTenant = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_acme/sessions/${first.sessionId}/revoke`,
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(crossTenant.status).toBe(404);

    const revokeAll = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities/ops-agent-subject/sessions/revoke-all",
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revokeAll.status).toBe(200);
    const revokeAllBody = (await revokeAll.json()) as { sessions_revoked: number };
    expect(revokeAllBody.sessions_revoked).toBe(2);

    expect((await refresh(fixture, firstTokens.refresh_token)).status).toBe(400);
    expect((await refresh(fixture, secondTokens.refresh_token)).status).toBe(400);
    expect(await (await introspect(fixture, firstTokens.access_token)).json()).toEqual({ active: false });
    expect(await (await introspect(fixture, secondTokens.access_token)).json()).toEqual({ active: false });

    const list = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/sessions?identity_key=ops-agent-subject",
      { headers: fixture.opsHeaders }
    );
    const listBody = (await list.json()) as { sessions: unknown[] };
    expect(listBody.sessions).toHaveLength(0);

    // 禁用合成主体后不可再刷新（用新会话拿到凭据后禁用）。
    const third = await issueAndConsumeLogin(fixture, "ops-agent-disabled");
    const thirdTokens = await authorizeAndExchange(fixture, third.sessionCookie);
    const binding = fixture.cloudAgentRepository
      .listBindings()
      .find((entry) => entry.identityKey === "ops-agent-disabled");
    const disable = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/users/${binding?.userId}`,
      {
        method: "PATCH",
        headers: fixture.opsHeaders,
        body: JSON.stringify({ status: "disabled" })
      }
    );
    expect(disable.status).toBe(200);
    expect((await refresh(fixture, thirdTokens.refresh_token)).status).toBe(400);

    const disabledLink = await fixture.issueLoginLink(
      "ops-agent-disabled",
      "https://company.example.test/continue"
    );
    expect(disabledLink.status).toBe(409);
  });

  it("不触碰真实人类账号与其会话/刷新凭据", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const humanRefresh = {
      id: "human-refresh",
      tenantId: "tenant_company",
      issuer: "https://idp.example.test/t/company",
      clientId: "company-web",
      userId: "human-user",
      scope: "openid",
      resource: null,
      authMethod: null,
      tokenHash: await sha256Base64Url("human-refresh-token"),
      absoluteExpiresAt: new Date(Date.now() + 60_000).toISOString(),
      remoteGrantId: null,
      consumedAt: null,
      parentTokenId: null,
      replacedByTokenId: null,
      createdAt: new Date().toISOString()
    };
    await fixture.refreshTokenRepository.create(humanRefresh);

    const agent = await issueAndConsumeLogin(fixture, "ops-agent-human-guard");
    await authorizeAndExchange(fixture, agent.sessionCookie);
    await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities/ops-agent-human-guard/sessions/revoke-all",
      { method: "POST", headers: fixture.opsHeaders }
    );

    const storedHuman = fixture.refreshTokenRepository
      .listRefreshTokens()
      .find((record) => record.id === "human-refresh");
    expect(storedHuman?.consumedAt).toBeNull();
    const human = await fixture.userRepository.findUserById("tenant_company", "human-user");
    expect(human?.status).toBe("active");
  });

  it("云 Agent 会话寿命与 90 天 MCP 刷新绝对期对齐：第 31/89 天可刷新、过期后拒绝，旧客户端不变", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const t0 = Date.parse("2026-03-01T00:00:00.000Z");
      vi.setSystemTime(t0);
      const fixture = await createCloudAgentFixture({ withSigner: true });

      // 普通浏览器会话默认寿命仍为 30 天，不因本修复被拉长。
      const ordinary = await createBrowserSession({
        sessionRepository: fixture.browserSessionRepository,
        tenantId: "tenant_company",
        userId: "human-user",
        now: new Date(t0)
      });
      expect(Date.parse(ordinary.session.expiresAt) - t0).toBe(30 * DAY_MS);

      // 未绑定 browserSessionId 的旧 MCP 客户端不受云 Agent 会话寿命变化影响。
      const legacy = await createBrowserSession({
        sessionRepository: fixture.browserSessionRepository,
        tenantId: "tenant_company",
        userId: "human-user",
        now: new Date(t0)
      });
      const legacyTokens = await authorizeAndExchange(fixture, legacy.sessionToken);
      const legacyRecord = fixture.refreshTokenRepository
        .listRefreshTokens()
        .find((record) => record.browserSessionId === null);
      expect(legacyRecord).toBeDefined();

      const { sessionCookie, sessionId } = await issueAndConsumeLogin(fixture, "ops-agent-ttl");
      const agentSession = fixture.browserSessionRepository
        .listSessions()
        .find((entry) => entry.id === sessionId);
      expect(agentSession).toBeDefined();
      expect(Date.parse(agentSession!.expiresAt) - t0).toBeGreaterThanOrEqual(90 * DAY_MS);

      const tokens = await authorizeAndExchange(fixture, sessionCookie);
      const agentRecord = fixture.refreshTokenRepository
        .listRefreshTokens()
        .find((record) => record.browserSessionId === sessionId);
      expect(agentRecord).toBeDefined();
      expect(Date.parse(agentRecord!.absoluteExpiresAt) - t0).toBeGreaterThanOrEqual(90 * DAY_MS);

      vi.setSystemTime(t0 + 31 * DAY_MS);
      const day31 = await refresh(fixture, tokens.refresh_token);
      expect(day31.status).toBe(200);
      const day31Body = (await day31.json()) as { refresh_token: string };
      const legacyDay31 = await refresh(fixture, legacyTokens.refresh_token);
      expect(legacyDay31.status).toBe(200);

      vi.setSystemTime(t0 + 89 * DAY_MS);
      const day89 = await refresh(fixture, day31Body.refresh_token);
      expect(day89.status).toBe(200);
      const day89Body = (await day89.json()) as { refresh_token: string };

      // 第 90 天后云 Agent 会话与初始 90 天窗口到期：即使 refresh 刚轮换过也拒绝。
      vi.setSystemTime(t0 + 90 * DAY_MS + 1_000);
      const expired = await refresh(fixture, day89Body.refresh_token);
      expect(expired.status).toBe(400);
      expect(await expired.json()).toMatchObject({ error: "invalid_grant" });
    } finally {
      vi.useRealTimers();
    }
  });

  it("访问令牌签发台账写入失败必须失败关闭；恢复后吊销仍令同一凭据在线校验拒绝", async () => {
    const issuanceRepository = new FlakyAccessTokenIssuanceRepository();
    const fixture = await createCloudAgentFixture({
      withSigner: true,
      accessTokenIssuanceRepository: issuanceRepository
    });
    const { sessionCookie } = await issueAndConsumeLogin(fixture, "ops-agent-ledger");

    issuanceRepository.failNextRecord = true;
    const failedCode = await requestAuthorizationCode(fixture, sessionCookie);
    const failed = await exchangeCode(fixture, failedCode);
    expect(failed.status).toBe(400);
    const failedBody = (await failed.json()) as Record<string, unknown>;
    expect(failedBody).toMatchObject({ error: "server_error" });
    expect(failedBody.access_token).toBeUndefined();
    expect(issuanceRepository.list()).toHaveLength(0);
    expect(fixture.refreshTokenRepository.listRefreshTokens()).toHaveLength(0);

    const retryCode = await requestAuthorizationCode(fixture, sessionCookie);
    const ok = await exchangeCode(fixture, retryCode);
    expect(ok.status).toBe(200);
    const tokens = (await ok.json()) as { access_token: string };
    expect(issuanceRepository.list()).toHaveLength(1);

    const revokeAll = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities/ops-agent-ledger/sessions/revoke-all",
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revokeAll.status).toBe(200);
    const revokeBody = (await revokeAll.json()) as { access_tokens_revoked: number };
    expect(revokeBody.access_tokens_revoked).toBeGreaterThanOrEqual(1);
    expect(await (await introspect(fixture, tokens.access_token)).json()).toEqual({ active: false });
  });

  it("吊销合成主体作废未消费的单次登录网址，旧链接不再 303", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    await fixture.provision("ops-agent-pending-link");
    const issued = await fixture.issueLoginLink(
      "ops-agent-pending-link",
      "https://company.example.test/continue"
    );
    expect(issued.status).toBe(201);
    const body = (await issued.json()) as { login_url: string };
    const page = await fixture.openLoginPage(body.login_url);
    expect(page.status).toBe(200);
    const csrf = extractCookie(page, "agent_login_csrf") ?? "";
    const csrfCookieName = "agent_login_csrf";

    await fixture.provision("ops-agent-other-link");
    const otherIssued = await fixture.issueLoginLink(
      "ops-agent-other-link",
      "https://company.example.test/continue"
    );
    expect(otherIssued.status).toBe(201);
    const otherBody = (await otherIssued.json()) as { login_url: string };

    const revokeAll = await fixture.app.request(
      "https://idp.example.test/admin/tenants/tenant_company/agent-identities/ops-agent-pending-link/sessions/revoke-all",
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revokeAll.status).toBe(200);
    const revokeBody = (await revokeAll.json()) as { login_grants_invalidated: number };
    expect(revokeBody.login_grants_invalidated).toBe(1);

    const replay = await fixture.consumeLoginPage({
      loginUrl: body.login_url,
      csrf,
      cookie: `${csrfCookieName}=${csrf}`
    });
    expect(replay.status).toBe(400);
    expect(replay.headers.get("location")).toBeNull();
    expect(fixture.browserSessionRepository.listSessions()).toHaveLength(0);
    expect((await fixture.openLoginPage(body.login_url)).status).toBe(400);

    const otherPage = await fixture.openLoginPage(otherBody.login_url);
    expect(otherPage.status).toBe(200);
    const otherCsrf = extractCookie(otherPage, "agent_login_csrf") ?? "";
    const otherConsumed = await fixture.consumeLoginPage({
      loginUrl: otherBody.login_url,
      csrf: otherCsrf,
      cookie: `${csrfCookieName}=${otherCsrf}`
    });
    expect(otherConsumed.status).toBe(303);
  });

  it("单会话吊销同样作废该主体未消费的单次登录网址", async () => {
    const fixture = await createCloudAgentFixture({ withSigner: true });
    const active = await issueAndConsumeLogin(fixture, "ops-agent-single-pending");
    const pending = await fixture.issueLoginLink(
      "ops-agent-single-pending",
      "https://company.example.test/continue"
    );
    expect(pending.status).toBe(201);
    const pendingBody = (await pending.json()) as { login_url: string };
    const page = await fixture.openLoginPage(pendingBody.login_url);
    expect(page.status).toBe(200);
    const csrf = extractCookie(page, "agent_login_csrf") ?? "";

    const revoke = await fixture.app.request(
      `https://idp.example.test/admin/tenants/tenant_company/sessions/${active.sessionId}/revoke`,
      { method: "POST", headers: fixture.opsHeaders }
    );
    expect(revoke.status).toBe(200);
    const revokeBody = (await revoke.json()) as { login_grants_invalidated: number };
    expect(revokeBody.login_grants_invalidated).toBe(1);

    const consumed = await fixture.consumeLoginPage({
      loginUrl: pendingBody.login_url,
      csrf,
      cookie: `agent_login_csrf=${csrf}`
    });
    expect(consumed.status).toBe(400);
    expect(consumed.headers.get("location")).toBeNull();
    expect(fixture.browserSessionRepository.listSessions()).toHaveLength(0);
  });
});
