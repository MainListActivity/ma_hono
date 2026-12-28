import { describe, expect, it } from "vitest";

import {
  createCloudAgentFixture,
  extractCookie
} from "./agent-onboarding.test";
import { createBrowserSession } from "../../src/domain/authentication/session-service";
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

const authorizeAndExchange = async (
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
  const response = await fixture.app.request("https://idp.example.test/t/company/token", {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: clientId,
      code: code ?? "",
      redirect_uri: redirectUri,
      code_verifier: codeVerifier
    }).toString()
  });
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
});
