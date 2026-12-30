import { describe, it, expect, vi } from "vitest";
import { Hono } from "hono";
import { exportJWK, generateKeyPair, decodeJwt } from "jose";
import { createApp } from "../../src/app/app";
import { createMetadataResolver, metadataUrl } from "../../src/domain/clients/client-id-metadata";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { MemoryAuthorizationCodeRepository } from "../../src/adapters/db/memory/memory-authorization-code-repository";
import { MemoryConsentChallengeRepository } from "../../src/adapters/db/memory/memory-consent-challenge-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryRefreshTokenRepository } from "../../src/adapters/db/memory/memory-refresh-token-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import { sha256Base64Url } from "../../src/lib/hash";

const id = "https://client.example.com/oauth.json";
const redirect = "http://127.0.0.1:43123/callback";
const resource = "https://company.example.test/api/mcp";
const doc = { client_id: id, client_name: "Synthetic CIMD", redirect_uris: [redirect],
  grant_types: ["authorization_code", "refresh_token"], token_endpoint_auth_method: "none" };
const response = (body: unknown, cc = "no-store") =>
  new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json", "Cache-Control": cc } });

describe("CIMD constrained metadata", () => {
  it.each(["http://client.example.com/meta", "https://client.example.com", "https://client.example.com/",
    "https://user@client.example.com/meta", "https://@client.example.com/meta", "https://127.0.0.1/meta",
    "https://[::ffff:127.0.0.1]/meta", "https://[::1]/meta", "https://0177.0.0.1/meta",
    "https://2130706433/meta", "https://0x7f000001/meta", "https://169.254.169.254/meta",
    "https://192.168.1.1/meta","https://172.16.0.1/meta","https://10.0.0.1/meta",
    "https://[fe80::1]/meta","https://[fc00::1]/meta","https://localhost/meta","https://x.local/meta",
    "https://auth.example.test/meta","https://x.internal/meta","https://client.example.com:8443/meta",
    "https://client.example.com/meta#fragment","https://client.example.com/meta#","https://client.example.com/a/../meta","https://client.example.com/a/%2e/meta","https://client.example.com/a/.."," https://client.example.com/meta"])("rejects forbidden URL before outbound adapter: %s", async value => {
    const fetcher = vi.fn(async () => response(doc));
    expect(metadataUrl(value, "example.test")).toBeNull();
    expect(await createMetadataResolver(fetcher, "example.test")(value)).toBeNull();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it.each([{}, { ...doc, client_id: id.toUpperCase() }, { ...doc, client_name: "" },
    { ...doc, redirect_uris: ["regex:.*"] }, { ...doc, redirect_uris: ["javascript:alert(1)"] },
    { ...doc, token_endpoint_auth_method: "client_secret_basic" }, { ...doc, client_secret: "none" }, { ...doc, grant_types: ["client_credentials"] },
    { ...doc, response_types: ["token"] }])("rejects invalid document without caching", async payload => {
    const fetcher = vi.fn(async () => response(payload, "max-age=3600"));
    const resolve = createMetadataResolver(fetcher);
    expect(await resolve(id)).toBeNull();
    expect(await resolve(id)).toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("uses the explicitly advertised public method from the ChatGPT transitional document", async () => {
    const compatible = { ...doc, token_endpoint_auth_method: "private_key_jwt",
      token_endpoint_auth_methods_supported: ["private_key_jwt","none"],
      token_endpoint_auth_signing_alg: "RS256", jwks_uri: "https://client.example.com/oauth/jwks.json" };
    const fetcher=vi.fn(async (_url:URL,_signal:AbortSignal) => response(compatible));
    expect(await createMetadataResolver(fetcher, "example.test")(id)).not.toBeNull();
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(fetcher.mock.calls[0]?.[0]?.href).toBe(id);
    // Unsupported public-key hints must never become a second outbound request.
  });

  it.each([
    { token_endpoint_auth_method:"private_key_jwt" },
    { token_endpoint_auth_method:"private_key_jwt",token_endpoint_auth_methods_supported:["private_key_jwt"] },
    { token_endpoint_auth_method:"private_key_jwt",token_endpoint_auth_methods_supported:["none"] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:["private_key_jwt"] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:["none","client_secret_post"] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:["none","client_secret_jwt"] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:[] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:"none" },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:["none",null] },
    { token_endpoint_auth_method:"none",token_endpoint_auth_methods_supported:["none","none"] }
  ])("rejects unsupported, inconsistent or malformed client authentication metadata",async fields=>{
    expect(await createMetadataResolver(async()=>response({...doc,...fields}))(id)).toBeNull();
  });

  it("accepts an explicit supported-only array when the legacy singular field is absent",async()=>{
    const {token_endpoint_auth_method:_,...rest}=doc;
    expect(await createMetadataResolver(async()=>response({...rest,token_endpoint_auth_methods_supported:["none","private_key_jwt"]}))(id)).not.toBeNull();
  });

  it("rejects redirect response, non-JSON, and both declared and actual oversized streamed body", async () => {
    for (const create of [
      () => new Response(null, { status: 302, headers: { Location: "https://other.example.com/meta" } }),
      () => new Response(JSON.stringify(doc), { headers: { "content-type": "text/html" } }),
      () => new Response(JSON.stringify(doc), { headers: { "content-type": "application/json", "content-length": "65537" } }),
      () => new Response(new ReadableStream({ start(c) { c.enqueue(new Uint8Array(65536)); c.enqueue(new Uint8Array(1)); c.close(); } }), { headers: { "content-type": "application/json" } }),
    ]) expect(await createMetadataResolver(async () => create())(id)).toBeNull();
  });

  it("times out during body read, aborts the egress request", async () => {
    vi.useFakeTimers();
    try {
      let signal: AbortSignal | undefined;
      const resolve = createMetadataResolver(async (_url, abort) => {
        signal = abort;
        return new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("{")); } }), { headers: { "content-type": "application/json" } });
      });
      const pending = resolve(id);
      await vi.advanceTimersByTimeAsync(5000);
      expect(await pending).toBeNull();
      expect(signal?.aborted).toBe(true);
    } finally { vi.useRealTimers(); }
  });

  it("bounded cache honors no-store, max-age and one-hour ceiling", async () => {
    vi.useFakeTimers();
    try {
      let cc = "max-age=86400";
      const fetcher = vi.fn(async () => response(doc, cc));
      const resolve = createMetadataResolver(fetcher);
      expect(await resolve(id)).not.toBeNull();
      expect(await resolve(id)).not.toBeNull();
      expect(fetcher).toHaveBeenCalledTimes(1);
      vi.advanceTimersByTime(3_600_001);
      cc = "max-age=4000, no-store";
      expect(await resolve(id)).not.toBeNull();
      expect(await resolve(id)).not.toBeNull();
      expect(fetcher).toHaveBeenCalledTimes(3);
    } finally { vi.useRealTimers(); }
  });
});

const tenants = new MemoryTenantRepository(["company", "foreign"].map(slug => ({
  id: "tenant_" + slug, slug, displayName: slug, status: "active" as const,
  issuers: [{ id: "issuer_" + slug, issuerType: "platform_path" as const, issuerUrl: "https://idp.example.test/t/" + slug,
    domain: null, isPrimary: true, verificationStatus: "verified" as const }]
})));
const verifier = "a".repeat(43);
async function fixture(enabled = true) {
  let current: Record<string,unknown> = doc;
  const fetcher = vi.fn(async (_url:URL,_signal:AbortSignal) => response(current));
  const clientRepository = new MemoryClientRepository();
  const authCodes = new MemoryAuthorizationCodeRepository();
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  const material = { key: {
    id: "key", tenantId: "tenant_company", kid: "kid", alg: "RS256" as const, kty: "RSA" as const,
    status: "active" as const, publicJwk: { ...await exportJWK(publicKey), alg: "RS256", kid: "kid" },
  }, privateJwk: await exportJWK(privateKey) };
  const options: Parameters<typeof createApp>[0] = {
    adminBootstrapPasswordHash: "", adminWhitelist: [], managementApiToken: "test",
    authDomain: "auth.example.test", oidcHost: "idp.example.test", tenantRepository: tenants,
    clientRepository, clientAuthMethodPolicyRepository: new MemoryClientAuthMethodPolicyRepository(),
    authorizationCodeRepository: authCodes, consentChallengeRepository: new MemoryConsentChallengeRepository(),
    loginChallengeRepository: new MemoryLoginChallengeRepository(), refreshTokenRepository: new MemoryRefreshTokenRepository(),
    totpRepository: new MemoryTotpRepository(), mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    totpEncryptionKey: new Uint8Array(32), authorizeSessionResolver: () => ({ tenantId: "tenant_company", userId: "user" }),
    mcpResourcesByTenant: { company: { resource, scopes: ["company.work", "product.iterate"] } },
    signer: { ensureActiveSigningKeyMaterial: async () => material, loadActiveSigningKeyMaterial: async () => material },
    userRepository: new MemoryUserRepository({ users: [{ id: "user", kind: "human", tenantId: "tenant_company", email: "u@example.test",
      emailVerified: true, username: null, displayName: "U", status: "active", createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z" }] }),
    clientIdMetadataResolver: enabled ? createMetadataResolver(fetcher, "example.test") : undefined
  };
  const app = new Hono().route("/api", createApp(options)).route("/", createApp(options));
  const authorize = async (overrides: Record<string, string> = {}, slug = "company") => app.request(
    "https://idp.example.test/t/" + slug + "/authorize?" + new URLSearchParams({
      client_id: id, redirect_uri: redirect, scope: "openid product.iterate", response_type: "code",
      resource, state: "nonce", code_challenge: await sha256Base64Url(verifier), code_challenge_method: "S256", ...overrides
    })
  );
  const allow = async (location: string) => {
    const challenge = new URL(location).searchParams.get("consent_challenge")!;
    return app.request(location, { method: "POST", body: new URLSearchParams({ consent_challenge: challenge, decision: "approve" }) });
  };
  const token = (code: string, extra: Record<string, string> = {}, headers: HeadersInit = {}) => app.request(
    "https://idp.example.test/t/company/token", { method: "POST", headers,
      body: new URLSearchParams({ client_id: id, grant_type: "authorization_code", code, code_verifier: verifier, redirect_uri: redirect, resource, ...extra }) });
  return { app, authorize, allow, token, fetcher, authCodes, clientRepository, setDocument: (value: Record<string,unknown>) => { current = value; } };
}

describe("company CIMD protocol", () => {
  it("advertises equivalent discovery paths iff enabled", async () => {
    const { app } = await fixture();
    const aliasPaths = ["/.well-known/oauth-authorization-server/t/company", "/t/company/.well-known/oauth-authorization-server",
      "/.well-known/openid-configuration/t/company", "/t/company/.well-known/openid-configuration"];
    const all = await Promise.all(aliasPaths.map(async path => {
      const response = await app.request("https://idp.example.test" + path);
      expect(response.status).toBe(200);
      return response.json();
    }));
    for (const metadata of all) expect(metadata).toEqual(all[0]);
    expect(all[0]).toMatchObject({ issuer: "https://idp.example.test/t/company", client_id_metadata_document_supported: true });
    const disabled = await fixture(false);
    expect(await (await disabled.app.request("https://idp.example.test" + aliasPaths[0])).json()).not.toHaveProperty("client_id_metadata_document_supported");
    expect(await (await app.request("https://idp.example.test/t/foreign/.well-known/openid-configuration")).json()).not.toHaveProperty("client_id_metadata_document_supported");
  });

  it("consent, PKCE token, refresh and exact replay binding; inert persisted metadata", async () => {
    const f = await fixture();
    const auth = await f.authorize();
    expect(auth.status).toBe(302);
    const location = auth.headers.get("location")!;
    const consent = await f.app.request(location);
    expect(consent.status).toBe(200);
    expect(await consent.text()).toContain("Synthetic CIMD");
    const allowed = await f.allow(location);
    expect(allowed.status).toBe(302);
    const code = new URL(allowed.headers.get("location")!).searchParams.get("code")!;
    expect(code).toBeTruthy();
    expect((await f.token(code, { code_verifier: "b".repeat(43) })).status).toBe(400);
    expect((await f.token(code, { client_secret: "invalid" })).status).toBe(401);
    expect((await f.token(code, { redirect_uri: redirect + "/" })).status).toBe(400);
    const issued = await f.token(code);
    expect(issued.status).toBe(200);
    const body = await issued.json() as { access_token: string; refresh_token: string };
    expect(decodeJwt(body.access_token)).toMatchObject({ aud: resource, client_id: id });
    expect((await f.token(code)).status).toBe(400);
    const refresh = await f.app.request("https://idp.example.test/t/company/token", {method:"POST", body: new URLSearchParams({
      client_id: id, grant_type: "refresh_token", refresh_token: body.refresh_token, resource
    })});
    expect(refresh.status).toBe(200);
    const stored = await f.clientRepository.findByClientId(id);
    expect(stored).toMatchObject({ clientName: "CIMD client.example.com", redirectUris: [], grantTypes: [], accessTokenAudience: null, tokenEndpointAuthMethod: "none", trustLevel: "third_party", tenantId: "tenant_company" });
  });

  it("negotiates public auth before human consent, rejects assertion material, and revalidates current methods before code or refresh", async () => {
    const f=await fixture();
    const compatible={...doc,token_endpoint_auth_method:"private_key_jwt",token_endpoint_auth_methods_supported:["none","private_key_jwt"],
      token_endpoint_auth_signing_alg:"RS256",jwks_uri:"https://127.0.0.1/never-fetch"};
    f.setDocument(compatible);
    const auth=await f.authorize();
    expect(auth.status).toBe(302);
    const location=auth.headers.get("location")!;
    expect(new URL(location).pathname).toContain("consent");
    const allowed=await f.allow(location);
    const code=new URL(allowed.headers.get("location")!).searchParams.get("code")!;
    for(const extra of [
      {client_assertion:"synthetic-unverified"},
      {client_assertion:""},
      {client_assertion_type:"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
      {client_assertion:"synthetic-unverified",client_assertion_type:"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
      {client_secret:"synthetic-confidential"}
    ] as Record<string,string>[]) {
      const denied=await f.token(code,extra);expect(denied.status).toBe(401);expect(await denied.json()).toMatchObject({error:"invalid_client"});
    }
    expect((await f.token(code,{}, {authorization:"Basic "+btoa(id+":synthetic")})).status).toBe(401);
    f.setDocument({...compatible,token_endpoint_auth_methods_supported:["private_key_jwt"]});
    expect((await f.token(code)).status).toBe(401);
    const privateOnly=await f.authorize();
    expect(privateOnly.status).toBe(400);expect(privateOnly.headers.get("location")).toBeNull();
    f.setDocument(compatible);
    expect((await f.token(code,{code_verifier:"b".repeat(43)})).status).toBe(400);
    const issued=await f.token(code);
    expect(issued.status).toBe(200);
    const body=await issued.json() as {refresh_token:string;access_token:string};
    expect(decodeJwt(body.access_token)).toMatchObject({aud:resource,client_id:id});
    expect((await f.token(code)).status).toBe(400);
    const refresh=(extra:Record<string,string>={})=>f.app.request("https://idp.example.test/t/company/token",{method:"POST",body:new URLSearchParams({
      client_id:id,grant_type:"refresh_token",refresh_token:body.refresh_token,resource,...extra
    })});
    expect((await refresh({client_assertion:""})).status).toBe(401);
    f.setDocument({...compatible,token_endpoint_auth_methods_supported:["private_key_jwt"]});
    expect((await refresh()).status).toBe(401);
    f.setDocument(compatible);
    expect((await refresh()).status).toBe(200);
    expect(f.fetcher.mock.calls.every(([url])=>url.href===id)).toBe(true);
  });

  it("permits custom schemes, HTTPS queries, and only relaxes loopback port on authorization", async () => {
    const f = await fixture();
    for (const registered of ["https://connector.example.com/cb?mode=one", "cursor://mcp/callback?mode=one",
      "vscode://mcp/callback", "windsurf://mcp/callback", redirect]) {
      f.setDocument({ ...doc, redirect_uris: [registered] });
      const actual = registered === redirect ? redirect.replace("43123", "43124") : registered;
      const auth = await f.authorize({ redirect_uri: actual });
      expect(auth.status).toBe(302);
      const allowed = await f.allow(auth.headers.get("location")!);
      expect(allowed.status).toBe(302);
      const code = new URL(allowed.headers.get("location")!).searchParams.get("code")!;
      if (actual !== registered) expect((await f.token(code, { redirect_uri: registered })).status).toBe(400);
      expect((await f.token(code, { redirect_uri: actual })).status).toBe(200);
    }
  });

  it("removed callback invalidates document at token and consent stages without redirect", async () => {
    const f = await fixture();
    const first = await f.authorize();
    const location = first.headers.get("location")!;
    const allowed = await f.allow(location);
    const code = new URL(allowed.headers.get("location")!).searchParams.get("code")!;
    const another = await f.authorize();
    f.setDocument({ ...doc, redirect_uris: [redirect + "/new"] });
    expect((await f.token(code)).status).toBe(400);
    const denied = await f.allow(another.headers.get("location")!);
    expect(denied.status).toBe(400);
    expect(denied.headers.get("location")).toBeNull();
  });

  it("rejects wrong tenant, callback, resource, scope and PKCE without storing identity", async () => {
    const f = await fixture();
    for (const overrides of ([{ redirect_uri: redirect + " " }, { client_id: id + " " }, { resource: "https://wrong.example.com/api/mcp" },
      { scope: "openid unrestricted" }, { code_challenge_method: "plain" }] as Array<Record<string, string>>)) {
      const auth = await f.authorize(overrides);
      expect(auth.status).toBe(400);
      expect(auth.headers.get("location")).toBeNull();
    }
    expect((await f.authorize({}, "foreign")).status).toBe(400);
    expect(f.clientRepository.listClients()).toEqual([]);
  });
});
