import { describe, expect, it, vi } from "vitest";
import { sha256Base64Url } from "../../src/lib/hash";

import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryLoginChallengeRepository } from "../../src/adapters/db/memory/memory-login-challenge-repository";
import { MemoryRegistrationAccessTokenRepository } from "../../src/adapters/db/memory/memory-registration-access-token-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryClientAuthMethodPolicyRepository } from "../../src/adapters/db/memory/memory-client-auth-method-policy-repository";
import { createApp } from "../../src/app/app";
import { MemoryEmailSender } from "../../src/adapters/messaging/memory-email-sender";
import type { AuditRepository } from "../../src/domain/audit/repository";
import type { RegistrationAccessTokenRecord, RegistrationAccessTokenRepository } from "../../src/domain/clients/registration-access-token-repository";

interface DynamicClientRegistrationResponse {
  client_id: string;
  client_secret?: string;
  registration_access_token: string;
  registration_client_uri: string;
}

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
      },
      {
        id: "issuer_custom_acme",
        issuerType: "custom_domain",
        issuerUrl: "https://login.acme.test",
        domain: "login.acme.test",
        isPrimary: false,
        verificationStatus: "verified"
      }
    ]
  }
]);

describe("Dynamic Client Registration", () => {
  class FailingRegistrationAccessTokenRepository
    implements RegistrationAccessTokenRepository
  {
    async store(_record: RegistrationAccessTokenRecord): Promise<void> {
      throw new Error("KV unavailable");
    }

    async findByTokenHash(): Promise<RegistrationAccessTokenRecord | null> {
      return null;
    }

    async deleteByTokenHash(): Promise<void> {
      return;
    }
  }

  it("registers a client with a valid management credential and stores only secret hashes", async () => {
    const clientRepository = new MemoryClientRepository();
    const auditRepository = new MemoryAuditRepository();
    const registrationAccessTokenRepository = new MemoryRegistrationAccessTokenRepository();
    const app = createApp({
      auditRepository,
      clientRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      registrationAccessTokenRepository,
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as DynamicClientRegistrationResponse;

    expect(body.client_id).toBeTypeOf("string");
    expect(body.client_secret).toBeTypeOf("string");
    expect(body.registration_access_token).toBeTypeOf("string");
    expect(body.registration_client_uri).toBe(
      `https://idp.example.test/t/acme/connect/register/${body.client_id}`
    );

    const storedClient = await clientRepository.findByClientId(body.client_id);

    expect(storedClient).not.toBeNull();
    expect(storedClient?.clientSecretHash).not.toBe(body.client_secret);
    expect(registrationAccessTokenRepository.listTokens()).toHaveLength(1);
    expect(registrationAccessTokenRepository.listTokens()[0]?.clientId).toBe(body.client_id);
    expect(registrationAccessTokenRepository.listTokens()[0]?.tokenHash).not.toBe(
      body.registration_access_token
    );
    expect(auditRepository.listEvents().map((event) => event.eventType)).toEqual([
      "oidc.client.registered"
    ]);
  });

  it("rejects registration without a valid management credential", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic"
      })
    });

    expect(response.status).toBe(401);
  });

  it("rejects registration when redirect uris are invalid", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["not-a-valid-url"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic"
      })
    });

    expect(response.status).toBe(400);
  });

  it("returns an issuer-correct registration client uri for a custom-domain issuer", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://login.acme.test/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Native",
        application_type: "native",
        grant_types: ["authorization_code"],
        redirect_uris: ["com.acme.app:/oauth/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "none"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as DynamicClientRegistrationResponse;

    expect(Object.hasOwn(body, "client_secret")).toBe(false);
    expect(body.registration_client_uri).toBe(
      `https://login.acme.test/connect/register/${body.client_id}`
    );
  });

  it("rejects unsupported response and grant types", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme SPA",
        application_type: "web",
        grant_types: ["implicit"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["token"],
        token_endpoint_auth_method: "none"
      })
    });

    expect(response.status).toBe(400);
  });

  it("rejects private_key_jwt until client key material is supported", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Service",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "private_key_jwt"
      })
    });

    expect(response.status).toBe(400);
  });

  it("does not leave a client behind when registration token storage fails", async () => {
    const clientRepository = new MemoryClientRepository();
    const app = createApp({
      clientRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      registrationAccessTokenRepository: new FailingRegistrationAccessTokenRepository(),
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic"
      })
    });

    expect(response.status).toBe(500);
    expect(clientRepository.listClients()).toHaveLength(0);
  });

  it("attempts both cleanup actions when post-registration persistence fails", async () => {
    class DeleteFailingClientRepository extends MemoryClientRepository {
      deleteAttempted = false;

      override async deleteByClientId(_clientId: string): Promise<void> {
        this.deleteAttempted = true;
        throw new Error("D1 delete unavailable");
      }
    }

    class TrackingRegistrationAccessTokenRepository
      extends MemoryRegistrationAccessTokenRepository
    {
      deleteAttempted = false;

      override async deleteByTokenHash(tokenHash: string): Promise<void> {
        this.deleteAttempted = true;
        await super.deleteByTokenHash(tokenHash);
      }
    }

    class FailingAuditRepository implements AuditRepository {
      async record(): Promise<void> {
        throw new Error("audit unavailable");
      }
    }

    const clientRepository = new DeleteFailingClientRepository();
    const registrationAccessTokenRepository = new TrackingRegistrationAccessTokenRepository();
    const app = createApp({
      auditRepository: new FailingAuditRepository(),
      clientRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      oidcHost: "idp.example.test", authDomain: "auth.example.test",
      registrationAccessTokenRepository,
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/register", {
      method: "POST",
      headers: {
        authorization: "Bearer manage-acme",
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Acme Web",
        application_type: "web",
        grant_types: ["authorization_code"],
        redirect_uris: ["https://app.acme.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "client_secret_basic"
      })
    });

    expect(response.status).toBe(500);
    expect(clientRepository.deleteAttempted).toBe(true);
    expect(registrationAccessTokenRepository.deleteAttempted).toBe(true);
  });

  it("registers a public MCP PKCE client without exposing the management credential", async () => {
    const clientRepository = new MemoryClientRepository();
    const registrationAccessTokenRepository = new MemoryRegistrationAccessTokenRepository();
    const app = createApp({
      clientRepository,
      registrationAccessTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/mcp/register", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Codex",
        application_type: "native",
        grant_types: ["authorization_code"],
        redirect_uris: ["http://127.0.0.1:43123/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        resource: "https://auth.example.test/ops",
        scope: "openid content.read content.submit"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as DynamicClientRegistrationResponse & {
      resource: string;
      scope: string;
    };
    const stored = await clientRepository.findByClientId(body.client_id);

    expect(Object.hasOwn(body, "client_secret")).toBe(false);
    expect(body.resource).toBe("https://auth.example.test/ops");
    expect(body.scope).toBe("openid content.read content.submit");
    expect(stored?.trustLevel).toBe("third_party");
    expect(stored?.consentPolicy).toBe("require");
    expect(stored?.accessTokenAudience).toBe("https://auth.example.test/ops");
    expect(stored?.allowedScopes).toEqual(["content.read", "content.submit"]);
    expect(registrationAccessTokenRepository.listTokens()).toHaveLength(1);
    expect(body.registration_access_token).not.toBe("manage-acme");
  });

  it("registers a minimal RFC 7591 MCP client with public-PKCE defaults", async () => {
    const clientRepository = new MemoryClientRepository();
    const app = createApp({
      clientRepository,
      registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/mcp/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Connector platform",
        redirect_uris: ["https://connectors.example.test/oauth/callback"],
        scope: "content.read",
        logo_uri: "https://connectors.example.test/logo.png",
        software_id: "connector-platform",
        trust_level: "first_party_trusted"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as DynamicClientRegistrationResponse & { scope: string; token_endpoint_auth_method: string };
    expect(body.scope).toBe("openid content.read");
    expect(body.token_endpoint_auth_method).toBe("none");
    const stored = await clientRepository.findByClientId(body.client_id);
    expect(stored?.applicationType).toBe("web");
    expect(stored?.trustLevel).toBe("third_party");
    expect(stored?.allowedScopes).toEqual(["content.read"]);
  });

  describe("RFC 7591 MCP compatibility", () => {
    const resource = "https://auth.example.test/ops";
    const setup = () => {
      const clientRepository = new MemoryClientRepository();
      const app = createApp({
        clientRepository,
        registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
        adminBootstrapPasswordHash: "",
        adminWhitelist: [],
        managementApiToken: "",
        mcpResource: resource,
        oidcHost: "idp.example.test",
        authDomain: "auth.example.test",
        tenantRepository,
        totpRepository: new MemoryTotpRepository(),
        mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
        totpEncryptionKey: new Uint8Array(32).fill(0)
      });
      return { app, clientRepository };
    };
    const register = (app: ReturnType<typeof createApp>, issuer: string, payload: unknown) =>
      app.request(`${issuer}/connect/mcp/register`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      });

    it.each(["https://idp.example.test/t/acme", "https://login.acme.test"])(
      "supports both registration routes at %s; ignores decorations without fetch",
      async (issuer) => {
        const { app, clientRepository } = setup();
        const remoteFetch = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected fetch"));
        try {
          const redirect_uris = ["http://127.0.0.1:43123/callback", "http://[::1]:43124/callback", "http://localhost:43125/callback"];
          const response = await register(app, issuer, {
            redirect_uris,
            scope: "profile email content.read content.read address phone offline_access",
            grant_types: ["authorization_code", "authorization_code", "refresh_token"],
            response_types: ["code", "code"],
            logo_uri: "http://169.254.169.254/logo",
            client_uri: "https://example.test/client",
            jwks_uri: "https://example.test/jwks",
            software_statement: "untrusted",
            trust_level: "first_party_trusted",
            projects: ["admin"],
            codeProjects: ["admin"],
            claim_hook_url: "https://example.test/hook"
          });
          expect(response.status).toBe(201);
          expect(response.headers.get("cache-control")).toBe("no-store");
          const body = (await response.json()) as DynamicClientRegistrationResponse;
          expect(body).toMatchObject({
            application_type: "native",
            redirect_uris,
            scope: "openid content.read",
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none"
          });
          expect(body).not.toHaveProperty("client_secret");
          expect(body).not.toHaveProperty("projects");
          expect(await clientRepository.findByClientId(body.client_id)).toMatchObject({
            tenantId: "tenant_acme", trustLevel: "third_party", consentPolicy: "require",
            accessTokenAudience: resource, allowedScopes: ["content.read"],
            clientSecretHash: null, claimHookUrl: null
          });
          expect(remoteFetch).not.toHaveBeenCalled();
        } finally {
          remoteFetch.mockRestore();
        }
      }
    );

    it("registers vendor HTTPS and native custom scheme callbacks without any network access", async () => {
      const { app } = setup();
      const callbacks = [
        "https://oauth-redirect.googleusercontent.com/r/example",
        "https://claude.ai/api/mcp/auth_callback",
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://grok.com/oauth/callback",
        "https://unlisted.example.test/callback?x=%61",
        "cursor://anysphere.cursor-mcp/oauth/callback",
        "vscode://vendor.extension/oauth/callback",
        "windsurf://vendor.extension/oauth/callback",
        "com.vendor.app:/oauth/callback"
      ];
      const remoteFetch = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected fetch"));
      try {
        const response = await register(app, "https://idp.example.test/t/acme", { redirect_uris: callbacks });
        expect(response.status).toBe(201);
        expect(await response.json()).toMatchObject({ redirect_uris: callbacks, application_type: "native" });
        expect(remoteFetch).not.toHaveBeenCalled();
      } finally {
        remoteFetch.mockRestore();
      }
    });

    it.each(["client_secret_basic", "client_secret_post"] as const)(
      "%s issues a secret once, persists its hash, and keeps registration lifecycle",
      async (method) => {
        const { app, clientRepository } = setup();
        const response = await register(app, "https://idp.example.test/t/acme", {
          redirect_uris: ["https://example.test/callback"],
          token_endpoint_auth_method: method
        });
        expect(response.status).toBe(201);
        const body = (await response.json()) as DynamicClientRegistrationResponse;
        expect(body).toMatchObject({
          application_type: "web", token_endpoint_auth_method: method,
          client_secret_expires_at: 0, grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"]
        });
        expect(body.client_secret).toBeTypeOf("string");
        expect(body.client_secret).not.toBe(body.registration_access_token);
        expect(await clientRepository.findByClientId(body.client_id)).toMatchObject({
          clientSecretHash: await sha256Base64Url(body.client_secret!),
          tokenEndpointAuthMethod: method, clientProfile: "web",
          trustLevel: "third_party", consentPolicy: "require"
        });
        const headers = { authorization: `Bearer ${body.registration_access_token}` };
        const metadata = await app.request(body.registration_client_uri, { headers });
        expect(metadata.status).toBe(200);
        expect(await metadata.json()).not.toHaveProperty("client_secret");
        const deleted = await app.request(body.registration_client_uri, { method: "DELETE", headers });
        expect(deleted.status).toBe(204);
      }
    );

    it.each([
      { redirect_uris: ["not-a-url"] },
      { redirect_uris: ["http://evil.example/callback"] },
      { redirect_uris: ["http://localhost/callback"], application_type: "web" },
      { redirect_uris: ["https://example.test/cb"], grant_types: ["refresh_token"] },
      { redirect_uris: ["https://example.test/cb"], grant_types: ["authorization_code", "client_credentials"] },
      { redirect_uris: ["https://example.test/cb"], response_types: ["token"] },
      { redirect_uris: ["https://example.test/cb"], scope: "profile content.read admin" },
      { redirect_uris: ["https://example.test/cb"], token_endpoint_auth_method: "private_key_jwt" }
    ])("rejects malformed or unsafe core metadata %j", async (payload) => {
      const { app, clientRepository } = setup();
      const response = await register(app, "https://idp.example.test/t/acme", payload);
      expect(response.status).toBe(400);
      expect(clientRepository.listClients()).toHaveLength(0);
    });
  });

  describe("MCP registration scopes", () => {
    const issuer = "https://idp.example.test/t/acme";
    const resource = "https://auth.example.test/ops";
    const redirectUri = "https://connectors.example.test/oauth/callback";
    const mcpScopes = ["content.read", "test.provision"];

    const setup = () => {
      const clientRepository = new MemoryClientRepository();
      const loginChallengeRepository = new MemoryLoginChallengeRepository();
      const app = createApp({
        clientRepository,
        loginChallengeRepository,
        registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
        adminBootstrapPasswordHash: "",
        adminWhitelist: [],
        managementApiToken: "manage-acme",
        mcpResource: resource,
        mcpScopes,
        oidcHost: "idp.example.test",
        authDomain: "auth.example.test",
        tenantRepository,
        totpRepository: new MemoryTotpRepository(),
        mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
        totpEncryptionKey: new Uint8Array(32).fill(0)
      });

      const register = (metadata: { scope?: string } = {}) =>
        app.request(`${issuer}/connect/mcp/register`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ redirect_uris: [redirectUri], ...metadata })
        });

      const authorize = (clientId: string, scope: string) => {
        const params = new URLSearchParams({
          client_id: clientId,
          redirect_uri: redirectUri,
          response_type: "code",
          scope,
          resource,
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256"
        });
        return app.request(`${issuer}/authorize?${params}`);
      };

      return { clientRepository, loginChallengeRepository, register, authorize };
    };

    it("uses the managed scopes when DCR omits scope and accepts them at authorize", async () => {
      const { clientRepository, loginChallengeRepository, register, authorize } = setup();
      const registration = await register();
      expect(registration.status).toBe(201);
      const body = (await registration.json()) as { client_id: string; scope: string };

      const response = await authorize(body.client_id, "openid test.provision");
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location") ?? "");
      expect(location.searchParams.get("error"), location.searchParams.get("error_description") ?? "").toBeNull();
      expect(location.origin).toBe("https://auth.example.test");
      expect(location.pathname).toBe("/login/acme");
      expect(loginChallengeRepository.listChallenges()).toMatchObject([
        { clientId: body.client_id, scope: "openid test.provision", resource }
      ]);

      expect(body.scope).toBe(["openid", ...mcpScopes].join(" "));
      expect(await clientRepository.findByClientId(body.client_id)).toMatchObject({
        allowedScopes: mcpScopes,
        trustLevel: "third_party",
        consentPolicy: "require"
      });
    });

    it("limits explicit registrations and rejects scope expansion at authorize", async () => {
      const { clientRepository, register, authorize } = setup();
      const registration = await register({ scope: "  openid content.read  " });
      expect(registration.status).toBe(201);
      const body = (await registration.json()) as { client_id: string; scope: string };
      expect(body.scope).toBe("openid content.read");
      expect((await clientRepository.findByClientId(body.client_id))?.allowedScopes).toEqual([
        "content.read"
      ]);

      for (const [scope, description] of [
        ["openid test.provision", "scope exceeds the client's registered permission"],
        ["openid content.publish", "scope is not allowed for the requested resource"]
      ] as const) {
        const response = await authorize(body.client_id, scope);
        expect(response.status).toBe(302);
        const location = new URL(response.headers.get("location") ?? "");
        expect(`${location.origin}${location.pathname}`).toBe(redirectUri);
        expect(location.searchParams.get("error")).toBe("invalid_scope");
        expect(location.searchParams.get("error_description")).toBe(description);
      }
    });

    it.each(["", "   ", "openid invalid/scope", "openid content.publish"])(
      "rejects invalid or unmanaged requested scope %j",
      async (scope) => {
        const { clientRepository, register } = setup();
        const response = await register({ scope });

        expect(response.status).toBe(400);
        await expect(response.json()).resolves.toMatchObject({ error: "invalid_client_metadata" });
        expect(clientRepository.listClients()).toHaveLength(0);
      }
    );
  });

  it("gives a newly registered MCP client usable first-factor login methods without self-registration", async () => {
    const clientRepository = new MemoryClientRepository();
    const policies = new MemoryClientAuthMethodPolicyRepository();
    const app = createApp({
      clientRepository,
      clientAuthMethodPolicyRepository: policies,
      emailSender: new MemoryEmailSender(),
      registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/mcp/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Connector", redirect_uris: ["https://connectors.example.test/cb"], scope: "content.read" })
    });
    expect(response.status).toBe(201);
    const { client_id } = (await response.json()) as { client_id: string };
    const stored = await clientRepository.findByClientId(client_id);
    const policy = await policies.findByClientId(stored!.id);
    expect(policy?.password).toMatchObject({ enabled: true, allowRegistration: false });
    expect(policy?.passkey).toMatchObject({ enabled: true, allowRegistration: false });
    expect(policy?.emailMagicLink).toMatchObject({ enabled: true, allowRegistration: false });
    expect(policy?.google.enabled).toBe(false);
  });

  it("accepts refresh-token grant metadata from MCP clients", async () => {
    const clientRepository = new MemoryClientRepository();
    const app = createApp({
      clientRepository,
      registrationAccessTokenRepository: new MemoryRegistrationAccessTokenRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/mcp/register", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        client_name: "Codex refresh",
        application_type: "native",
        grant_types: ["authorization_code", "refresh_token"],
        redirect_uris: ["http://127.0.0.1:43123/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        resource: "https://auth.example.test/ops",
        scope: "openid content.read"
      })
    });

    expect(response.status).toBe(201);
    const body = (await response.json()) as { client_id: string; grant_types: string[] };
    expect(body.grant_types).toEqual(["authorization_code", "refresh_token"]);
    expect((await clientRepository.findByClientId(body.client_id))?.grantTypes).toEqual([
      "authorization_code",
      "refresh_token"
    ]);
  });

  it("exposes the public MCP registration metadata and allows bearer-authorized deletion", async () => {
    const clientRepository = new MemoryClientRepository();
    const auditRepository = new MemoryAuditRepository();
    const registrationAccessTokenRepository = new MemoryRegistrationAccessTokenRepository();
    const app = createApp({
      clientRepository,
      auditRepository,
      registrationAccessTokenRepository,
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const registrationResponse = await app.request(
      "https://idp.example.test/t/acme/connect/mcp/register",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          client_name: "Codex lifecycle",
          application_type: "native",
          grant_types: ["authorization_code"],
          redirect_uris: ["http://127.0.0.1:43123/callback"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
          resource: "https://auth.example.test/ops",
          scope: "openid content.read"
        })
      }
    );

    expect(registrationResponse.status).toBe(201);
    const registration = (await registrationResponse.json()) as DynamicClientRegistrationResponse;

    const metadataResponse = await app.request(registration.registration_client_uri, {
      headers: { authorization: `Bearer ${registration.registration_access_token}` }
    });

    expect(metadataResponse.status).toBe(200);
    const metadata = (await metadataResponse.json()) as Record<string, unknown>;
    expect(Object.hasOwn(metadata, "client_secret")).toBe(false);
    expect(metadata).toMatchObject({
      client_id: registration.client_id,
      client_name: "Codex lifecycle",
      token_endpoint_auth_method: "none",
      scope: "openid content.read",
      resource: "https://auth.example.test/ops"
    });

    const invalidMetadataResponse = await app.request(registration.registration_client_uri, {
      headers: { authorization: "Bearer wrong-token" }
    });

    expect(invalidMetadataResponse.status).toBe(401);
    expect(invalidMetadataResponse.headers.get("www-authenticate")).toContain(
      'error="invalid_token"'
    );

    const deleteResponse = await app.request(registration.registration_client_uri, {
      method: "DELETE",
      headers: { authorization: `Bearer ${registration.registration_access_token}` }
    });

    expect(deleteResponse.status).toBe(204);
    expect(await clientRepository.findByClientId(registration.client_id)).toBeNull();
    expect(registrationAccessTokenRepository.listTokens()).toHaveLength(0);
    expect(auditRepository.listEvents().map((event) => event.eventType)).toEqual([
      "oidc.client.registered",
      "oidc.client.deleted"
    ]);

    const deletedMetadataResponse = await app.request(registration.registration_client_uri, {
      headers: { authorization: `Bearer ${registration.registration_access_token}` }
    });

    expect(deletedMetadataResponse.status).toBe(401);
  });

  it("rejects MCP metadata that tries to inject trust, claims, audience, or a non-loopback callback", async () => {
    const app = createApp({
      clientRepository: new MemoryClientRepository(),
      adminBootstrapPasswordHash: "",
      adminWhitelist: [],
      managementApiToken: "manage-acme",
      mcpResource: "https://auth.example.test/ops",
      oidcHost: "idp.example.test",
      authDomain: "auth.example.test",
      tenantRepository,
      totpRepository: new MemoryTotpRepository(),
      mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
      totpEncryptionKey: new Uint8Array(32).fill(0)
    });

    const response = await app.request("https://idp.example.test/t/acme/connect/mcp/register", {
      method: "POST",
      headers: {
        "content-type": "application/json"
      },
      body: JSON.stringify({
        client_name: "Evil",
        application_type: "native",
        grant_types: ["authorization_code"],
        redirect_uris: ["http://evil.example.test/callback"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        resource: "https://other.example.test/ops",
        trust_level: "first_party_trusted",
        access_token_audience: "https://other.example.test/ops",
        claim_hook_url: "https://evil.example.test/hook"
      })
    });

    expect(response.status).toBe(400);
    await expect(response.json()).resolves.toMatchObject({
      error: "invalid_client_metadata"
    });
  });
});
