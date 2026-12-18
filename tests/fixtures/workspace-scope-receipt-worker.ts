// Synthetic Miniflare entry only. It is never imported by src/index.ts.
import { createD1WorkspaceScopeReceiptStore } from "../../src/adapters/db/drizzle/workspace-scope-receipt-store";
import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import type { Client } from "../../src/domain/clients/types";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import { issueScopeToken } from "../../src/domain/tokens/token-service";
import type { ScopeReceiptEnvelope } from "../../src/domain/tokens/workspace-scope-receipt";
import { sha256Base64Url } from "../../src/lib/hash";

type SyntheticEnv = {
  DB: D1Database;
  W5_FIXTURE_KEYS: string;
};

let signingCalls = 0;
const tenant = "workspace-receipt-test";
const issuer = "https://scope.example.test/t/fixture";
const audience = "https://app.example.test";
const clientId = "test-scope-client";
const secret = "synthetic-client-secret";
const accountRevision = "2026-01-01T00:00:00.000Z";

export default {
  async fetch(request: Request, env: SyntheticEnv): Promise<Response> {
    const [source, current] = JSON.parse(env.W5_FIXTURE_KEYS) as [SigningKeyMaterial, SigningKeyMaterial];
    const { envelope, subjectToken } = await request.json() as { envelope: ScopeReceiptEnvelope; subjectToken: string };
    const client: Client = {
      id: "test-client-row", tenantId: tenant, clientId, clientName: "Fixture",
      applicationType: "web", grantTypes: ["authorization_code"], redirectUris: [`${audience}/callback`],
      responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic",
      clientSecretHash: await sha256Base64Url(secret), trustLevel: "first_party_trusted",
      consentPolicy: "skip", clientProfile: "spa", accessTokenAudience: audience,
    };
    const result = await issueScopeToken({
      issuerContext: {
        tenant: { id: tenant, slug: "fixture", displayName: "Fixture", status: "active", issuers: [] },
        issuer, issuerPathPrefix: "/t/fixture", source: "platform_path", requestHost: "scope.example.test",
      },
      accessTokenClaimsRepository: new MemoryAccessTokenClaimsRepository(),
      clientRepository: new MemoryClientRepository([client]),
      userRepository: new MemoryUserRepository({ users: [{
        id: "one", tenantId: tenant, email: "one@example.test", emailVerified: true, username: null,
        displayName: "Fixture", kind: "human", status: "active", createdAt: accountRevision, updatedAt: accountRevision,
      }] }),
      signer: {
        async ensureActiveSigningKeyMaterial() { signingCalls++; return current; },
        async loadActiveSigningKeyMaterial() { return current; },
        async listVerificationKeys() { return [source.key, current.key]; },
      },
      request: {
        authorizationHeader: `Basic ${btoa(`${clientId}:${secret}`)}`,
        claims: { db: "ws_fixture", ac: "participant", RL: ["Editor"] },
        requestedClientId: null, requestedClientSecret: null, subjectToken,
      },
      workspaceReceipt: {
        envelope, store: createD1WorkspaceScopeReceiptStore(env.DB),
        readCurrentWorkspaceRevision: async () => "fixture-rev",
        revocations: { isRevoked: async () => false },
      },
    });
    if (result.kind === "error") return Response.json({ kind: "error", error: result.error, signingCalls }, { status: result.status });
    // Even the local test response only exposes a digest, never a proof or ticket.
    return Response.json({
      kind: "success", signingCalls, receiptSource: result.receiptSource,
      ticketDigest: await sha256Base64Url(result.response.access_token),
      expiresIn: result.response.expires_in,
    });
  },
};
