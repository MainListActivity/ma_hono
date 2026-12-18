import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import {
  createWorkspaceScopeReceiptRuntime, mountWorkspaceScopeReceiptRoutes, WORKSPACE_RECEIPT_PROTOCOL,
  WORKSPACE_RECEIPT_RECOVERY_HEADER, WORKSPACE_RECEIPT_RECOVERY_MODE,
} from "../../src/app/workspace-scope-receipts";
import type { Client } from "../../src/domain/clients/types";
import { importScopeReceiptSeal } from "../../src/domain/tokens/workspace-scope-receipt";
import { sha256Base64Url } from "../../src/lib/hash";

const require = createRequire(import.meta.url);
const requireWrangler = createRequire(require.resolve("wrangler/package.json"));
const { Miniflare, convertV4MiniflareOptions } = requireWrangler("miniflare");
const schema = new URL("../../workers/w5-scope-receipts/migrations/0001_init.sql", import.meta.url);
const oidcHost = "o.example.test";
const root = `https://${oidcHost}`;
const path = "/t/ck/scope-receipt";
const goodClient: Client = {
  id: "w5-test-id", tenantId: "ck-test", clientId: "fixture-product", clientName: "Local Fixture",
  applicationType: "web", grantTypes: ["authorization_code"], redirectUris: ["https://l.example.test/callback"],
  responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic",
  clientSecretHash: "synthetic-client-hash", trustLevel: "first_party_trusted", consentPolicy: "skip",
  clientProfile: "spa", accessTokenAudience: "https://l.example.test",
  claimHookUrl: "https://l.example.test/api/internal/idp/default-scope",
  claimHookAuthHeaderName: "Authorization", claimHookAuthHeaderValue: "Bearer fixture-hook-only",
};
const wire = {
  subject_token: "local-synthetic-access-token", claims: { db: "ws_local", ac: "participant", RL: ["Editor"] },
  operation_id: `${Date.now()}.${crypto.randomUUID()}`, proof: "A".repeat(43),
};
const headers = { Authorization: `Basic ${btoa("fixture-product:fixture-only")}`, "Content-Type": "application/json" };
function seedHex() { return Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex"); }

async function localDb() {
  const mf = new Miniflare(convertV4MiniflareOptions({
    script: "export default { fetch: () => new Response(null, { status: 204 }) }",
    modules: true, compatibilityDate: "2026-03-21",
    d1Databases: { IDENTITY: "w5_route_local_identity", DB: "w5_route_local_receipt" },
  }));
  try {
    const db = await mf.getD1Database("DB") as D1Database;
    const identityDb = await mf.getD1Database("IDENTITY") as D1Database;
    const sql = (await readFile(schema, "utf8")).replace(/^--.*$/gmu, "");
    await db.batch(sql.split(";").map(s => s.trim()).filter(Boolean).map(s => db.prepare(s)));
    return { db, identityDb, close: () => mf.dispose() };
  } catch (error) {
    await mf.dispose();
    throw error;
  }
}

function envFor(mode: string, db: D1Database, get = async () => seedHex()) {
  return {
    WORKSPACE_SCOPE_RECEIPT_MODE: mode, WORKSPACE_SCOPE_RECEIPT_DB: db,
    WORKSPACE_SCOPE_RECEIPT_CLIENT_ID: goodClient.clientId,
    WORKSPACE_SCOPE_RECEIPT_KEK: { get },
  };
}

describe("IdP receipt transport is separate from OAuth and fails closed", () => {
  it("default off is a read-only response, unknown tenant/host and off posting never enter issuance", async () => {
    const app = new Hono();
    const issue = vi.fn(async () => null);
    const resolveTenant = vi.fn(async () => null);
    mountWorkspaceScopeReceiptRoutes(app, { oidcHost, issue, resolveTenant, record: () => {} });
    const status = await app.request(root + path + "/status");
    expect(status.headers.get("cache-control")).toBe("no-store");
    expect(status.headers.get(WORKSPACE_RECEIPT_RECOVERY_HEADER)).toBe(WORKSPACE_RECEIPT_RECOVERY_MODE);
    expect(await status.json()).toEqual({ protocol: WORKSPACE_RECEIPT_PROTOCOL, mode: "off", bindingsReady: false });
    expect((await app.request(root + path, { method: "POST", headers, body: JSON.stringify(wire) })).status).toBe(404);
    expect((await app.request(root + "/t/else/scope-receipt/status")).status).toBe(404);
    expect((await app.request("https://auth.example.test" + path + "/status")).status).toBe(404);
    expect((await app.request(root + "/t/ck/token", { method: "POST", headers, body: JSON.stringify(wire) })).status).toBe(404);
    expect(issue).not.toHaveBeenCalled();
    expect(resolveTenant).not.toHaveBeenCalled();
  });

  it("requires the dedicated D1 and a valid independent reference; prepared can check but cannot mint", async () => {
    const h = await localDb();
    try {
      const clients = new MemoryClientRepository([goodClient]);
      const revocations = { isRevoked: async () => false };
      const config = { platformRoot: "example.test", identityDb: h.identityDb, clients, revocations };
      const key = seedHex();
      const healthy = envFor("prepared", h.db, async () => key);
      const runtime = createWorkspaceScopeReceiptRuntime({ ...config, env: healthy });
      const app = new Hono();
      const issue = vi.fn(async () => null);
      mountWorkspaceScopeReceiptRoutes(app, { runtime, oidcHost, issue, resolveTenant: async () => "ck-test", record: () => {} });
      expect(await (await app.request(root + path + "/status")).json()).toMatchObject({ mode: "prepared", bindingsReady: true });
      expect((await app.request(root + path, { method: "POST", headers, body: JSON.stringify(wire) })).status).toBe(404);
      expect(issue).not.toHaveBeenCalled();

      for (const env of [
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: key }, // no versioned plaintext secret_text binding
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: { get: async () => "bad" } },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: { get: async () => { throw new Error("removed fixture secret"); } } },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_DB: h.identityDb },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_MODE: "accidental" },
      ]) {
        expect(await createWorkspaceScopeReceiptRuntime({ ...config, env }).status("ck-test")).toBe(false);
      }
      const wrongUrlClient = new MemoryClientRepository([{ ...goodClient, claimHookUrl: "https://l.example.test.invalid/api/internal/idp/default-scope" }]);
      expect(await createWorkspaceScopeReceiptRuntime({ ...config, clients: wrongUrlClient, env: healthy }).status("ck-test")).toBe(false);
      await h.db.prepare("CREATE TABLE tenants (x INT)").run();
      expect(await runtime.status("ck-test")).toBe(false);
    } finally { await h.close(); }
  });

  it("dials only the linked Origin, with no redirect or source token/proof in the proof request", async () => {
    const h = await localDb();
    try {
      let reply = Response.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "local-rev-2" });
      const transport = vi.fn(async (_url: URL, _init: RequestInit) => reply.clone());
      const runtime = createWorkspaceScopeReceiptRuntime({
        env: envFor("enabled", h.db), platformRoot: "example.test", identityDb: h.identityDb,
        clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false }, transport,
      });
      const app = new Hono();
      const outcomes: string[] = [];
      let isRecovery = false;
      let illegalMint = false;
      mountWorkspaceScopeReceiptRoutes(app, {
        runtime, oidcHost, resolveTenant: async () => "ck-test",
        record(outcome) { outcomes.push(outcome); },
        issue: async (_c, _request, options) => {
          isRecovery = options.envelope.recoveryOnly === true;
          const revision = await options.readCurrentWorkspaceRevision({
            tenant: "ck-test", subject: "fixture-user", db: "ws_local", access: "participant",
          });
          if (revision !== "local-rev-2") return null;
          return {
            kind: "success", clientId: goodClient.clientId, mode: "workspace", tenantId: "ck-test", userId: "fixture-user",
            receiptSource: illegalMint ? "minted" : "replayed", response: { access_token: "synthetic-result", scope: "openid", token_type: "Bearer", expires_in: 7 },
          };
        },
      });
      const post = (data: unknown, h = headers) => app.request(root + path, { method: "POST", headers: h, body: JSON.stringify(data) });
      expect((await post({ ...wire, refresh_token: "unexpected" })).status).toBe(400);
      expect((await post({ ...wire, recover_only: false })).status).toBe(400);
      expect((await post(wire, { ...headers, Authorization: "Bearer browser-token" })).status).toBe(401);
      expect(transport).not.toHaveBeenCalled();
      const good = await post({ ...wire, recover_only: true });
      expect(good.status).toBe(200);
      expect(isRecovery).toBe(true);
      expect(good.headers.get(WORKSPACE_RECEIPT_RECOVERY_HEADER)).toBe(WORKSPACE_RECEIPT_RECOVERY_MODE);
      expect(good.headers.get("x-workspace-scope-receipt-protocol")).toBe(WORKSPACE_RECEIPT_PROTOCOL);
      expect(good.headers.get("cache-control")).toBe("no-store");
      expect(await good.json()).not.toHaveProperty("refresh_token");
      expect(outcomes).toEqual(["replayed"]);
      const [url, init] = transport.mock.calls[0]!;
      expect(url.toString()).toBe("https://l.example.test/api/internal/idp/workspace-receipt-authority");
      expect(init.redirect).toBe("manual");
      expect(JSON.parse(String(init.body))).toEqual({
        operationId: wire.operation_id, subject: "fixture-user", database: "ws_local", role: "participant",
        sourceDigest: await sha256Base64Url(wire.subject_token),
      });
      reply = new Response(null, { status: 302, headers: { Location: "https://else.example.test/" } });
      expect((await post(wire)).status).toBe(400);
      expect(transport).toHaveBeenCalledTimes(2); // no follow-up request on redirection
      reply = Response.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "local-rev-2" });
      illegalMint = true;
      expect((await post({ ...wire, recover_only: true })).status).toBe(503);
      expect(outcomes).toEqual(["replayed", "rejected", "rejected"]);
    } finally { await h.close(); }
  });

  it("the pinned Workerd Secrets Store binding reads the current entry, and stops reading after deletion", async () => {
    const mf = new Miniflare(convertV4MiniflareOptions({
      modules: true, compatibilityDate: "2026-03-21",
      script: `export default { async fetch(request, env) {
        try {
          const value = await env.KEK.get();
          const encoded = new TextEncoder().encode(value);
          const digest = await crypto.subtle.digest("SHA-256", encoded);
          return new Response(btoa(String.fromCharCode(...new Uint8Array(digest))));
        } catch { return new Response(null, { status: 503 }); }
      }}`,
      secretsStoreSecrets: { KEK: { store_id: "local-w5-store", secret_name: "local-w5-seal" } },
    }));
    try {
      const admin = (await mf.getSecretsStoreSecretAPI("KEK"))();
      const value1 = seedHex(), value2 = seedHex();
      const id = await admin.create(value1);
      const read = () => mf.dispatchFetch("https://fixture.local/get") as Promise<Response>;
      const first = await read();
      expect(first.status).toBe(200);
      const digest1 = await first.text();
      expect(digest1.length).toBe(44);
      const updatedId = await admin.update(value2, id);
      const second = await read();
      expect(second.status).toBe(200);
      const digest2 = await second.text();
      expect(digest2).not.toBe(digest1);
      await admin.delete(updatedId);
      expect((await read()).status).toBe(503);
      expect(await importScopeReceiptSeal(null)).toBeNull();
    } finally { await mf.dispose(); }
  }, 15_000);
});
