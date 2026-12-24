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
import { createW5ReadinessObserver } from "../../src/app/workspace-receipt-readiness-log";

const require = createRequire(import.meta.url);
const requireWrangler = createRequire(require.resolve("wrangler/package.json"));
const { Miniflare, convertV4MiniflareOptions } = requireWrangler("miniflare");
const { build } = requireWrangler("esbuild");
const schema = new URL("../../workers/w5-scope-receipts/migrations/0001_init.sql", import.meta.url);
const oidcHost = "o.maplayer.top";
const root = `https://${oidcHost}`;
const path = "/t/ck/scope-receipt";
const authority = "https://l.maplayer.top/api/internal/idp/workspace-receipt-authority";
const originSecret = "fixture-origin-proof-only";
const accepted = () => new Response(null, {
  status: 204, headers: { "X-Workspace-Scope-Receipt-Protocol": WORKSPACE_RECEIPT_PROTOCOL },
});
const goodClient: Client = {
  id: "w5-test-id", tenantId: "ck-test", clientId: "fixture-product", clientName: "Local Fixture",
  applicationType: "web", grantTypes: ["authorization_code"], redirectUris: ["https://l.example.test/callback"],
  responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic",
  clientSecretHash: "synthetic-client-hash", trustLevel: "first_party_trusted", consentPolicy: "skip",
  clientProfile: "spa", accessTokenAudience: "https://l.example.test",
  claimHookUrl: null, claimHookAuthHeaderName: null, claimHookAuthHeaderValue: null,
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

function envFor(mode: string, db: D1Database, key = seedHex()) {
  return {
    WORKSPACE_SCOPE_RECEIPT_MODE: mode, WORKSPACE_SCOPE_RECEIPT_DB: db,
    WORKSPACE_SCOPE_RECEIPT_CLIENT_ID: goodClient.clientId,
    WORKSPACE_SCOPE_RECEIPT_KEK: key,
    WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: originSecret,
  };
}
const bound = (fetch: (request: Request) => Promise<Response>) => ({
  WORKSPACE_SCOPE_RECEIPT_AUTHORITY: { fetch },
});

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

  it("requires dedicated D1, a seal and the separate Origin credential; prepared can check but cannot mint", async () => {
    const h = await localDb();
    try {
      const clients = new MemoryClientRepository([goodClient]);
      const revocations = { isRevoked: async () => false };
      const transport = vi.fn(async (_request: Request) => accepted());
      const config = { platformRoot: "maplayer.top", identityDb: h.identityDb, clients, revocations };
      const key = seedHex();
      const healthy = { ...envFor("prepared", h.db, key), ...bound(transport) };
      const runtime = createWorkspaceScopeReceiptRuntime({ ...config, env: healthy });
      const app = new Hono();
      const issue = vi.fn(async () => null);
      mountWorkspaceScopeReceiptRoutes(app, { runtime, oidcHost, issue, resolveTenant: async () => "ck-test", record: () => {} });
      expect(await (await app.request(root + path + "/status")).json()).toMatchObject({ mode: "prepared", bindingsReady: true });
      expect((await app.request(root + path, { method: "POST", headers, body: JSON.stringify(wire) })).status).toBe(404);
      expect(issue).not.toHaveBeenCalled();
      expect(transport).toHaveBeenCalledTimes(1);
      const [request] = transport.mock.calls[0]!;
      expect(request.url).toBe(authority);
      expect(request.method).toBe("GET");
      expect(request.redirect).toBe("manual");
      expect(request.cache).toBe("no-store");
      expect(request.body).toBeNull();
      expect(request.headers.get("Authorization")).toBe(`Bearer ${originSecret}`);

      for (const env of [
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: undefined },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: "g".repeat(64) },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: key + "\n" },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_KEK: { get: async () => key } },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_DB: h.identityDb },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_MODE: "accidental" },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: undefined },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: originSecret + "\n" },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: "short" },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: key },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_AUTHORITY: undefined },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_AUTHORITY: "https://else.example.test/authority" },
        { ...healthy, WORKSPACE_SCOPE_RECEIPT_AUTHORITY: { fetch: "not-a-binding" } },
      ]) {
        expect(await createWorkspaceScopeReceiptRuntime({ ...config, env }).status("ck-test")).toBe(false);
      }
      const registeredHook = new MemoryClientRepository([{ ...goodClient,
        claimHookUrl: "https://else.example.test/authority", claimHookAuthHeaderName: "Authorization",
        claimHookAuthHeaderValue: "Bearer unsolicited-fixture",
      }]);
      expect(await createWorkspaceScopeReceiptRuntime({ ...config, clients: registeredHook, env: healthy }).status("ck-test")).toBe(false);
      expect(await createWorkspaceScopeReceiptRuntime({ ...config, platformRoot: "else.example.test", env: healthy }).status("ck-test")).toBe(false);
      expect(await runtime.status("other-tenant")).toBe(false);
      expect(transport).toHaveBeenCalledTimes(1);
      await h.db.prepare("CREATE TABLE tenants (x INT)").run();
      expect(await runtime.status("ck-test")).toBe(false);
    } finally { await h.close(); }
  });

  it("does not use a public fallback for a missing or malformed binding", async () => {
    const h = await localDb();
    const internet = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("no-public-fallback"));
    try {
      const make = (binding: unknown) => createWorkspaceScopeReceiptRuntime({
        env: { ...envFor("enabled", h.db), WORKSPACE_SCOPE_RECEIPT_AUTHORITY: binding },
        platformRoot: "maplayer.top", identityDb: h.identityDb,
        clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false },
      });
      for (const binding of [undefined, null, authority, { fetch: null }]) {
        const runtime = make(binding);
        expect(await runtime.status("ck-test")).toBe(false);
        expect(runtime.options("ck-test", { ...wire, claims: { db: "ws_local", ac: "participant", RL: ["Editor"] } })).toBeNull();
      }
      const failed = make(bound(async () => { throw Error("binding-error"); }).WORKSPACE_SCOPE_RECEIPT_AUTHORITY);
      expect(await failed.status("ck-test")).toBe(false);
      expect(internet).not.toHaveBeenCalled();
    } finally { internet.mockRestore(); await h.close(); }
  });

  it("accepts admin Viewer only on the authenticated route and reads the explicit decision from the bound service", async () => {
    const h = await localDb();
    try {
      const runtime = createWorkspaceScopeReceiptRuntime({
        env: { ...envFor("enabled", h.db), ...bound(async () => Response.json({
          protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "rev-local", workspace_read_only: true,
        })) }, platformRoot: "maplayer.top", identityDb: h.identityDb,
        clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false },
      });
      const app = new Hono(); let verified = 0;
      mountWorkspaceScopeReceiptRoutes(app, { runtime, oidcHost, resolveTenant: async () => "ck-test", record() {},
        issue: async (_c, _r, options) => {
          expect(await options.readCurrentWorkspaceRevision({
            tenant: "ck-test", subject: "fixture-user", db: "ws_local", access: "admin",
          })).toEqual({ revision: "rev-local", workspaceReadOnly: true });
          verified++;
          return { kind: "success", clientId: goodClient.clientId, mode: "workspace", tenantId: "ck-test", userId: "fixture-user",
            receiptSource: "minted", response: { access_token: "synthetic-result", scope: "openid", token_type: "Bearer", expires_in: 7 } };
        },
      });
      const post = (ac: string, checkHeaders = headers) => app.request(root + path, { method: "POST", headers: checkHeaders,
        body: JSON.stringify({ ...wire, claims: { db: "ws_local", ac, RL: ["Viewer"] } }) });
      expect((await post("participant")).status).toBe(400);
      expect((await post("admin", { ...headers, Authorization: "Bearer browser-token" })).status).toBe(401);
      expect(verified).toBe(0);
      expect((await post("admin")).status).toBe(200);
      expect(verified).toBe(1);
    } finally { await h.close(); }
  });

  it("dials only the linked Origin, with no redirect or source token/proof in the proof request", async () => {
    const h = await localDb();
    try {
      let reply = Response.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "local-rev-2" });
      const transport = vi.fn(async (_request: Request) => reply.clone());
      const runtime = createWorkspaceScopeReceiptRuntime({
        env: { ...envFor("enabled", h.db), ...bound(transport) }, platformRoot: "maplayer.top", identityDb: h.identityDb,
        clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false },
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
      const [request] = transport.mock.calls[0]!;
      expect(request.url).toBe(authority);
      expect(request.method).toBe("POST");
      expect(request.redirect).toBe("manual");
      expect(request.cache).toBe("no-store");
      expect(request.headers.get("Authorization")).toBe(`Bearer ${originSecret}`);
      expect(await request.json()).toEqual({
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

  it("coalesces authenticated status probes, expires cached readiness and never relies on it for POST", async () => {
    const h = await localDb();
    const now = vi.spyOn(Date, "now");
    const start = Date.now();
    now.mockImplementation(() => start);
    try {
      let currentSecret = originSecret;
      const transport = vi.fn(async (request: Request) => {
        if (request.headers.get("Authorization") !== `Bearer ${currentSecret}`) {
          return new Response(null, { status: 401 });
        }
        return request.method === "GET" ? accepted() : Response.json({
          protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "fixture-revision",
        });
      });
      const config = {
        env: { ...envFor("enabled", h.db), ...bound(transport) }, platformRoot: "maplayer.top", identityDb: h.identityDb,
        clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false },
      };
      const make = () => createWorkspaceScopeReceiptRuntime(config);
      expect(await Promise.all([make().status("ck-test"), make().status("ck-test"), make().status("ck-test")]))
        .toEqual([true, true, true]);
      expect(transport).toHaveBeenCalledTimes(1);
      currentSecret = "rotated-fixture-origin-proof";
      expect(await make().status("ck-test")).toBe(true); // Last known probe, not current permission.
      const app = new Hono();
      let signed = 0;
      mountWorkspaceScopeReceiptRoutes(app, {
        runtime: make(), oidcHost, resolveTenant: async () => "ck-test", record: () => {},
        async issue(_context, _request, options) {
          const revision = await options.readCurrentWorkspaceRevision({
            tenant: "ck-test", subject: "fixture-user", db: "ws_local", access: "participant",
          });
          if (revision !== null) signed++;
          return null;
        },
      });
      expect((await app.request(root + path, {
        method: "POST", headers, body: JSON.stringify({ ...wire, recover_only: true }),
      })).status).toBe(400);
      expect(signed).toBe(0);
      expect(transport.mock.calls.map(([request]) => [request.url, request.method]))
        .toEqual([[authority, "GET"], [authority, "POST"]]);

      // The live 401 proves the snapshot stale immediately, even before TTL.
      expect(await make().status("ck-test")).toBe(false);
      expect(transport).toHaveBeenCalledTimes(3);
      now.mockImplementation(() => start + 5_001);
      expect(await make().status("ck-test")).toBe(false);
      expect(transport).toHaveBeenCalledTimes(4);

      // Changing the Worker secret bypasses a cached rejection; changing
      // request targets cannot, because both probe methods pin the URL.
      const changed = createWorkspaceScopeReceiptRuntime({
        ...config, env: { ...config.env, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: currentSecret },
      });
      expect(await changed.status("ck-test")).toBe(true);
      expect(transport).toHaveBeenCalledTimes(5);
    } finally { now.mockRestore(); await h.close(); }
  });

  it("treats wrong credential, redirects, generic health or network failure as not ready", async () => {
    const h = await localDb();
    try {
      for (const reply of [
        new Response(null, { status: 401 }), new Response(null, { status: 204 }),
        Response.json({ ready: true }),
        new Response(null, { status: 302, headers: { Location: "https://else.example.test" } }),
        new Error("synthetic timeout"),
      ]) {
        const transport = vi.fn(async (_request: Request) => {
          if (reply instanceof Error) throw reply;
          return reply;
        });
        const r = createWorkspaceScopeReceiptRuntime({
          env: { ...envFor("prepared", h.db), ...bound(transport) }, platformRoot: "maplayer.top", identityDb: h.identityDb,
          clients: new MemoryClientRepository([goodClient]), revocations: { isRevoked: async () => false },
        });
        expect(await r.status("ck-test")).toBe(false);
        expect(transport).toHaveBeenCalledTimes(1);
        expect(transport.mock.calls[0]![0].url).toBe(authority);
        expect(transport.mock.calls[0]![0].redirect).toBe("manual");
      }
    } finally { await h.close(); }
  });

  it("uses the real Workerd Worker-to-Worker binding for both checks, without going to public fetch", async () => {
    const calls: Array<{ pathOk: boolean; method: string }> = [];
    const unexpectedPublicFetch = vi.fn(async () => new Response(null, { status: 418 }));
    let downstream: "matched" | "unauthorized" | "redirect" | "slow" = "matched";
    const script = (await build({
      stdin: {
        resolveDir: process.cwd(),
        contents: `
          import { createWorkspaceScopeReceiptRuntime } from "./src/app/workspace-scope-receipts.ts";
          export default { async fetch(request, env) {
            const runtime = createWorkspaceScopeReceiptRuntime({
              env, identityDb: env.IDENTITY, platformRoot: "maplayer.top",
              clients: { findByClientId: async () => JSON.parse(env.FIXTURE_CLIENT) },
              revocations: { isRevoked: async () => false },
            });
            if (request.method === "GET") return Response.json(await runtime.status("ck-test"));
            const options = runtime.options("ck-test", await request.json());
            return Response.json(await options?.readCurrentWorkspaceRevision({
              tenant: "ck-test", subject: "fixture-user", db: "ws_local", access: "participant",
            }) ?? null);
          } };
        `,
      },
      bundle: true, write: false, format: "esm", platform: "browser", target: "es2022",
    })).outputFiles[0].text;
    const mf = new Miniflare(convertV4MiniflareOptions({
      workers: [
        {
          name: "ma-auth-test", script, modules: true, compatibilityDate: "2026-03-21",
          bindings: {
            WORKSPACE_SCOPE_RECEIPT_MODE: "enabled", WORKSPACE_SCOPE_RECEIPT_KEK: seedHex(),
            WORKSPACE_SCOPE_RECEIPT_CLIENT_ID: goodClient.clientId,
            WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: originSecret,
            FIXTURE_CLIENT: JSON.stringify(goodClient),
          },
          d1Databases: { IDENTITY: "w5_binding_identity", WORKSPACE_SCOPE_RECEIPT_DB: "w5_binding_receipts" },
          serviceBindings: { WORKSPACE_SCOPE_RECEIPT_AUTHORITY: "surreal-ck-hono-edge" },
          outboundService: unexpectedPublicFetch,
        },
        {
          name: "surreal-ck-hono-edge", modules: true, compatibilityDate: "2025-01-01",
          script: "export default { fetch(request, env) { return env.INSPECT.fetch(request); } }",
          outboundService: unexpectedPublicFetch,
          serviceBindings: {
            INSPECT: async (request: Request) => {
              calls.push({ pathOk: request.url === authority, method: request.method });
              const decision = downstream;
              if (decision === "slow") await new Promise(resolve => setTimeout(resolve, 2_000));
              if (decision === "redirect") {
                return new Response(null, { status: 302, headers: { Location: "https://fixture.invalid/redirect" } });
              }
              if (request.headers.get("Authorization") !== `Bearer ${originSecret}` || decision === "unauthorized") {
                return new Response(null, { status: 401 });
              }
              return request.method === "GET" && request.body === null ? accepted()
                : Response.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, revision: "synthetic-bound-revision" });
            },
          },
        },
      ],
    }));
    try {
      const db = await mf.getD1Database("WORKSPACE_SCOPE_RECEIPT_DB", "ma-auth-test") as D1Database;
      const sql = (await readFile(schema, "utf8")).replace(/^--.*$/gmu, "");
      await db.batch(sql.split(";").map(s => s.trim()).filter(Boolean).map(s => db.prepare(s)));
      const status = async () => (await mf.dispatchFetch(root + path + "/status")).json();
      const proof = async () => (await mf.dispatchFetch(root + path, {
        method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(wire),
      })).json();
      expect(await Promise.all(Array.from({ length: 6 }, status))).toEqual(Array(6).fill(true));
      expect(calls).toEqual([{ pathOk: true, method: "GET" }]);
      expect(await proof()).toBe("synthetic-bound-revision");
      downstream = "unauthorized";
      expect(await proof()).toBeNull(); // cached ready cannot override real 401
      downstream = "slow";
      expect(await status()).toBe(false); // new GET would otherwise return a valid 204 after the deadline
      downstream = "redirect";
      expect(await proof()).toBeNull();
      expect(calls.map(call => call.method)).toEqual(["GET", "POST", "POST", "GET", "POST"]);
      expect(calls.every(call => call.pathOk)).toBe(true);
      expect(unexpectedPublicFetch).not.toHaveBeenCalled();
    } finally { await mf.dispose(); }
  }, 15_000);

  it("explains each pre-dispatch rejection, worker call and cached outcome without changing the status response", async () => {
    const h = await localDb();
    try {
      const privateMarker = "never-log-fixture-env-or-response";
      const clientRepo = new MemoryClientRepository([goodClient]);
      const transport = vi.fn(async (_request: Request) => new Response(privateMarker, { status: 404 }));
      const env = { ...envFor("prepared", h.db), ...bound(transport) };
      const config = {
        env, platformRoot: "maplayer.top", identityDb: h.identityDb,
        clients: clientRepo, revocations: { isRevoked: async () => false },
      };
      const withService = (fetch: (request: Request) => Promise<Response>) => ({ env: { ...env, ...bound(fetch) } });
      const output: string[] = [];
      const begin = createW5ReadinessObserver(line => output.push(line));
      const inspect = async (
        overrides: Omit<Partial<typeof config>, "env"> & { env?: Record<string, unknown> }, wanted: string,
        transportPath: "not_dispatched" | "fresh" | "cached" = "not_dispatched",
        tenant: () => Promise<string | null> = async () => "ck-test",
        expectedReady = false,
      ) => {
        const lines: string[] = [];
        const app = new Hono();
        const request = new Request(root + path + "/status");
        const trace = createW5ReadinessObserver(line => lines.push(line))(request, "prepared");
        const runtime = createWorkspaceScopeReceiptRuntime({ ...config, ...overrides });
        mountWorkspaceScopeReceiptRoutes(app, {
          runtime, oidcHost, resolveTenant: tenant, issue: async () => { throw Error(privateMarker); },
          record: () => {}, trace,
        });
        const response = await app.fetch(request);
        expect(response.status).toBe(200);
        expect(response.headers.get("cache-control")).toBe("no-store");
        expect(await response.json()).toEqual({ protocol: WORKSPACE_RECEIPT_PROTOCOL, mode: "prepared", bindingsReady: expectedReady });
        const actual = lines.map(line => JSON.parse(line));
        expect(actual.map(row => row.stage)).toEqual(transportPath === "fresh" ? ["received", "dispatch", "result"] : ["received", "result"]);
        expect(actual.at(-1)).toMatchObject({ stage: "result", category: wanted, probe: transportPath });
        expect(lines.join("\n")).not.toContain(privateMarker);
      };
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_DB: h.identityDb } }, "db_binding_aliased");
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_KEK: privateMarker } }, "seal_config_rejected");
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: undefined } }, "authority_credential_missing");
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: privateMarker + "\n" } }, "authority_credential_rejected");
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_AUTHORITY: undefined } }, "authority_service_unavailable");
      await inspect({}, "tenant_read_failed", "not_dispatched", async () => { throw Error(privateMarker); });
      await inspect({}, "tenant_unresolved", "not_dispatched", async () => null);
      await inspect({ clients: new MemoryClientRepository([]) }, "client_missing");
      await inspect({ clients: new MemoryClientRepository([{ ...goodClient, trustLevel: "third_party" }]) }, "client_rejected");
      const lookup = vi.spyOn(clientRepo, "findByClientId").mockRejectedValueOnce(new Error(privateMarker));
      await inspect({}, "client_read_failed");
      lookup.mockRestore();
      await h.db.prepare("CREATE TABLE users (id TEXT)").run();
      await inspect({}, "receipt_schema_rejected");
      await h.db.prepare("DROP TABLE users").run();
      await inspect({ env: { ...env, WORKSPACE_SCOPE_RECEIPT_DB: {
        withSession() { throw Error(privateMarker); },
      } } }, "receipt_schema_read_failed");
      const key = vi.spyOn(crypto.subtle, "importKey").mockRejectedValueOnce(new Error(privateMarker));
      await inspect({}, "seal_import_failed");
      key.mockRestore();
      expect(transport).not.toHaveBeenCalled();

      await inspect({}, "probe_not_found", "fresh");
      await inspect({}, "probe_not_found", "cached");
      expect(transport).toHaveBeenCalledTimes(1);
      await inspect(withService(async () => { throw Error(privateMarker); }), "probe_transport_failed", "fresh");
      await inspect(withService(async request => new Promise((_resolve, reject) => {
        request.signal.addEventListener("abort", () => reject(new Error(privateMarker)), { once: true });
      })), "probe_timeout", "fresh");
      await inspect(withService(async () => new Response(null, { status: 204 })), "probe_protocol_rejected", "fresh");
      await inspect(withService(async () => new Response(null, { status: 302, headers: { Location: "https://fixture.invalid" } })), "probe_redirect_rejected", "fresh");
      await inspect(withService(async () => new Response(privateMarker, { status: 401 })), "probe_unauthorized", "fresh");
      await inspect(withService(async () => new Response(privateMarker, { status: 530 })), "probe_upstream_error", "fresh");
      await inspect(withService(async () => accepted()), "probe_verified", "fresh", undefined, true);
      expect(begin(new Request(root + path, { method: "POST" }), "prepared")).toBeUndefined();
      expect(output).toEqual([]);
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
