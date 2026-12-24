import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { decodeJwt, exportJWK, generateKeyPair, SignJWT } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { sweepWorkspaceScopeReceipts } from "../../src/app/workspace-scope-receipts";
import { createD1WorkspaceScopeReceiptStore } from "../../src/adapters/db/drizzle/workspace-scope-receipt-store";
import { MemoryAccessTokenClaimsRepository } from "../../src/adapters/db/memory/memory-access-token-claims-repository";
import { MemoryClientRepository } from "../../src/adapters/db/memory/memory-client-repository";
import { MemoryUserRepository } from "../../src/adapters/db/memory/memory-user-repository";
import type { Client } from "../../src/domain/clients/types";
import type { SigningKeySigner } from "../../src/domain/keys/signer";
import type { SigningKeyMaterial } from "../../src/domain/keys/types";
import type { ResolvedIssuerContext } from "../../src/domain/tenants/types";
import { issueScopeToken, type ScopeTokenResult, type WorkspaceScopeReceiptOptions } from "../../src/domain/tokens/token-service";
import { importScopeReceiptSeal, SCOPE_RECEIPT_WINDOW_MS, type ScopeReceiptEnvelope, type WorkspaceScopeReceiptStore } from "../../src/domain/tokens/workspace-scope-receipt";
import type { User } from "../../src/domain/users/types";
import { sha256Base64Url } from "../../src/lib/hash";

const require = createRequire(import.meta.url);
const requireWrangler = createRequire(require.resolve("wrangler/package.json"));
const { Miniflare, convertV4MiniflareOptions } = requireWrangler("miniflare");
const schema = new URL("../../workers/w5-scope-receipts/migrations/0001_init.sql", import.meta.url);
const tenantId = "workspace-receipt-test";
const issuer = "https://scope.example.test/t/fixture";
const audience = "https://app.example.test";
const clientId = "test-scope-client";
const clientSecret = "synthetic-client-secret";
const caller = { authorizationHeader: `Basic ${btoa(`${clientId}:${clientSecret}`)}`, requestedClientId: null, requestedClientSecret: null };
const claims = { db: "ws_fixture", ac: "participant", RL: ["Editor"] };
const issuerContext: ResolvedIssuerContext = {
  tenant: { id: tenantId, slug: "fixture", displayName: "Fixture", status: "active", issuers: [] },
  issuer, issuerPathPrefix: "/t/fixture", source: "platform_path", requestHost: "scope.example.test",
};
type LocalKey = ReturnType<typeof localKey> extends Promise<infer Value> ? Value : never;
let sourceKey: LocalKey;
let ticketKey: LocalKey;

function latch() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}

async function localKey(kid: string, status: SigningKeyMaterial["key"]["status"]) {
  const pair = await generateKeyPair("RS256", { extractable: true });
  const material: SigningKeyMaterial = {
    key: { id: kid, tenantId, kid, alg: "RS256", kty: "RSA", status,
      publicJwk: { ...await exportJWK(pair.publicKey), kid, alg: "RS256", use: "sig" } },
    privateJwk: { ...await exportJWK(pair.privateKey), kid, alg: "RS256" },
  };
  return { material, privateKey: pair.privateKey };
}

beforeAll(async () => {
  [sourceKey, ticketKey] = await Promise.all([localKey("local-source", "overlap"), localKey("local-issued", "active")]);
});

function envelope(created = Date.now(), id = crypto.randomUUID()): ScopeReceiptEnvelope {
  return {
    operationId: `${created}.${id}`,
    proof: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("base64url"),
  };
}

async function localD1(persist?: string, initialize = true, worker?: {
  script: string; bindings: Record<string, string>;
}) {
  const mf = new Miniflare(convertV4MiniflareOptions({
    script: "export default { fetch: () => new Response(null, { status: 204 }) }",
    modules: true,
    compatibilityDate: "2026-03-21",
    ...worker,
    d1Databases: { DB: "w5_workspace_scope_receipt_local_test" },
    ...(persist === undefined ? {} : { resourcePersistencePath: persist }),
  }));
  try {
    const db = await mf.getD1Database("DB") as D1Database;
    if (initialize) {
      const sql = (await readFile(schema, "utf8")).replace(/^--.*$/gmu, "");
      await db.batch(sql.split(";").map(s => s.trim()).filter(Boolean).map(s => db.prepare(s)));
    }
    return { db, close: () => mf.dispose(), store: createD1WorkspaceScopeReceiptStore(db),
      dispatch: (url: string, init: RequestInit) => mf.dispatchFetch(url, init) as Promise<Response> };
  } catch (err) {
    await mf.dispose();
    throw err;
  }
}

async function fixture(clientPatch: Partial<Client> = {}) {
  const users: User[] = ["one", "two"].map(id => ({
    id, tenantId, email: `${id}@example.test`, emailVerified: true, username: null, displayName: id,
    status: "active", kind: "human", createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
  }));
  const userRepository = new MemoryUserRepository({ users });
  const client: Client = {
    id: "test-client-row", tenantId, clientId, clientName: "Fixture", applicationType: "web",
    grantTypes: ["authorization_code"], redirectUris: ["https://app.example.test/callback"],
    responseTypes: ["code"], tokenEndpointAuthMethod: "client_secret_basic",
    clientSecretHash: await sha256Base64Url(clientSecret),
    trustLevel: "first_party_trusted", consentPolicy: "skip", clientProfile: "spa", accessTokenAudience: audience,
    ...clientPatch,
  };
  const revoked = new Set<string>();
  let secret: string | null = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
  let mintCount = 0;
  let revision: string | { revision: string; workspaceReadOnly: true } | null = "rev-1";
  let signingHook = async () => {};
  let allowTicketKey = true;
  let clockShift = 0;
  const signer: SigningKeySigner = {
    async ensureActiveSigningKeyMaterial() {
      mintCount++;
      await signingHook();
      if (!allowTicketKey) throw new Error("synthetic key revoked");
      return ticketKey.material;
    },
    async loadActiveSigningKeyMaterial() { return allowTicketKey ? ticketKey.material : null; },
    async listVerificationKeys() {
      return [sourceKey.material.key, ...(allowTicketKey ? [ticketKey.material.key] : [])];
    },
  };
  const base = {
    issuerContext, userRepository, signer,
    accessTokenClaimsRepository: new MemoryAccessTokenClaimsRepository(),
    clientRepository: new MemoryClientRepository([client]),
  };
  const original = async (subject = "one", lifetime = 120) => {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({ client_id: clientId, scope: "openid", jti: crypto.randomUUID() })
      .setProtectedHeader({ kid: sourceKey.material.key.kid, alg: "RS256" })
      .setIssuer(issuer).setAudience(audience).setSubject(subject).setIssuedAt(now).setExpirationTime(now + lifetime)
      .sign(sourceKey.privateKey);
  };
  return {
    original,
    user: users[0]!,
    mintCount: () => mintCount,
    setRevision: (next: typeof revision) => { revision = next; },
    setSigningHook: (hook: () => Promise<void>) => { signingHook = hook; },
    revokeTicketKey: () => { allowTicketKey = false; },
    setClockShift: (delta: number) => { clockShift = delta; },
    setSealSecret: (next: string | null) => { secret = next; },
    revoke: async (token: string) => { revoked.add(await sha256Base64Url(token)); },
    call: (store: WorkspaceScopeReceiptStore, op: ScopeReceiptEnvelope, subjectToken: string, overrides = {}) => {
      const workspaceReceipt: WorkspaceScopeReceiptOptions = {
        expectedClientId: clientId, store, envelope: op, resolveSeal: () => importScopeReceiptSeal(secret),
        readCurrentWorkspaceRevision: async () => revision,
        revocations: { isRevoked: async (hash) => revoked.has(hash) },
        now: () => Date.now() + clockShift,
      };
      return issueScopeToken({ ...base, workspaceReceipt, request: { ...caller, claims, subjectToken, ...overrides } });
    },
    legacy: (subjectToken: string) => issueScopeToken({ ...base, request: { ...caller, claims, subjectToken } }),
  };
}

function success(result: ScopeTokenResult) {
  if (result.kind !== "success") throw new Error(`Synthetic scope receipt failed: ${result.status}/${result.error}`);
  return result;
}

// Negative assertions never dump raw synthetic tickets if a test regresses.
function verdict(result: ScopeTokenResult) {
  return result.kind === "error" ? {
    kind: result.kind, status: result.status, error: result.error,
  } : { kind: result.kind };
}

async function count(db: D1Database): Promise<number> {
  return (await db.prepare("SELECT count(*) FROM workspace_scope_receipt").first<number>("count(*)")) ?? 0;
}

describe("dormant workspace scope receipts on real local D1, with genuine synthetic signing", () => {
  it("an unauthorized reverse check cannot reserve or sign, but the legacy scope request still works", async () => {
    const h = await localD1();
    try {
      const f = await fixture();
      const source = await f.original();
      f.setRevision(null); // Origin 401 or loss of live authority; both fail closed.
      expect(verdict(await f.call(h.store, envelope(), source))).toEqual({
        kind: "error", status: 400, error: "invalid_grant",
      });
      expect(f.mintCount()).toBe(0);
      expect(await count(h.db)).toBe(0);
      const legacy = success(await f.legacy(source));
      expect(decodeJwt(legacy.response.access_token)).toMatchObject(claims);
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(0);
    } finally { await h.close(); }
  });

  it("a configured legacy hook is never a W5 authority, yet still does not change the ordinary scope endpoint", async () => {
    const h = await localD1();
    try {
      const f = await fixture({
        claimHookUrl: "https://else.example.test/fixture",
        claimHookAuthHeaderName: "Authorization", claimHookAuthHeaderValue: "Bearer local-only",
      });
      const source = await f.original();
      expect(verdict(await f.call(h.store, envelope(), source))).toEqual({
        kind: "error", status: 401, error: "invalid_client",
      });
      expect(f.mintCount()).toBe(0);
      expect(await count(h.db)).toBe(0);
      expect(decodeJwt(success(await f.legacy(source)).response.access_token)).toMatchObject(claims);
      expect(f.mintCount()).toBe(1);
    } finally { await h.close(); }
  });

  it("Origin replay goes to primary read only: missing and incomplete receipt don't claim or sign", async () => {
    const h = await localD1();
    const finish = latch(), started = latch();
    try {
      const f = await fixture();
      const op = envelope();
      const recovery = { ...op, recoveryOnly: true } as const;
      const source = await f.original();
      const withoutWrite = {
        read: h.store.read,
        reserve: async () => { throw new Error("unexpected signing reservation"); },
        complete: async () => { throw new Error("unexpected publication"); },
      };
      expect(verdict(await f.call(withoutWrite, recovery, source))).toMatchObject({ kind: "error", status: 503 });
      expect(await count(h.db)).toBe(0);
      expect(f.mintCount()).toBe(0);

      f.setSigningHook(async () => { started.resolve(); await finish.promise; });
      const pending = f.call(h.store, op, source);
      await started.promise;
      expect(verdict(await f.call(withoutWrite, recovery, source))).toMatchObject({ kind: "error", status: 503 });
      expect(await count(h.db)).toBe(1);
      expect(f.mintCount()).toBe(1);
      finish.resolve();
      const first = success(await pending);
      const recovered = success(await f.call(withoutWrite, recovery, source));
      expect(recovered.receiptSource).toBe("replayed");
      expect(recovered.response.access_token === first.response.access_token).toBe(true);
      expect(f.mintCount()).toBe(1);
      f.setRevision("removed");
      expect(verdict(await f.call(withoutWrite, recovery, source))).toMatchObject({ kind: "error", status: 400 });
      expect(f.mintCount()).toBe(1);
    } finally { finish.resolve(); await h.close(); }
  }, 15_000);

  it("claims once under concurrency, rejects in-progress, then recovers the same token after Workerd restart", async () => {
    const persist = await mkdtemp(join(tmpdir(), "w5-receipt-d1-"));
    let first: Awaited<ReturnType<typeof localD1>> | undefined;
    let second: Awaited<ReturnType<typeof localD1>> | undefined;
    const initial = latch();
    const resume = latch();
    try {
      first = await localD1(persist);
      const f = await fixture();
      const op = envelope(), source = await f.original();
      f.setSigningHook(async () => { initial.resolve(); await resume.promise; });
      const running = f.call(first.store, op, source);
      await initial.promise;
      const another = createD1WorkspaceScopeReceiptStore(first.db);
      await expect(f.call(another, op, source).then(verdict)).resolves.toMatchObject({ kind: "error", status: 503 });
      expect(f.mintCount()).toBe(1);
      resume.resolve();
      const issued = success(await running);
      expect(issued.receiptSource).toBe("minted");
      const rows = await first.db.prepare("SELECT * FROM workspace_scope_receipt").all();
      expect(rows.results).toHaveLength(1);
      const raw = JSON.stringify(rows.results);
      expect(raw.includes(issued.response.access_token)).toBe(false);
      expect(raw.includes(op.proof)).toBe(false);
      expect(raw.includes(source)).toBe(false);
      expect(raw.includes("ws_fixture")).toBe(false);
      await first.close(); first = undefined;
      second = await localD1(persist, false);
      expect(await count(second.db)).toBe(1);
      f.setClockShift(-1_000);
      const beforeReplay = Math.floor(Date.now() / 1000);
      const skewed = success(await f.call(second.store, op, source));
      expect(skewed.response.expires_in).toBeLessThanOrEqual(Number(decodeJwt(issued.response.access_token).exp) - beforeReplay);
      f.setClockShift(2_000);
      const recovered = success(await f.call(second.store, op, source));
      expect(recovered.receiptSource).toBe("replayed");
      expect(recovered.response.access_token === issued.response.access_token).toBe(true);
      expect(recovered.response.expires_in).toBeLessThan(issued.response.expires_in);
      expect(decodeJwt(recovered.response.access_token).exp === decodeJwt(issued.response.access_token).exp).toBe(true);
      expect(f.mintCount()).toBe(1);
      expect(await count(second.db)).toBe(1);
    } finally {
      resume.resolve();
      await first?.close(); await second?.close();
      await rm(persist, { recursive: true, force: true });
    }
  }, 15_000);

  it("runs the full signing and encryption path inside Workerd and recovers after the Worker itself restarts", async () => {
    const persist = await mkdtemp(join(tmpdir(), "w5-receipt-worker-"));
    let first: Awaited<ReturnType<typeof localD1>> | undefined;
    let second: Awaited<ReturnType<typeof localD1>> | undefined;
    try {
      const { build } = requireWrangler("esbuild");
      const bundle = await build({
        entryPoints: [fileURLToPath(new URL("../fixtures/workspace-scope-receipt-worker.ts", import.meta.url))],
        bundle: true, write: false, format: "esm", platform: "browser", target: "es2022",
      });
      const worker = {
        script: bundle.outputFiles[0].text as string,
        bindings: { W5_FIXTURE_KEYS: JSON.stringify([sourceKey.material, ticketKey.material]), W5_FIXTURE_SEAL: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex") },
      };
      const source = await (await fixture()).original();
      const body = JSON.stringify({ subjectToken: source, envelope: envelope() });
      const call = (h: Awaited<ReturnType<typeof localD1>>) => h.dispatch("https://fixture.local/op", {
        method: "POST", headers: { "Content-Type": "application/json" }, body,
      });
      first = await localD1(persist, true, worker);
      const response = await call(first);
      expect(response.status).toBe(200);
      const published = await response.json() as { receiptSource: string; signingCalls: number; ticketDigest: string };
      expect(published.receiptSource).toBe("minted");
      expect(published.signingCalls).toBe(1);
      await first.close(); first = undefined;

      second = await localD1(persist, false, worker);
      const replay = await call(second);
      expect(replay.status).toBe(200);
      const recovered = await replay.json() as typeof published;
      expect(recovered.receiptSource).toBe("replayed");
      expect(recovered.signingCalls).toBe(0);
      expect(recovered.ticketDigest === published.ticketDigest).toBe(true);
      expect(await count(second.db)).toBe(1);
    } finally {
      await first?.close(); await second?.close();
      await rm(persist, { recursive: true, force: true });
    }
  }, 15_000);

  it("recovers after losing the commit acknowledgement, but never takes over unfinished claims", async () => {
    const persist = await mkdtemp(join(tmpdir(), "w5-receipt-crash-"));
    let h = await localD1(persist);
    try {
      const f = await fixture();
      const source = await f.original();
      const op = envelope();
      const acknowledged = await f.call({
        ...h.store,
        async complete(receipt) {
          if (!await h.store.complete(receipt)) throw new Error("Fixture did not commit");
          throw new Error("Simulated lost durable acknowledgement");
        },
      }, op, source);
      expect(verdict(acknowledged)).toMatchObject({ kind: "error", status: 503 });
      const published = success(await f.call(h.store, op, source));
      expect(published.receiptSource).toBe("replayed");
      expect(f.mintCount()).toBe(1);

      const unfinalized = envelope();
      const uncertain = await f.call({
        ...h.store,
        async complete() {
          throw new Error("Simulated process loss before committing its signature");
        },
      }, unfinalized, source);
      expect(verdict(uncertain)).toMatchObject({ kind: "error", status: 503 });
      await h.close();
      h = await localD1(persist, false);
      expect(await f.call(createD1WorkspaceScopeReceiptStore(h.db), unfinalized, source).then(verdict)).toMatchObject({
        kind: "error", status: 503,
      });
      expect(f.mintCount()).toBe(2); // Exactly one attempt per different ID.
      const neverMinted = envelope();
      const lostClaim = await f.call({
        ...h.store,
        async reserve(receipt) {
          if (!await h.store.reserve(receipt)) throw new Error("Fixture did not reserve");
          throw new Error("Simulated process loss immediately after reservation");
        },
      }, neverMinted, source);
      expect(verdict(lostClaim)).toMatchObject({ kind: "error", status: 503 });
      expect(await f.call(h.store, neverMinted, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(f.mintCount()).toBe(2);
    } finally {
      await h.close();
      await rm(persist, { recursive: true, force: true });
    }
  }, 10_000);

  it("rejects a swapped account, session, proof, workspace, role, or confidential client credentials", async () => {
    const h = await localD1();
    try {
      const f = await fixture();
      const op = envelope(), source = await f.original();
      await f.call(h.store, op, source).then(success);
      const checks = [
        () => f.call(h.store, op, source, { authorizationHeader: "Basic invalid" }),
        async () => f.call(h.store, op, await f.original("two")),
        async () => f.call(h.store, op, await f.original("one")), // New source JWT, same subject.
        () => f.call(h.store, { ...op, proof: envelope().proof }, source),
        () => f.call(h.store, op, source, { claims: { ...claims, db: "ws_other" } }),
        () => f.call(h.store, op, source, { claims: { ...claims, ac: "admin", RL: ["Owner"] } }),
        () => f.call(h.store, envelope(), source, { claims: { ...claims, db: "_system" } }),
        () => f.call(h.store, envelope(), source, { claims: { ...claims, RL: ["Owner"] } }),
      ];
      for (const check of checks) expect(await check().then(verdict)).toMatchObject({ kind: "error" });
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(1);
      const normal = success(await f.legacy(source));
      expect(normal.receiptSource).toBeUndefined();
      expect(f.mintCount()).toBe(2);
      expect(await count(h.db)).toBe(1);
    } finally { await h.close(); }
  }, 10_000);

  it("does not recover after account changes, original or issued token revocation, or issued-key removal", async () => {
    const h = await localD1();
    try {
      for (const failure of ["account", "source-revoked", "issued-revoked", "key-revoked", "rejoined"] as const) {
        const f = await fixture();
        const op = envelope(), source = await f.original();
        const issued = success(await f.call(h.store, op, source));
        if (failure === "account") f.user.status = "disabled";
        if (failure === "source-revoked") await f.revoke(source);
        if (failure === "issued-revoked") await f.revoke(issued.response.access_token);
        if (failure === "key-revoked") f.revokeTicketKey(); // The source key is still valid.
        if (failure === "rejoined") f.setRevision("rev-2");
        expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error" });
        expect(f.mintCount()).toBe(1);
      }
    } finally { await h.close(); }
  }, 10_000);

  it("issues and recovers a Viewer receipt only for the current trusted administrator decision", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), source = await f.original(), ownerOp = envelope(), viewerOp = envelope();
      const admin = (role: string) => ({ claims: { db: claims.db, ac: "admin", RL: [role] } });
      success(await f.call(h.store, ownerOp, source, admin("Owner")));
      expect(verdict(await f.call(h.store, viewerOp, source, admin("Viewer")))).toMatchObject({ status: 400 });
      // A role change is significant even when membership revision did not change.
      f.setRevision({ revision: "rev-1", workspaceReadOnly: true });
      expect(verdict(await f.call(h.store, { ...ownerOp, recoveryOnly: true }, source, admin("Owner")))).toMatchObject({ status: 400 });
      const viewer = success(await f.call(h.store, viewerOp, source, admin("Viewer")));
      expect(decodeJwt(viewer.response.access_token)).toMatchObject({ ac: "admin", db: claims.db, RL: ["Viewer"] });
      const replay = success(await f.call(h.store, { ...viewerOp, recoveryOnly: true }, source, admin("Viewer")));
      expect(replay.receiptSource).toBe("replayed");
      expect(replay.response.access_token === viewer.response.access_token).toBe(true);
      expect(verdict(await f.call(h.store, envelope(), source))).toMatchObject({ status: 400 });
      f.setRevision("rev-1");
      expect(verdict(await f.call(h.store, { ...viewerOp, recoveryOnly: true }, source, admin("Viewer")))).toMatchObject({ status: 400 });
      expect(decodeJwt(success(await f.call(h.store, envelope(), source, admin("Owner"))).response.access_token).RL).toEqual(["Owner"]);
    } finally { await h.close(); }
  }, 10_000);

  it("checks the database role again before handing over a newly signed receipt", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), source = await f.original();
      f.setSigningHook(async () => { f.setRevision({ revision: "rev-1", workspaceReadOnly: true }); });
      expect(verdict(await f.call(h.store, envelope(), source, {
        claims: { db: claims.db, ac: "admin", RL: ["Owner"] },
      }))).toMatchObject({ status: 400 });
    } finally { await h.close(); }
  });

  it("does not recover an Owner ticket after live authority falls back to a participant", async () => {
    const h = await localD1();
    try {
      const f = await fixture();
      const op = envelope(), source = await f.original();
      const admin = { claims: { db: "ws_fixture", ac: "admin", RL: ["Owner"] } };
      f.setRevision("active-admin-revision");
      const issued = success(await f.call(h.store, op, source, admin));
      expect(decodeJwt(issued.response.access_token).ac).toBe("admin");
      f.setRevision("downgraded-participant-revision");
      expect(await f.call(h.store, op, source, admin).then(verdict)).toMatchObject({ kind: "error" });
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error" });
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(1);
    } finally { await h.close(); }
  }, 10_000);

  it("revalidates current permissions after issuance if they change before delivery", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), op = envelope(), source = await f.original();
      f.setSigningHook(async () => { f.setRevision(null); });
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 400 });
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 400 });
      expect(f.mintCount()).toBe(1);
    } finally { await h.close(); }
  });

  it("does not re-sign for a malformed capsule or decrypt a capsule copied from another operation", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), source = await f.original();
      const op1 = envelope(), op2 = envelope();
      await f.call(h.store, op1, source).then(success);
      const first = await h.db.prepare("SELECT receipt_key, capsule FROM workspace_scope_receipt")
        .first<{receipt_key: string; capsule: string}>();
      if (first === null) throw new Error("Fixture receipt not found");
      await f.call(h.store, op2, source).then(success);
      await h.db.prepare("UPDATE workspace_scope_receipt SET capsule = ? WHERE receipt_key != ?")
        .bind(first.capsule, first.receipt_key).run();
      expect(await f.call(h.store, op2, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      await h.db.prepare("UPDATE workspace_scope_receipt SET capsule = 'invalid' WHERE receipt_key = ?")
        .bind(first.receipt_key).run();
      expect(await f.call(h.store, op1, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(f.mintCount()).toBe(2);
    } finally { await h.close(); }
  }, 10_000);

  it("needs a separate seal before reserving; rotation never makes an old ID mint again", async () => {
    const h = await localD1();
    try {
      const f = await fixture();
      const op = envelope(), source = await f.original();
      f.setSealSecret(null);
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      f.setSealSecret("not-an-independent-key");
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(f.mintCount()).toBe(0);
      expect(await count(h.db)).toBe(0);

      const generation1 = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
      const generation2 = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
      f.setSealSecret(generation1);
      await f.call(h.store, op, source).then(success);
      const before = await h.db.prepare("SELECT receipt_key, binding, capsule FROM workspace_scope_receipt").all();
      f.setSealSecret(generation2);
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(await h.db.prepare("SELECT receipt_key, binding, capsule FROM workspace_scope_receipt").all())
        .toMatchObject({ results: before.results });
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(1);
      await f.call(h.store, envelope(), source).then(success);
      expect(f.mintCount()).toBe(2);
    } finally { await h.close(); }
  }, 10_000);

  it("does not return a ticket if the active seal changes before delivery", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), op = envelope(), source = await f.original();
      f.setSigningHook(async () => {
        f.setSealSecret(Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex"));
      });
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error", status: 503 });
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(1);
    } finally { await h.close(); }
  }, 10_000);

  it("stores the earlier original JWT expiry, refuses recovery after it, and doesn't re-sign", async () => {
    const h = await localD1();
    try {
      const f = await fixture();
      const source = await f.original("one", 15);
      const op = envelope();
      const issued = success(await f.call(h.store, op, source));
      const originalExpiry = decodeJwt(source).exp!;
      expect(decodeJwt(issued.response.access_token).exp).toBe(originalExpiry);
      expect(await h.db.prepare("SELECT expires_at_ms FROM workspace_scope_receipt").first("expires_at_ms"))
        .toBe(originalExpiry * 1_000);

      // Advance the primary's tested expiry boundary independently of the JS clock.
      await h.db.prepare("UPDATE workspace_scope_receipt_clock SET floor_ms = ? WHERE id = 1")
        .bind(originalExpiry * 1_000).run();
      expect(await f.call(h.store, op, source).then(verdict)).toMatchObject({ kind: "error" });
      expect(await h.store.collectExpired()).toBe(1);
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(0);
    } finally { await h.close(); }
  }, 10_000);

  it("keeps an immutable expiry even after D1 cleanup and a clock movement", async () => {
    const h = await localD1();
    try {
      const f = await fixture(), source = await f.original();
      const created = Date.now(), op = envelope(created);
      await f.call(h.store, op, source).then(success);
      expect(await f.call(h.store, envelope(created + 8_000), source).then(verdict)).toMatchObject({ kind: "error", status: 400 });
      expect(await f.call(h.store, envelope(created - 70_000), source).then(verdict)).toMatchObject({ kind: "error", status: 400 });

      // Advance the trusted cleanup floor, then simulate application clock
      // being back within the old ID's window after its row was removed.
      await h.db.prepare("UPDATE workspace_scope_receipt_clock SET floor_ms = ? WHERE id = 1")
        .bind(created + SCOPE_RECEIPT_WINDOW_MS).run();
      expect(await h.store.collectExpired()).toBe(1);
      expect(await count(h.db)).toBe(0);
      expect(await f.call(createD1WorkspaceScopeReceiptStore(h.db), op, source).then(verdict)).toMatchObject({ kind: "error" });
      expect(f.mintCount()).toBe(1);
      expect(await count(h.db)).toBe(0);
    } finally { await h.close(); }
  });
});

describe("scheduled W5 cleanup on a dedicated local D1", () => {
  it("does not query the disabled/wrong database, and only removes expired rows once", async () => {
    const receipts = await localD1();
    const identity = await localD1(undefined, false);
    try {
      // Distinct synthetic rows; no token or real key enters the D1 fixture.
      const old = "a".repeat(43);
      const active = "b".repeat(43);
      const now = Date.now();
      for (const [id, expiry] of [[old, now - 30_000], [active, now + 120_000]] as const) {
        await receipts.db.prepare("INSERT INTO workspace_scope_receipt (receipt_key, binding, expires_at_ms) VALUES (?, ?, ?)")
          .bind(id, id, expiry).run();
      }
      const env = { DB: identity.db, WORKSPACE_SCOPE_RECEIPT_DB: receipts.db,
        WORKSPACE_SCOPE_RECEIPT_MODE: "prepared" };
      await expect(sweepWorkspaceScopeReceipts({ ...env, WORKSPACE_SCOPE_RECEIPT_MODE: "off" }))
        .resolves.toEqual({ result: "off" });
      await expect(sweepWorkspaceScopeReceipts({ ...env, DB: receipts.db }))
        .resolves.toEqual({ result: "binding_unavailable" });
      await expect(sweepWorkspaceScopeReceipts({ ...env, WORKSPACE_SCOPE_RECEIPT_DB: identity.db }))
        .resolves.toEqual({ result: "binding_unavailable" });
      expect(await receipts.store.oldestExpiredAgeMs()).toBeGreaterThan(29_000);
      await expect(sweepWorkspaceScopeReceipts(env))
        .resolves.toEqual({ result: "ok", removed: 1, oldestExpiredAgeMs: null });
      await expect(sweepWorkspaceScopeReceipts(env))
        .resolves.toEqual({ result: "ok", removed: 0, oldestExpiredAgeMs: null });
      await expect(receipts.db.prepare("SELECT receipt_key FROM workspace_scope_receipt").first("receipt_key"))
        .resolves.toBe(active);
    } finally {
      await Promise.all([receipts.close(), identity.close()]);
    }
  }, 15_000);
});
