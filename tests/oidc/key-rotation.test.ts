import { createRequire } from "node:module";
import { createLocalJWKSet, exportJWK, generateKeyPair, importJWK, jwtVerify, SignJWT } from "jose";
import { drizzle } from "drizzle-orm/d1";
import { expect, it, vi } from "vitest";
import { D1KeyRotationStore } from "../../src/adapters/db/drizzle/key-rotation-store";
import { D1KeyRepository, D1SigningKeyBootstrapper } from "../../src/adapters/db/drizzle/runtime";
import { buildJwks } from "../../src/domain/keys/jwks";
import { createKeyRotation, MIN_KEY_CACHE_SECONDS } from "../../src/domain/keys/rotation";
import { createSigningKeySigner } from "../../src/domain/keys/signer";

const require = createRequire(import.meta.url);
const requireWrangler = createRequire(require.resolve("wrangler/package.json"));
const { Miniflare, convertV4MiniflareOptions } = requireWrangler("miniflare");

const tenant = "synthetic";
const issuer = "https://oidc.example.test/t/synthetic";
const start = Date.parse("2026-01-01T00:00:00.000Z");
const maxTtl = 100 * 3600;

it("atomically changes signing keys with real D1 and verifies overlap, expiry, and immediate fresh-JWKS revocation", async () => {
  const mf = new Miniflare(convertV4MiniflareOptions({
    script: "export default { fetch: () => new Response(null, { status: 204 }) }",
    modules: true, d1Databases: { DB: "key-rotation-test" }
  }));
  try {
    const binding = await mf.getD1Database("DB") as D1Database;
    await binding.batch([
      binding.prepare(`CREATE TABLE signing_keys (
        id TEXT PRIMARY KEY, tenant_id TEXT, kid TEXT NOT NULL UNIQUE, alg TEXT NOT NULL,
        kty TEXT NOT NULL, public_jwk TEXT NOT NULL, private_key_ref TEXT, status TEXT NOT NULL,
        activated_at TEXT, retire_at TEXT, created_at TEXT NOT NULL)`),
      binding.prepare(`CREATE TABLE client_auth_method_policies (
        tenant_id TEXT NOT NULL, password_token_ttl_seconds INTEGER NOT NULL,
        magic_link_token_ttl_seconds INTEGER NOT NULL, passkey_token_ttl_seconds INTEGER NOT NULL,
        google_token_ttl_seconds INTEGER NOT NULL, apple_token_ttl_seconds INTEGER NOT NULL,
        facebook_token_ttl_seconds INTEGER NOT NULL, wechat_token_ttl_seconds INTEGER NOT NULL)`),
      binding.prepare("INSERT INTO client_auth_method_policies VALUES (?, 360000, 3600, 3600, 3600, 3600, 3600, 3600)")
        .bind(tenant)
    ]);
    const db = drizzle(binding);
    const r2 = new Map<string, string>();
    const material = {
      async get(ref: string) { return r2.get(ref) ?? null; },
      async put(ref: string, value: string) { r2.set(ref, value); }
    };
    const store = new D1KeyRotationStore(db);
    const repository = new D1KeyRepository(db);
    const boot = new D1SigningKeyBootstrapper(db, material);
    const signer = createSigningKeySigner({
      keyRepository: repository, keyMaterialStore: material,
      bootstrapSigningKey: boot.bootstrapSigningKey.bind(boot)
    });
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(start);
    const rotation = createKeyRotation(store, material);
    const old = await signer.ensureActiveSigningKeyMaterial(tenant);
    const older = await generateKeyPair("RS256", { extractable: true });
    await boot.bootstrapSigningKey({
      tenantId: "other", kid: "other", alg: "RS256", kty: "RSA", privateKeyRef: "other",
      privateJwk: { ...await exportJWK(older.privateKey), kid: "other" },
      publicJwk: { ...await exportJWK(older.publicKey), kid: "other" }
    });
    const jwks = () => buildJwks(repository, tenant);
    const kids = async () => (await jwks()).keys.map(k => k.kid);
    const mint = async () => {
      const active = await signer.ensureActiveSigningKeyMaterial(tenant);
      return new SignJWT({ test: true }).setIssuer(issuer).setProtectedHeader({
        alg: "RS256", kid: active.key.kid
      }).setExpirationTime(Math.floor(Date.now() / 1000) + maxTtl)
        .sign(await importJWK(active.privateJwk, "RS256"));
    };
    const verify = async (jwt: string, date = new Date()) =>
      jwtVerify(jwt, createLocalJWKSet(await jwks()), { issuer, currentDate: date });

    const candidate = await rotation.prepare(tenant);
    expect((await rotation.prepare(tenant)).kid).toBe(candidate.kid);
    expect(candidate.status).toBe("prepublished");
    expect(await kids()).toEqual(expect.arrayContaining([candidate.kid, old.key.kid]));
    expect((await jwks()).keys.every(key => !("d" in key))).toBe(true);
    expect((await signer.loadActiveSigningKeyMaterial(tenant))?.key.kid).toBe(old.key.kid);
    expect(await rotation.activate(tenant, candidate.kid, maxTtl, MIN_KEY_CACHE_SECONDS)).toBe(false);
    const switched = start + MIN_KEY_CACHE_SECONDS * 1000;
    vi.setSystemTime(switched - 1000);
    const oldJwt = await mint();
    vi.setSystemTime(switched);
    expect(await rotation.activate(tenant, candidate.kid, maxTtl - 1, MIN_KEY_CACHE_SECONDS)).toBe(false);
    const staged = (await store.staged(tenant, candidate.kid))!;
    const backup = r2.get(staged.private_key_ref!)!;
    r2.delete(staged.private_key_ref!);
    expect(await rotation.activate(tenant, candidate.kid, maxTtl, MIN_KEY_CACHE_SECONDS)).toBe(false);
    r2.set(staged.private_key_ref!, backup);
    const results = await Promise.all([
      rotation.activate(tenant, candidate.kid, maxTtl, MIN_KEY_CACHE_SECONDS),
      rotation.activate(tenant, candidate.kid, maxTtl, MIN_KEY_CACHE_SECONDS)
    ]);
    expect(results.sort()).toEqual([false, true]);
    expect((await signer.loadActiveSigningKeyMaterial(tenant))?.key.kid).toBe(candidate.kid);
    const newJwt = await mint();
    await expect(verify(oldJwt)).resolves.toMatchObject({ protectedHeader: { kid: old.key.kid } });
    await expect(verify(newJwt)).resolves.toMatchObject({ protectedHeader: { kid: candidate.kid } });
    expect((await repository.listActiveKeysForTenant("other")).map(k => k.kid)).toEqual(["other"]);
    const expiresAt = switched + (maxTtl + MIN_KEY_CACHE_SECONDS) * 1000;
    expect((await store.list(tenant)).find(row => row.kid === old.key.kid)).toMatchObject({
      status: "overlap", retire_at: new Date(expiresAt).toISOString()
    });
    vi.setSystemTime(switched + maxTtl * 1000 - 2000);
    await expect(verify(oldJwt)).resolves.toBeTruthy();
    vi.setSystemTime(expiresAt - 1);
    expect(await kids()).toContain(old.key.kid);
    vi.setSystemTime(expiresAt);
    expect(await kids()).not.toContain(old.key.kid);
    // Earlier verification date intentionally isolates key rejection from JWT expiry.
    await expect(verify(oldJwt, new Date(switched))).rejects.toMatchObject({ code: "ERR_JWKS_NO_MATCHING_KEY" });
    vi.setSystemTime(switched + 1000);

    const staleVerifier = createLocalJWKSet(await jwks());
    expect(await rotation.revoke("other", candidate.kid, null)).toBe(false);
    expect(await rotation.revoke(tenant, candidate.kid, null)).toBe(true);
    expect(await kids()).not.toContain(candidate.kid);
    await expect(verify(newJwt)).rejects.toMatchObject({ code: "ERR_JWKS_NO_MATCHING_KEY" });
    await expect(jwtVerify(newJwt, staleVerifier, { issuer })).resolves.toBeTruthy();
    await expect(signer.ensureActiveSigningKeyMaterial(tenant)).rejects.toThrow("No active signing key");
    expect(await store.list(tenant)).toHaveLength(2);

    const recovery = await rotation.prepare(tenant);
    expect(await rotation.activate(tenant, recovery.kid, maxTtl, MIN_KEY_CACHE_SECONDS)).toBe(false);
    vi.setSystemTime(switched + 1000 + MIN_KEY_CACHE_SECONDS * 1000);
    expect(await rotation.activate(tenant, recovery.kid, maxTtl, MIN_KEY_CACHE_SECONDS)).toBe(true);
    expect((await signer.loadActiveSigningKeyMaterial(tenant))?.key.kid).toBe(recovery.kid);
    await expect(verify(newJwt)).rejects.toMatchObject({ code: "ERR_JWKS_NO_MATCHING_KEY" });
    const emergencyStandby = await rotation.prepare(tenant);
    expect(await rotation.revoke(tenant, recovery.kid, emergencyStandby.kid)).toBe(true);
    expect((await signer.loadActiveSigningKeyMaterial(tenant))?.key.kid).toBe(emergencyStandby.kid);
    expect(await kids()).not.toContain(recovery.kid);
  } finally {
    vi.useRealTimers();
    await mf.dispose();
  }
}, 60_000);
