import { CompactSign, compactVerify, exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import type { KeyMaterialStore } from "./key-material-store";
import type { SigningKeyStatus } from "./types";

export const MIN_KEY_CACHE_SECONDS = 13 * 3600;
export const MIN_KEY_TOKEN_TTL_SECONDS = 24 * 3600;
export const MAX_ROTATION_SECONDS = 10 * 365 * 86400;

export interface KeyRotationRow {
  kid: string;
  alg: string;
  status: SigningKeyStatus;
  published_at: string;
  activated_at: string | null;
  retire_at: string | null;
}

type Candidate = KeyRotationRow & { private_key_ref: string | null; public_jwk: string };

export interface KeyRotationStore {
  list(tenantId: string): Promise<KeyRotationRow[]>;
  staged(tenantId: string, kid?: string): Promise<Candidate | null>;
  stage(tenantId: string, kid: string, ref: string, publicJwk: JWK, at: string): Promise<boolean>;
  activate(tenantId: string, kid: string, at: string, cutoff: string,
           retireAt: string, maxTtl: number): Promise<boolean>;
  revoke(tenantId: string, kid: string, at: string, replacement: string | null): Promise<boolean>;
}

export const createKeyRotation = (store: KeyRotationStore, material: KeyMaterialStore,
                                  now = () => new Date()) => {
  const verifyStaged = async (tenantId: string, kid: string) => {
    const staged = await store.staged(tenantId, kid);
    if (!staged || !staged.private_key_ref) return false;
    const privateJson = await material.get(staged.private_key_ref);
    if (!privateJson) return false;
    const privateJwk = JSON.parse(privateJson) as JWK;
    const publicJwk = JSON.parse(staged.public_jwk) as JWK;
    if (privateJwk.kid !== kid || publicJwk.kid !== kid || !privateJwk.d ||
        privateJwk.kty !== "RSA" || publicJwk.kty !== "RSA" ||
        privateJwk.n !== publicJwk.n || privateJwk.e !== publicJwk.e) return false;
    const probe = await new CompactSign(crypto.getRandomValues(new Uint8Array(32)))
      .setProtectedHeader({ alg: "RS256", kid })
      .sign(await importJWK(privateJwk, "RS256"));
    await compactVerify(probe, await importJWK(publicJwk, "RS256"), { algorithms: ["RS256"] });
    return true;
  };

  return {
    list: (tenantId: string) => store.list(tenantId),
    async prepare(tenantId: string): Promise<KeyRotationRow> {
      const existing = await store.staged(tenantId);
      if (existing) return publicRow(existing);
      const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
      const kid = `rotation-${crypto.randomUUID()}`;
      const ref = `signing-keys/${tenantId}/${kid}.json`;
      const publicJwk = { ...await exportJWK(publicKey), kid, use: "sig", alg: "RS256" };
      const privateJwk = { ...await exportJWK(privateKey), kid, alg: "RS256" };
      // R2 first; a failed/ambiguous D1 commit can leave an unreferenced R2 object,
      // never a published candidate without material. Do not blindly delete it.
      await material.put(ref, JSON.stringify(privateJwk));
      const at = now().toISOString();
      if (await store.stage(tenantId, kid, ref, publicJwk, at)) {
        return { kid, alg: "RS256", status: "prepublished", published_at: at,
                 activated_at: null, retire_at: null };
      }
      const winner = await store.staged(tenantId);
      if (!winner) throw new Error("rotation state changed");
      return publicRow(winner);
    },
    async activate(tenantId: string, kid: string, maxTtl: number, cacheWindow: number) {
      if (!Number.isSafeInteger(maxTtl) || maxTtl < MIN_KEY_TOKEN_TTL_SECONDS ||
          maxTtl > MAX_ROTATION_SECONDS || !Number.isSafeInteger(cacheWindow) ||
          cacheWindow < MIN_KEY_CACHE_SECONDS || cacheWindow > MAX_ROTATION_SECONDS) return false;
      if (!await verifyStaged(tenantId, kid)) return false;
      const at = now().getTime();
      return store.activate(tenantId, kid, new Date(at).toISOString(),
        new Date(at - cacheWindow * 1000).toISOString(),
        new Date(at + (maxTtl + cacheWindow) * 1000).toISOString(), maxTtl);
    },
    async revoke(tenantId: string, kid: string, replacement: string | null) {
      if (replacement !== null && (replacement === kid || !await verifyStaged(tenantId, replacement))) {
        return false;
      }
      return store.revoke(tenantId, kid, now().toISOString(), replacement);
    }
  };
};

const publicRow = (row: Candidate): KeyRotationRow => ({
  kid: row.kid, alg: row.alg, status: row.status, published_at: row.published_at,
  activated_at: row.activated_at, retire_at: row.retire_at
});

export type KeyRotation = ReturnType<typeof createKeyRotation>;
