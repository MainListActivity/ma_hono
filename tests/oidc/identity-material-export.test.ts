import { Decrypter, generateIdentity, identityToRecipient } from "age-encryption";
import { exportJWK, generateKeyPair } from "jose";
import { describe, expect, it, vi } from "vitest";
import {
  createIdentityMaterialExport, readExportRecipient, type RecoveryInventory
} from "../../src/domain/keys/identity-material-export";

const object = "idp-d1-20261215T051500Z.sql.age", sha256 = "a".repeat(64);
const ref = "signing-keys/test-tenant/test-kid.json";
const totp = new Uint8Array(32).fill(7);

const make = async () => {
  const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
  const publicJwk = { ...await exportJWK(publicKey), kid: "test-kid", alg: "RS256", use: "sig" };
  const privateJwk = { ...await exportJWK(privateKey), kid: "test-kid", alg: "RS256" };
  const state: RecoveryInventory = { signing_keys: [{
    tenant_id: "test-tenant", kid: "test-kid", ref, public_jwk: publicJwk,
    status: "active", retire_at: null
  }], has_totp_credentials: true };
  const identity = await generateIdentity(), recipient = await identityToRecipient(identity);
  const etag = "unchanged";
  const objects = new Map([
    [ref, new TextEncoder().encode(JSON.stringify(privateJwk))],
    ["totp-encryption-key", totp]
  ]);
  const bucket = {
    get: vi.fn(async (key: string) => {
      const bytes = objects.get(key);
      return bytes ? { size: bytes.length, etag, arrayBuffer: async () => bytes.slice().buffer as ArrayBuffer } : null;
    }),
    head: vi.fn(async (key: string) => {
      const bytes = objects.get(key);
      return bytes ? { size: bytes.length, etag } : null;
    })
  };
  const inventory = vi.fn(async () => structuredClone(state));
  const run = createIdentityMaterialExport({ inventory, bucket, recipient });
  return { identity, recipient, run, inventory, bucket, objects, privateJwk, state };
};

describe("IdP recovery export", () => {
  it("encrypts with the supplied fixed recipient and binds the D1 archive", async () => {
    const f = await make();
    expect(readExportRecipient({ IDENTITY_EXPORT_AGE_RECIPIENT: f.recipient })).toBeNull();
    expect(readExportRecipient({ IDENTITY_EXPORT_ENABLED: "true", IDENTITY_EXPORT_AGE_RECIPIENT: f.recipient }))
      .toBe(f.recipient);
    const bytes = await f.run({ object, sha256 });
    expect(new TextDecoder().decode(bytes.slice(0, 21))).toBe("age-encryption.org/v1");
    expect(new TextDecoder().decode(bytes)).not.toContain(String(f.privateJwk.d));
    const dec = new Decrypter();
    dec.addIdentity(f.identity);
    const decrypted = JSON.parse(await dec.decrypt(bytes, "text"));
    expect(decrypted).toMatchObject({ d1_snapshot: { object, sha256 }, signing_keys: [
      { tenant_id: "test-tenant", kid: "test-kid", ref, private_jwk: f.privateJwk }
    ], totp_encryption_key_b64: btoa(String.fromCharCode(...totp)) });
    expect(decrypted.signer_metadata_sha256).toMatch(/^[a-f0-9]{64}$/);
  });

  it("fails closed on missing TOTP, signer drift, and R2 generation changes", async () => {
    const f = await make();
    f.objects.delete("totp-encryption-key");
    await expect(f.run({ object, sha256 })).rejects.toThrow("identity_material_export_invariant");
    f.objects.set("totp-encryption-key", totp);
    f.inventory.mockImplementationOnce(async () => f.state).mockImplementationOnce(async () => ({
      ...f.state, signing_keys: []
    }));
    await expect(f.run({ object, sha256 })).rejects.toThrow("identity_material_export_invariant");
    f.bucket.head.mockImplementationOnce(async () => ({ etag: "changed", size: 512 }));
    await expect(f.run({ object, sha256 })).rejects.toThrow("identity_material_export_invariant");
  });

  it("never follows an unexpected D1 object reference", async () => {
    const f = await make();
    f.state.signing_keys[0].ref = "unrelated-object";
    await expect(f.run({ object, sha256 })).rejects.toThrow("identity_material_export_invariant");
    expect(f.bucket.get).not.toHaveBeenCalled();
  });
});
