import type { JWK } from "jose";

export const MAX_RECOVERY_SIGNERS = 16;
const KEY_JSON_BYTES = 8192;
const AGE_X25519_RECIPIENT = /^age1[023456789acdefghjklmnpqrstuvwxyz]{58}$/;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,143}$/;
export const TOTP_MATERIAL_REF = "totp-encryption-key";

export type D1SnapshotRef = { object: string; sha256: string };
export interface RecoverySigner {
  tenant_id: string;
  kid: string;
  ref: string;
  public_jwk: JWK;
  status: "active" | "prepublished" | "overlap";
  retire_at: string | null;
}
export type RecoveryInventory = {
  signing_keys: RecoverySigner[];
  has_totp_credentials: boolean;
};

interface RecoveryObject {
  etag: string;
  size: number;
  arrayBuffer(): Promise<ArrayBuffer>;
}
interface RecoveryBucket {
  get(ref: string): Promise<RecoveryObject | null>;
  head(ref: string): Promise<{ etag: string; size: number } | null>;
}

const assert = (value: unknown): void => {
  if (!value) throw new Error("identity_material_export_invariant");
};
const encode = new TextEncoder();
const decode = new TextDecoder("utf-8", { fatal: true });
const b64u = (value: unknown) => typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value);
const sortRows = (rows: RecoverySigner[]) =>
  [...rows].sort((a, b) => a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0);
const stamp = (rows: RecoverySigner[]) => JSON.stringify(sortRows(rows).map(row => [
  row.tenant_id, row.kid, row.ref, row.public_jwk.alg, row.public_jwk.kty,
  row.public_jwk.n, row.public_jwk.e, row.status, row.retire_at
]));

export async function signerMetadataSha256(rows: RecoverySigner[]) {
  return Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", encode.encode(stamp(rows)))),
                    byte => byte.toString(16).padStart(2, "0")).join("");
}

export const createIdentityMaterialExport = ({
  inventory, bucket, recipient, now = () => new Date()
}: {
  inventory: () => Promise<RecoveryInventory>;
  bucket: RecoveryBucket;
  recipient: string;
  now?: () => Date;
}) => {
  return async (snapshot: D1SnapshotRef): Promise<Uint8Array> => {
    assert(/^idp-d1-[0-9]{8}T[0-9]{6}Z\.sql\.age$/.test(snapshot.object));
    assert(/^[a-f0-9]{64}$/.test(snapshot.sha256));
    assert(AGE_X25519_RECIPIENT.test(recipient));
    const { Encrypter } = await import("age-encryption");
    const enc = new Encrypter();
    enc.addRecipient(recipient); // Checked before reading any material; never supplied in the request.

    const before = await inventory();
    const rows = sortRows(before.signing_keys);
    assert(rows.length > 0 && rows.length <= MAX_RECOVERY_SIGNERS);
    assert(new Set(rows.map(row => row.ref)).size === rows.length);
    const fingerprint = await signerMetadataSha256(rows);
    const keys = await Promise.all(rows.map(async row => {
      assert(SAFE_ID.test(row.tenant_id) && SAFE_ID.test(row.kid));
      assert(row.ref === `signing-keys/${row.tenant_id}/${row.kid}.json`);
      const pub = row.public_jwk;
      assert(pub.kid === row.kid && pub.kty === "RSA" && pub.alg === "RS256" &&
             !("d" in pub) && b64u(pub.n) && b64u(pub.e));
      const object = await bucket.get(row.ref);
      if (!object || object.size <= 0 || object.size > KEY_JSON_BYTES) {
        throw new Error("identity_material_export_invariant");
      }
      const bytes = new Uint8Array(await object.arrayBuffer());
      try {
        assert(bytes.byteLength === object.size);
        const key = JSON.parse(decode.decode(bytes)) as JWK;
        assert(key.kid === row.kid && key.alg === "RS256" && key.kty === "RSA" &&
               key.n === pub.n && key.e === pub.e &&
               [key.d, key.p, key.q, key.dp, key.dq, key.qi].every(b64u));
        // Export only the RSA material needed by the signer, not arbitrary object properties.
        const private_jwk = { kty: key.kty, kid: key.kid, alg: key.alg, n: key.n, e: key.e,
          d: key.d, p: key.p, q: key.q, dp: key.dp, dq: key.dq, qi: key.qi };
        return { ...row, public_jwk: { kty: pub.kty, kid: pub.kid, alg: pub.alg, use: "sig",
                                     n: pub.n, e: pub.e },
                 etag: object.etag, private_jwk };
      } finally {
        bytes.fill(0);
      }
    }));

    const totp = await bucket.get(TOTP_MATERIAL_REF);
    let encodedTotp: string | null = null;
    if (totp) {
      assert(totp.size === 32);
      const bytes = new Uint8Array(await totp.arrayBuffer());
      try {
        assert(bytes.byteLength === 32);
        encodedTotp = btoa(String.fromCharCode(...bytes));
      } finally {
        bytes.fill(0);
      }
    } else {
      // Do not use the normal TOTP loader, which creates a new key on absence.
      assert(!before.has_totp_credentials);
    }

    const after = await inventory();
    assert(stamp(after.signing_keys) === stamp(rows) &&
           before.has_totp_credentials === after.has_totp_credentials);
    const verified = await Promise.all([
      ...keys.map(({ ref, etag }) => bucket.head(ref).then(object => object?.etag === etag)),
      bucket.head(TOTP_MATERIAL_REF).then(object =>
        totp === null ? object === null : object?.etag === totp.etag && object.size === 32)
    ]);
    assert(verified.every(Boolean));
    // The D1 snapshot reference is supplied by the operator, not attested by this Worker.
    const plaintext = encode.encode(JSON.stringify({
      version: 1, exported_at: now().toISOString(), d1_snapshot: snapshot,
      signer_metadata_sha256: fingerprint, signing_keys: keys,
      totp_encryption_key_b64: encodedTotp, totp_etag: totp?.etag ?? null
    }));
    try {
      return await enc.encrypt(plaintext);
    } finally {
      plaintext.fill(0);
    }
  };
};

export type IdentityMaterialExport = ReturnType<typeof createIdentityMaterialExport>;
export const readExportRecipient = (env: Record<string, unknown>): string | null =>
  env.IDENTITY_EXPORT_ENABLED === "true" &&
  typeof env.IDENTITY_EXPORT_AGE_RECIPIENT === "string" &&
  AGE_X25519_RECIPIENT.test(env.IDENTITY_EXPORT_AGE_RECIPIENT)
    ? env.IDENTITY_EXPORT_AGE_RECIPIENT : null;
