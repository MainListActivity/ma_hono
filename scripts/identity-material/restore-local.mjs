// Offline only: no credentials for Cloudflare, no remote destination.
import { spawnSync } from "node:child_process";
import { createDecipheriv, createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { createReadStream, promises as fs } from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const SHA = /^[0-9a-f]{64}$/;
const OBJECT = /^idp-d1-[0-9]{8}T[0-9]{6}Z\.sql\.age$/;
const ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,143}$/;
const mode = { mode: 0o600, flag: "wx" };
process.umask(0o077);
const check = (condition) => { if (!condition) throw new Error("invalid_recovery_set"); };
const digest = async file => {
  const h = createHash("sha256");
  for await (const chunk of createReadStream(file)) h.update(chunk);
  return h.digest("hex");
};
const sha = data => createHash("sha256").update(data).digest("hex");

async function main() {
  const [age, ageIdentity, encryptedMaterials, expectedMaterialsSha, d1Archive, expectedD1Sha,
         restoredDb, outputDir, ...extra] = process.argv.slice(2);
  check(!extra.length && [age, ageIdentity, encryptedMaterials, d1Archive, restoredDb, outputDir]
    .every(p => typeof p === "string" && path.isAbsolute(p)));
  check(SHA.test(expectedMaterialsSha) && SHA.test(expectedD1Sha) && OBJECT.test(path.basename(d1Archive)));
  const parent = await fs.lstat(path.dirname(outputDir));
  check(parent.isDirectory() && (parent.mode & 0o077) === 0 && parent.uid === process.getuid());
  check(await digest(encryptedMaterials) === expectedMaterialsSha && await digest(d1Archive) === expectedD1Sha);
  const decrypted = spawnSync(age, ["--decrypt", "--identity", ageIdentity, encryptedMaterials],
    { stdio: ["ignore", "pipe", "ignore"], timeout: 10000, maxBuffer: 256 * 1024 });
  check(decrypted.status === 0 && !decrypted.error);
  let bundle;
  try { bundle = JSON.parse(decrypted.stdout.toString("utf8")); }
  finally { decrypted.stdout.fill(0); }
  check(bundle.version === 1 && bundle.d1_snapshot.object === path.basename(d1Archive) &&
    bundle.d1_snapshot.sha256 === expectedD1Sha &&
    new Date(bundle.exported_at).toISOString() === bundle.exported_at &&
    Array.isArray(bundle.signing_keys) && bundle.signing_keys.length > 0 && bundle.signing_keys.length <= 16);

  const db = new DatabaseSync(restoredDb, { readOnly: true });
  let rows, totpCount = 0;
  const totp = bundle.totp_encryption_key_b64 === null ? null : Buffer.from(bundle.totp_encryption_key_b64, "base64");
  if (totp) check(totp.length === 32 && totp.toString("base64") === bundle.totp_encryption_key_b64);
  try {
    check(db.prepare("PRAGMA quick_check").all().every(row => row.quick_check === "ok"));
    check(db.prepare("PRAGMA foreign_key_check").all().length === 0);
    rows = db.prepare(`SELECT tenant_id,kid,private_key_ref AS ref,public_jwk,status,retire_at
      FROM signing_keys WHERE status IN ('active','prepublished') OR
      (status = 'overlap' AND retire_at > ?)`).all(bundle.exported_at)
      .map(row => ({ ...row, public_jwk: JSON.parse(row.public_jwk) }));
    // Format used by ma_hono's TOTP adapter: base64url(IV || ciphertext || GCM tag).
    for (const { secret_encrypted: value } of db.prepare("SELECT secret_encrypted FROM totp_credentials").iterate()) {
      check(totp && typeof value === "string" && /^[A-Za-z0-9_-]+$/.test(value));
      const packed = Buffer.from(value, "base64url");
      check(packed.length > 28);
      const decipher = createDecipheriv("aes-256-gcm", totp, packed.subarray(0, 12));
      decipher.setAuthTag(packed.subarray(-16));
      const plaintext = decipher.update(packed.subarray(12, -16));
      try { decipher.final().fill(0); } finally { plaintext.fill(0); }
      totpCount++;
    }
  } finally { db.close(); }
  const stamp = data => JSON.stringify([...data].sort((a, b) => a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0)
    .map(r => [r.tenant_id,r.kid,r.ref,r.public_jwk.alg,r.public_jwk.kty,r.public_jwk.n,r.public_jwk.e,r.status,r.retire_at]));
  const fingerprint = sha(stamp(rows));
  check(fingerprint === bundle.signer_metadata_sha256 && fingerprint === sha(stamp(bundle.signing_keys)));
  const probe = randomBytes(32);
  for (const row of bundle.signing_keys) {
    check(ID.test(row.tenant_id) && ID.test(row.kid) && row.ref === `signing-keys/${row.tenant_id}/${row.kid}.json`);
    const key = createPrivateKey({ key: row.private_jwk, format: "jwk" });
    const pub = createPublicKey({ key: row.public_jwk, format: "jwk" });
    check(verify("RSA-SHA256", probe, pub, sign("RSA-SHA256", probe, key)));
  }
  // All validations above complete before any output. 'wx' plus a new directory never overwrite materials.
  await fs.mkdir(outputDir, { mode: 0o700 });
  try {
    for (const row of bundle.signing_keys) {
      const dest = path.join(outputDir, row.ref);
      await fs.mkdir(path.dirname(dest), { mode: 0o700, recursive: true });
      await fs.writeFile(dest, JSON.stringify(row.private_jwk), mode);
    }
    if (totp) await fs.writeFile(path.join(outputDir, "totp-encryption-key"), totp, mode);
  } catch (error) {
    await fs.rm(outputDir, { force: true, recursive: true });
    throw error;
  } finally { totp?.fill(0); }
  console.log(JSON.stringify({ stage: "isolated_materials_prepared", signer_count: rows.length,
    public_signatures: "verified", totp_rows_authenticated: totpCount, d1_metadata: "match", totp_key: totp ? "present" : "not_enrolled" }));
}

try { await main(); } catch { console.error("identity_material_restore_failed"); process.exitCode = 1; }
