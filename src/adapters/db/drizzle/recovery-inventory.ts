import type { RecoveryInventory, RecoverySigner } from "../../../domain/keys/identity-material-export";
import { MAX_RECOVERY_SIGNERS } from "../../../domain/keys/identity-material-export";
import type { JWK } from "jose";

export const readRecoveryInventory = async (db: D1Database): Promise<RecoveryInventory> => {
  const now = new Date().toISOString();
  const [signers, totp] = await db.batch<Record<string, unknown>>([
    db.prepare(`SELECT tenant_id, kid, private_key_ref AS ref, public_jwk, status, retire_at
      FROM signing_keys WHERE status IN ('active', 'prepublished')
         OR (status = 'overlap' AND retire_at > ?)
      ORDER BY tenant_id, kid LIMIT ?`).bind(now, MAX_RECOVERY_SIGNERS + 1),
    db.prepare("SELECT 1 FROM totp_credentials LIMIT 1")
  ]);
  if (!signers.success || !totp.success) throw new Error("recovery_inventory_unavailable");
  return {
    signing_keys: signers.results.map((row): RecoverySigner => {
      if (typeof row.tenant_id !== "string" || typeof row.kid !== "string" ||
          typeof row.ref !== "string" || typeof row.public_jwk !== "string" ||
          (row.status !== "active" && row.status !== "prepublished" && row.status !== "overlap") ||
          (row.retire_at !== null && typeof row.retire_at !== "string")) {
        throw new Error("recovery_inventory_invalid");
      }
      return {
        tenant_id: row.tenant_id, kid: row.kid, ref: row.ref,
        public_jwk: JSON.parse(row.public_jwk) as JWK, status: row.status, retire_at: row.retire_at
      };
    }),
    has_totp_credentials: totp.results.length !== 0
  };
};

// Re-read the current allowlist/administrator record on the sensitive path only.
// New bootstrap sessions use whitelist:<email> only while no explicit row exists.
export const isCurrentRecoveryAdmin = async (db: D1Database, id: string): Promise<boolean> => {
  const bootstrap = id.startsWith("whitelist:");
  const [policy, user] = await db.batch<Record<string, unknown>>([
    db.prepare("SELECT value FROM platform_config WHERE key = 'admin_whitelist'"),
    bootstrap
      ? db.prepare("SELECT email, status FROM admin_users WHERE email = ?").bind(id.slice(10))
      : db.prepare("SELECT email, status FROM admin_users WHERE id = ?").bind(id)
  ]);
  if (!policy.success || !user.success) return false;
  const row = user.results[0];
  const whitelist = policy.results[0]?.value;
  const email = bootstrap ? id.slice(10) : row?.email;
  return typeof email === "string" && typeof whitelist === "string" &&
    (row ? row.status === "active" : bootstrap) &&
    whitelist.split(",").map(value => value.trim()).includes(email);
};
