import { encodeBase64Url } from "../../lib/base64url";
import { sha256Base64Url } from "../../lib/hash";
import { hashPassword } from "../users/passwords";

type Purpose = "verify" | "reset";
export type PilotRecipient = { userId: string; email: string };
type ActionInput = { tenantId: string; purpose: Purpose; email: string; pilot?: PilotRecipient;
  userId?: string; pendingOnly?: boolean };
type ConsumeInput = { tenantId: string; token: string; purpose: Purpose; password: string; pilot?: PilotRecipient };
const lifetimeMs = { verify: 30 * 60_000, reset: 15 * 60_000 };
const currentMs = "(unixepoch('subsec') * 1000)";
const eligible = `u.kind='human' AND (u.expires_at IS NULL OR unixepoch(u.expires_at,'subsec')*1000>${currentMs}) AND
  EXISTS (SELECT 1 FROM tenants t WHERE t.id=u.tenant_id AND t.status='active')`;
const passwordExists = `EXISTS (SELECT 1 FROM user_password_credentials p
  WHERE p.tenant_id=u.tenant_id AND p.user_id=u.id)`;
const credentialVersion = `(SELECT updated_at FROM user_password_credentials p
  WHERE p.tenant_id=u.tenant_id AND p.user_id=u.id)`;

const pending = `(u.status='provisioned' AND EXISTS (SELECT 1 FROM account_email_enrollments e
  WHERE e.tenant_id=u.tenant_id AND e.user_id=u.id) AND NOT ${passwordExists})`;
const legacy = `(u.status='active' AND ${passwordExists}
  AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.tenant_id=u.tenant_id AND w.user_id=u.id)
  AND NOT EXISTS (SELECT 1 FROM totp_credentials t WHERE t.tenant_id=u.tenant_id AND t.user_id=u.id))`;
const purposeGuard = (purpose: Purpose) => purpose === "reset"
  ? `(u.status='active' AND ${passwordExists})`
  : `(u.email_verified=0 AND (${pending} OR ${legacy}))`;

const signedInVerification = "signed-in-verify-v1:";
const sessionVerificationDigest = async (token: string) => signedInVerification + await sha256Base64Url(token);
const activeUnverified = `u.status='active' AND u.email_verified=0 AND ${eligible}`;

/** This ticket proves the address for an existing account. It cannot authorize password setup/reset. */
export async function issueSignedInEmailVerification(
  db: D1Database, { tenantId, userId, email }: { tenantId: string; userId: string; email: string }
) {
  if (email !== email.trim().toLowerCase() || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(email)) return null;
  const token = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const [digest, addressDigest] = await Promise.all([sessionVerificationDigest(token), sha256Base64Url(email)]);
  const [, written] = await db.batch([
    db.prepare(`DELETE FROM account_email_actions WHERE token_hash IN (
      SELECT token_hash FROM account_email_actions WHERE expires_at_ms <= ${currentMs} LIMIT 100)`),
    db.prepare(`INSERT INTO account_email_actions
      (token_hash,tenant_id,user_id,address_digest,purpose,expires_at_ms,credential_updated_at)
      SELECT ?,u.tenant_id,u.id,?,'verify',${currentMs}+?,${credentialVersion}
      FROM users u WHERE u.tenant_id=? AND u.id=? AND u.email=? AND ${activeUnverified}`)
      .bind(digest,addressDigest,lifetimeMs.verify,tenantId,userId,email)
  ]);
  return written.meta.changes === 1 ? { email, token } : null;
}

export async function confirmSignedInEmailVerification(
  db: D1Database, { tenantId, userId, email, token }: { tenantId: string; userId: string; email: string; token: string }
): Promise<boolean> {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(token)) return false;
  const [digest, addressDigest] = await Promise.all([sessionVerificationDigest(token), sha256Base64Url(email)]);
  // Claim and mark the matching active user atomically: once email_verified is 1 the same
  // ticket (or any concurrent resend) cannot win. Remove this account's verification-only
  // siblings in the same transaction; no password, sessions, factors or other users change.
  const [updated] = await db.batch([
    db.prepare(`UPDATE users AS u SET email_verified=1,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
      WHERE u.tenant_id=? AND u.id=? AND u.email=? AND ${activeUnverified}
      AND EXISTS (SELECT 1 FROM account_email_actions a WHERE a.token_hash=? AND a.tenant_id=u.tenant_id
        AND a.user_id=u.id AND a.address_digest=? AND a.purpose='verify' AND a.claim_id IS NULL
        AND a.expires_at_ms>${currentMs} AND a.credential_updated_at IS ${credentialVersion})`)
      .bind(tenantId,userId,email,digest,addressDigest),
    db.prepare(`DELETE FROM account_email_actions WHERE tenant_id=? AND user_id=? AND purpose='verify'
      AND token_hash LIKE ? AND changes()=1`).bind(tenantId,userId,signedInVerification + "%")
  ]);
  return updated.meta.changes === 1;
}

/** A conflicting existing email or username is a no-op and is never adopted. */
export async function createAccountEmailSignup(
  db: D1Database, { tenantId, email, username }: { tenantId: string; email: string; username?: string | null }
): Promise<boolean> {
  email = email.trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+$/u.test(email)) return false;
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const [, enrollment] = await db.batch([
    db.prepare(`INSERT INTO users(id,tenant_id,email,email_verified,username,display_name,status,created_at,updated_at,kind)
      SELECT ?,id,?,0,?,?,'provisioned',?,?,'human' FROM tenants WHERE id=? AND status='active'
      ON CONFLICT DO NOTHING`).bind(id,email,username ?? null,username || email.split("@")[0],now,now,tenantId),
    db.prepare(`INSERT INTO account_email_enrollments(tenant_id,user_id)
      SELECT tenant_id,id FROM users WHERE tenant_id=? AND id=? AND changes()=1`).bind(tenantId,id)
  ]);
  return enrollment.meta.changes === 1;
}

/** Internal capability: never return this value from an HTTP endpoint or log it.
 * Public requests are acknowledged independently of this asynchronous lookup/send.
 */
export async function issueAccountEmailAction(db: D1Database, input: ActionInput) {
  const { tenantId, purpose } = input;
  const email = input.email.trim().toLowerCase();
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+$/u.test(email)) return null;
  if (input.pilot && (purpose !== "verify" || email !== input.pilot.email)) return null;
  const token = encodeBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const [digest, addressDigest] = await Promise.all([sha256Base64Url(token), sha256Base64Url(email)]);
  const results = await db.batch([
    db.prepare(`DELETE FROM account_email_actions WHERE token_hash IN (
      SELECT token_hash FROM account_email_actions WHERE expires_at_ms <= ${currentMs} LIMIT 100)`),
    db.prepare(`INSERT INTO account_email_actions
      (token_hash, tenant_id,user_id,address_digest,purpose,expires_at_ms,credential_updated_at)
      SELECT ?,u.tenant_id,u.id,?,?,${currentMs}+?,${credentialVersion}
      FROM users u WHERE u.tenant_id=? AND u.email=? AND ${eligible}
      AND ${purposeGuard(purpose)} ${input.pendingOnly ? "AND " + pending : ""}
      ${input.userId !== undefined ? "AND u.id=?" : ""} ${input.pilot ? "AND u.id=? AND " + legacy : ""}`)
      .bind(digest, addressDigest, purpose, lifetimeMs[purpose], tenantId, email,
        ...(input.userId !== undefined ? [input.userId] : []), ...(input.pilot ? [input.pilot.userId] : []))
  ]);
  return results[1].meta.changes === 1 ? { email, token } : null;
}

export async function consumeAccountEmailAction(db: D1Database, input: ConsumeInput): Promise<boolean> {
  if (!/^[A-Za-z0-9_-]{43}$/u.test(input.token)) return false;
  if (typeof input.password !== "string" || input.password.length < 8 || input.password.length > 1024) return false;
  const { tenantId, purpose } = input;
  const digest = await sha256Base64Url(input.token);
  // Cheap token lookup before PBKDF2. The transaction below rechecks *all* authority.
  const row = await db.prepare(`SELECT a.user_id AS id,u.email FROM account_email_actions a
    JOIN users u ON u.id=a.user_id AND u.tenant_id=a.tenant_id
    WHERE a.token_hash=? AND a.tenant_id=? AND a.purpose=? AND a.claim_id IS NULL
    AND a.expires_at_ms>${currentMs} AND ${eligible} AND ${purposeGuard(purpose)}`)
    .bind(digest, tenantId, purpose).first<{ id: string; email: string }>();
  if (row === null || (input.pilot && (purpose !== "verify"
    || row.id !== input.pilot.userId || row.email !== input.pilot.email))) return false;
  const addressDigest = await sha256Base64Url(row.email);
  const passwordHash = await hashPassword(input.password);
  const claim = crypto.randomUUID();
  const stamp = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";
  const guard = "EXISTS (SELECT 1 FROM account_email_actions WHERE token_hash=? AND claim_id=?)";
  const owned = (statement: string) =>
    db.prepare(statement).bind(tenantId, row.id, digest, claim);
  const batch: D1PreparedStatement[] = [
    db.prepare(`UPDATE account_email_actions SET claim_id=? WHERE token_hash=? AND claim_id IS NULL
      AND tenant_id=? AND user_id=? AND purpose=? AND address_digest=? AND expires_at_ms>${currentMs}
      AND EXISTS (SELECT 1 FROM users u WHERE u.tenant_id=account_email_actions.tenant_id AND
      u.id=account_email_actions.user_id AND u.email=? AND ${eligible} AND
      ${purposeGuard(purpose)} ${input.pilot ? "AND " + legacy : ""} AND ${credentialVersion} IS account_email_actions.credential_updated_at)`)
      .bind(claim, digest, tenantId, row.id, purpose, addressDigest, row.email)
  ];
  batch.push(db.prepare(`INSERT INTO user_password_credentials(id,tenant_id,user_id,password_hash,created_at,updated_at)
    SELECT ?,?,?,?,${stamp},${stamp} WHERE ${guard}
    ON CONFLICT(user_id) DO UPDATE SET password_hash=excluded.password_hash, updated_at=excluded.updated_at`)
    .bind(crypto.randomUUID(),tenantId,row.id,passwordHash,digest,claim));
  if (purpose === "verify") {
    batch.push(owned(`UPDATE users SET email_verified=1, status='active', updated_at=${stamp}
      WHERE tenant_id=? AND id=? AND ${guard}`));
    batch.push(owned(`DELETE FROM account_email_enrollments WHERE tenant_id=? AND user_id=? AND ${guard}`));
  }
  for (const [table, subject] of [
    ["authorization_codes","user_id"], ["refresh_tokens","user_id"], ["email_login_tokens","user_id"],
    ["consent_challenges","user_id"], ["passkey_ceremonies","user_id"], ["login_challenges","authenticated_user_id"]
  ] as const) {
    batch.push(owned(`UPDATE ${table} SET consumed_at=${stamp}
      WHERE tenant_id=? AND ${subject}=? AND consumed_at IS NULL AND ${guard}`));
  }
  batch.push(owned(`UPDATE remote_grants SET status='revoked', revoked_at=${stamp}
    WHERE tenant_id=? AND user_id=? AND status='active' AND ${guard}`));
  batch.push(owned(`INSERT INTO account_email_session_cutoffs (tenant_id,user_id,cutoff_at)
    SELECT ?,?,${stamp} WHERE ${guard}
    ON CONFLICT(tenant_id,user_id) DO UPDATE SET cutoff_at=max(cutoff_at,excluded.cutoff_at)`));
  // Guard is intentionally uncorrelated so SQLite evaluates it once; remove all sibling
  // tickets including concurrent resends. Replays (even simultaneous) cannot own claim.
  batch.push(owned(`DELETE FROM account_email_actions WHERE tenant_id=? AND user_id=? AND ${guard}`));
  const results = await db.batch(batch);
  return results[0].meta.changes === 1 && results[1].meta.changes === 1;
}

/** Use for every KV session read, even after switching off *sending* mail. */
export async function isAccountEmailSessionCurrent(
  db: D1Database, session: { tenantId: string; userId: string; createdAt: string }
): Promise<boolean> {
  const row = await db.prepare("SELECT cutoff_at FROM account_email_session_cutoffs WHERE tenant_id=? AND user_id=?")
    .bind(session.tenantId, session.userId).first<{ cutoff_at: string }>();
  return row === null || Date.parse(session.createdAt) > Date.parse(row.cutoff_at);
}
