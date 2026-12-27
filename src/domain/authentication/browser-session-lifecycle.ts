import type { BrowserSessionRepository } from "./repository";
import { BrowserSessionUnavailable } from "./repository";
import type { BrowserSession } from "./types";
import type { RequestTiming } from "../../lib/request-timing";

const prefix = "user_session:";
const retentionMarginMs = 24 * 60 * 60 * 1_000;

type Ending = { tenant_id: string };

// Keep the authoritative session check in the same D1 read as the existing
// account cutoff. A normal authenticated read still uses one KV read and
// one primary D1 read. No positive session is allowed on a storage error.
async function currentSession(db: D1Database, digest: string, session: BrowserSession): Promise<boolean> {
  const row = await db.prepare(
    `SELECT cutoff_at, 0 AS ended FROM account_email_session_cutoffs WHERE tenant_id=? AND user_id=?
     UNION ALL
     SELECT NULL AS cutoff_at, 1 AS ended FROM browser_session_endings WHERE session_digest=?
     ORDER BY ended DESC LIMIT 1`
  ).bind(session.tenantId, session.userId, digest).first<{ cutoff_at: string | null; ended: number }>();
  if (row === null) return true;
  if (row.ended === 1) return false;
  return typeof row.cutoff_at === "string" && Date.parse(session.createdAt) > Date.parse(row.cutoff_at);
}

function getEnding(db: D1Database, digest: string): Promise<Ending | null> {
  return db.prepare("SELECT tenant_id FROM browser_session_endings WHERE session_digest=?")
    .bind(digest).first<Ending>();
}

async function claimEnding(db: D1Database, digest: string, session: BrowserSession, now: number): Promise<boolean> {
  const expiry = Date.parse(session.expiresAt);
  if (!Number.isFinite(expiry)) throw new BrowserSessionUnavailable();
  const result = await db.prepare(
    `INSERT INTO browser_session_endings(session_digest,tenant_id,ended_at,retain_until)
     VALUES(?,?,?,?) ON CONFLICT(session_digest) DO NOTHING`
  ).bind(digest, session.tenantId, now, Math.max(expiry, now) + retentionMarginMs).run();
  return result.meta.changes === 1;
}

export async function pruneBrowserSessionEndings(db: D1Database, now = Date.now()): Promise<void> {
  // Only old lifecycle metadata, after the original session's expiry and
  // the retention margin. A failed sweep leaves protection intact.
  await db.prepare(
    `DELETE FROM browser_session_endings WHERE session_digest IN
      (SELECT session_digest FROM browser_session_endings WHERE retain_until < ?
       ORDER BY retain_until LIMIT 1000)`
  ).bind(now).run();
}

export function createKvBrowserSessionRepository(
  kv: KVNamespace,
  db: D1Database,
  timing?: RequestTiming
): BrowserSessionRepository {
  const measured = <T>(label: string, operation: () => Promise<T>): Promise<T> =>
    timing ? timing.measure(label, operation, "private") : operation();

  async function read(digest: string): Promise<BrowserSession | null> {
    const stored = await measured("io.session.kv.read", () => kv.get(prefix + digest));
    if (stored === null) return null;
    const session = JSON.parse(stored) as BrowserSession;
    if (typeof session.tenantId !== "string" || typeof session.userId !== "string" ||
        typeof session.expiresAt !== "string" || !Number.isFinite(Date.parse(session.expiresAt))) {
      throw new BrowserSessionUnavailable();
    }
    return session;
  }

  async function clearCache(digest: string, tenantId: string): Promise<void> {
    await measured("io.session.kv.delete", () => kv.delete(prefix + digest));
    // Confirm at the current KV location before reporting a completed
    // operation. The authoritative marker remains if cleanup needs retry.
    if (await measured("io.session.kv.read", () => kv.get(prefix + digest)) !== null) {
      throw new BrowserSessionUnavailable();
    }
    const confirmed = await db.prepare(
      `UPDATE browser_session_endings
       SET cache_cleared_at=max(COALESCE(cache_cleared_at,ended_at),ended_at,?)
       WHERE session_digest=? AND tenant_id=?`
    ).bind(Date.now(), digest, tenantId).run();
    if (confirmed.meta.changes !== 1) throw new BrowserSessionUnavailable();
  }

  async function guarded<T>(operation: () => Promise<T>): Promise<T> {
    try { return await operation(); }
    catch { throw new BrowserSessionUnavailable(); }
  }

  return {
    async create(session) {
      await guarded(async () => {
        const expirationTtl = Math.max(60, Math.ceil((Date.parse(session.expiresAt) - Date.now()) / 1000));
        await measured("io.session.kv.write", () =>
          kv.put(prefix + session.tokenHash, JSON.stringify(session), { expirationTtl }));
      });
    },

    async findByTokenHash(digest) {
      return guarded(async () => {
        const session = await read(digest);
        if (session === null) {
          // Missing KV metadata cannot authenticate a browser. Confirm the
          // lifecycle store is available, then preserve the existing
          // no-session contract (including silent authorization).
          await measured("io.session.d1.check", () => getEnding(db, digest));
          return null;
        }
        const current = await measured("io.session.d1.check", () => currentSession(db, digest, session));
        return current ? session : null;
      });
    },

    async endCurrent(digest, tenantId, mode) {
      return guarded(async () => {
        let ending = await getEnding(db, digest);
        if (ending !== null) {
          if (ending.tenant_id !== tenantId) return "foreign";
          if (mode === "replace") return "alreadyEnded";
          await clearCache(digest, tenantId);
          return "ended";
        }

        const session = await read(digest);
        if (session === null) {
          // Recheck the authoritative marker: another normal end may have
          // committed while the KV read was in flight.
          ending = await getEnding(db, digest);
          if (ending === null) throw new BrowserSessionUnavailable();
          if (ending.tenant_id !== tenantId) return "foreign";
          if (mode === "replace") return "alreadyEnded";
          await clearCache(digest, tenantId);
          return "ended";
        }
        if (session.tenantId !== tenantId) return "foreign";

        const claimed = await claimEnding(db, digest, session, Date.now());
        if (!claimed) {
          ending = await getEnding(db, digest);
          if (ending === null || ending.tenant_id !== tenantId) throw new BrowserSessionUnavailable();
          if (mode === "replace") return "alreadyEnded";
        }
        // No success cookie/authorization before both authoritative ending
        // and cache cleanup complete. A competing replacement cannot win.
        await clearCache(digest, tenantId);
        return "ended";
      });
    }
  };
}
