import {
  SCOPE_RECEIPT_FUTURE_SKEW_MS,
  SCOPE_RECEIPT_WINDOW_MS,
  type WorkspaceScopeReceiptStore,
} from "../../../domain/tokens/workspace-scope-receipt";

// Each read starts a first-primary session, as a cached or replica read may be
// behind the winner in a different isolate. INSERT is the only way to win.
const floor = "(SELECT floor_ms FROM workspace_scope_receipt_clock WHERE id = 1)";
const primaryNow = `max(unixepoch() * 1000, ${floor})`;

/** Dormant adapter. Its SQL schema is only exercised by the local D1 fixture. */
export function createD1WorkspaceScopeReceiptStore(db: D1Database): WorkspaceScopeReceiptStore & {
  collectExpired(limit?: number): Promise<number>;
} {
  const onPrimary = () => db.withSession("first-primary");
  return {
    async reserve({ key, binding, createdAtMs, expiresAtMs }) {
      const result = await onPrimary().prepare(`
        INSERT INTO workspace_scope_receipt (receipt_key, binding, expires_at_ms, capsule)
        SELECT ?1, ?2, ?4, NULL
        WHERE ?4 > ?3 AND ?4 <= ?3 + ${SCOPE_RECEIPT_WINDOW_MS}
          AND ?3 <= ${primaryNow} + ${SCOPE_RECEIPT_FUTURE_SKEW_MS}
          AND ?4 > ${primaryNow}
        ON CONFLICT (receipt_key) DO NOTHING
      `).bind(key, binding, createdAtMs, expiresAtMs).run();
      return result.meta.changes === 1;
    },
    async read(key) {
      return await onPrimary().prepare(`
        SELECT binding, capsule, ${primaryNow} AS observedAtMs FROM workspace_scope_receipt
        WHERE receipt_key = ? AND expires_at_ms > ${primaryNow}
      `).bind(key).first<{ binding: string; capsule: string | null; observedAtMs: number }>();
    },
    async complete({ key, binding, capsule, expiresAtMs }) {
      return await onPrimary().prepare(`
        UPDATE workspace_scope_receipt SET capsule = ?1, expires_at_ms = min(expires_at_ms, ?4)
        WHERE receipt_key = ?2 AND binding = ?3 AND capsule IS NULL
          AND expires_at_ms > ${primaryNow} AND ?4 > ${primaryNow}
        RETURNING ${primaryNow} AS observedAtMs
      `).bind(capsule, key, binding, expiresAtMs).first<{ observedAtMs: number }>();
    },
    async collectExpired(limit = 128) {
      if (!Number.isInteger(limit) || limit < 1 || limit > 512) throw new Error("Invalid receipt cleanup limit");
      const connection = onPrimary();
      // A persistent high-water mark prevents reclaiming an erased ID even if
      // the clock moves backwards. A premature future jump fails closed.
      const [, removed] = await connection.batch([
        connection.prepare(`UPDATE workspace_scope_receipt_clock
                            SET floor_ms = max(floor_ms, unixepoch() * 1000) WHERE id = 1`),
        connection.prepare(`DELETE FROM workspace_scope_receipt WHERE receipt_key IN (
                              SELECT receipt_key FROM workspace_scope_receipt WHERE expires_at_ms <= ${floor}
                              ORDER BY expires_at_ms, receipt_key LIMIT ?
                            )`).bind(limit),
      ]);
      return removed.meta.changes;
    },
  };
}
