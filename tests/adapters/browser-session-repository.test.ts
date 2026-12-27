import { readFile, readdir } from "node:fs/promises";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";
import { createKvBrowserSessionRepository, pruneBrowserSessionEndings } from "../../src/domain/authentication/browser-session-lifecycle";
import { BrowserSessionUnavailable } from "../../src/domain/authentication/repository";
import type { BrowserSession } from "../../src/domain/authentication/types";

// Real isolated local D1/KV, with one setup per suite; every test supplies
// independent synthetic session metadata and checks its own state.
async function fixture(applyEnding = true) {
  const platform = await getPlatformProxy<{ DB: D1Database; USER_SESSIONS_KV: KVNamespace }>({ persist: false });
  const db = platform.env.DB;
  const kv = platform.env.USER_SESSIONS_KV;
  try {
    for (const name of (await readdir("drizzle/migrations")).filter(n => n.endsWith(".sql")).sort()) {
      if (!applyEnding && name.startsWith("0028_")) continue;
      const sql = await readFile("drizzle/migrations/" + name, "utf8");
      await db.batch(unstable_splitSqlQuery(sql).map(part => db.prepare(part)));
    }
    return { db, kv, repo: createKvBrowserSessionRepository(kv, db), dispose: platform.dispose };
  } catch (error) {
    await platform.dispose();
    throw error;
  }
}

function session(tenantId = "fixture-tenant", userId = "fixture-user"): BrowserSession {
  const now = Date.now();
  return {
    id: crypto.randomUUID(), tenantId, userId,
    // Synthetic repository digest, never a browser credential.
    tokenHash: "example-metadata-" + crypto.randomUUID(),
    createdAt: new Date(now).toISOString(), expiresAt: new Date(now + 60 * 60 * 1000).toISOString(),
  };
}
const present = async (kv: KVNamespace, record: BrowserSession) =>
  (await kv.get("user_session:" + record.tokenHash)) !== null;
const count = async (db: D1Database) => await db.prepare("SELECT count(*) AS n FROM browser_session_endings").first<number>("n");
const summary = async (db: D1Database, record: BrowserSession) => db.prepare(
  "SELECT count(*) AS ended, count(cache_cleared_at) AS cleared FROM browser_session_endings WHERE session_digest=?"
).bind(record.tokenHash).first<{ ended: number; cleared: number }>();

describe("additive lifecycle migration", () => {
  let local: Awaited<ReturnType<typeof fixture>>;
  beforeAll(async () => { local = await fixture(false); });
  afterAll(async () => { await local?.dispose(); });
  it("preserves existing metadata across the additive migration and ends only the selected browser", async () => {
    const { db, kv, repo } = local;
    const selected = session(), otherBrowser = session(), otherTenant = session("fixture-other");
    await Promise.all([repo.create(selected), repo.create(otherBrowser), repo.create(otherTenant)]);
    expect(await present(kv, selected)).toBe(true);
    const sql = await readFile("drizzle/migrations/0028_browser_session_endings.sql", "utf8");
    await db.batch(unstable_splitSqlQuery(sql).map(part => db.prepare(part)));
    expect(await count(db)).toBe(0);
    expect(await present(kv, selected)).toBe(true);
    expect(Boolean(await repo.findByTokenHash(otherBrowser.tokenHash))).toBe(true);
    expect(await repo.endCurrent(otherTenant.tokenHash, selected.tenantId, "logout")).toBe("foreign");
    expect(await count(db)).toBe(0);
    expect(await repo.endCurrent(selected.tokenHash, selected.tenantId, "replace")).toBe("ended");
    const next = session(selected.tenantId, "fixture-next-user");
    await repo.create(next);
    expect(await count(db)).toBe(1);
    expect(await summary(db, selected)).toEqual({ ended: 1, cleared: 1 });
    expect(await present(kv, selected)).toBe(false);
    expect(await present(kv, otherBrowser)).toBe(true);
    expect(await present(kv, otherTenant)).toBe(true);
    expect(Boolean(await repo.findByTokenHash(next.tokenHash))).toBe(true);
    expect(await repo.endCurrent(selected.tokenHash, selected.tenantId, "logout")).toBe("ended");
    expect(await count(db)).toBe(1);
    expect(await summary(db, selected)).toEqual({ ended: 1, cleared: 1 });
  });
});

describe("browser-session lifecycle persistence", () => {
  let local: Awaited<ReturnType<typeof fixture>>;
  beforeAll(async () => { local = await fixture(); });
  afterAll(async () => { await local?.dispose(); });

  it("one normal concurrent replacement owns the ending", async () => {
    const { db, kv, repo } = local;
    const current = session();
    await repo.create(current);
    const before = await count(db);
    const results = await Promise.all([
      repo.endCurrent(current.tokenHash, current.tenantId, "replace"),
      repo.endCurrent(current.tokenHash, current.tenantId, "replace"),
    ]);
    expect(results.sort()).toEqual(["alreadyEnded", "ended"]);
    expect((await count(db))! - before!).toBe(1);
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 1 });
    expect(await present(kv, current)).toBe(false);
  });

  it("keeps the authoritative ending if cache cleanup is temporarily unavailable", async () => {
    const { db, kv, repo } = local;
    const current = session();
    await repo.create(current);
    const before = await count(db);
    const unavailable = new Proxy(kv, {
      get(target, key, receiver) {
        if (key === "delete") return async () => { throw Error("fixture storage unavailable"); };
        const value = Reflect.get(target, key, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      }
    });
    const failing = createKvBrowserSessionRepository(unavailable, db);
    await expect(failing.endCurrent(current.tokenHash, current.tenantId, "logout")).rejects.toBeInstanceOf(BrowserSessionUnavailable);
    expect((await count(db))! - before!).toBe(1);
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 0 });
    expect(await present(kv, current)).toBe(true);
    // Only check repository state, without using an authentication credential
    // or performing any request as the ended identity.
    expect(await repo.findByTokenHash(current.tokenHash)).toBeNull();
    expect(await repo.endCurrent(current.tokenHash, current.tenantId, "logout")).toBe("ended");
    expect(await present(kv, current)).toBe(false);
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 1 });
    expect((await count(db))! - before!).toBe(1);
  });

  it("confirms cache cleanup only after the authoritative receipt write succeeds", async () => {
    const { db, kv, repo } = local;
    const current = session();
    await repo.create(current);
    const unavailable = new Proxy(db, {
      get(target, key, receiver) {
        if (key === "prepare") return (sql: string) => {
          if (/UPDATE browser_session_endings\s+SET cache_cleared_at/u.test(sql)) throw Error("fixture confirmation unavailable");
          return target.prepare(sql);
        };
        const value = Reflect.get(target, key, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      }
    });
    const failing = createKvBrowserSessionRepository(kv, unavailable);
    await expect(failing.endCurrent(current.tokenHash, current.tenantId, "logout")).rejects.toBeInstanceOf(BrowserSessionUnavailable);
    expect(await present(kv, current)).toBe(false);
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 0 });
    expect(await repo.endCurrent(current.tokenHash, current.tenantId, "logout")).toBe("ended");
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 1 });
  });

  it("a normal authenticated lookup has one KV read and one D1 read; uncertainty does not resolve a session", async () => {
    const { db, kv, repo } = local;
    const current = session();
    await repo.create(current);
    let kvReads = 0, d1Reads = 0, reject = false;
    const countedKv = new Proxy(kv, {
      get(target, key, receiver) {
        if (key === "get") return (...args: [string]) => { kvReads++; return target.get(...args); };
        const value = Reflect.get(target, key, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      }
    });
    const countedDb = new Proxy(db, {
      get(target, key, receiver) {
        if (key === "prepare") return (sql: string) => {
          if (reject) throw Error("fixture authoritative read unavailable");
          const statement = target.prepare(sql);
          d1Reads++;
          return statement;
        };
        const value: unknown = Reflect.get(target, key, receiver);
        return typeof value === "function" ? value.bind(target) : value;
      }
    });
    const counted = createKvBrowserSessionRepository(countedKv, countedDb);
    expect(Boolean(await counted.findByTokenHash(current.tokenHash))).toBe(true);
    expect({ kvReads, d1Reads }).toEqual({ kvReads: 1, d1Reads: 1 });
    reject = true;
    await expect(counted.findByTokenHash(current.tokenHash)).rejects.toBeInstanceOf(BrowserSessionUnavailable);
    reject = false;
    const missing = session();
    expect(await counted.findByTokenHash(missing.tokenHash)).toBeNull();
    await expect(counted.endCurrent(missing.tokenHash, missing.tenantId, "replace")).rejects.toBeInstanceOf(BrowserSessionUnavailable);
  });

  it("prunes only expired ending metadata, without touching active session state", async () => {
    const { db, kv, repo } = local;
    const current = session(), active = session();
    await repo.create(current);
    await repo.create(active);
    expect(await repo.endCurrent(current.tokenHash, current.tenantId, "logout")).toBe("ended");
    const before = await count(db);
    const now = Date.now();
    await db.prepare("INSERT INTO browser_session_endings(session_digest,tenant_id,ended_at,retain_until) VALUES (?,?,?,?)")
      .bind("example-expired-metadata", "fixture-tenant", now - 48 * 60 * 60 * 1000, now - 1000).run();
    expect((await count(db))! - before!).toBe(1);
    await pruneBrowserSessionEndings(db, now);
    expect(await count(db)).toBe(before);
    expect(await summary(db, current)).toEqual({ ended: 1, cleared: 1 });
    expect(await present(kv, active)).toBe(true);
  });
});
