import { describe, expect, it } from "vitest";

import { createRequestMetricsRecorder } from "../src/lib/request-metrics";

interface BoundStatement {
  sql: string;
  values: unknown[];
}

function fakeD1() {
  const batches: BoundStatement[][] = [];
  const db = {
    prepare(sql: string) {
      return {
        bind(...values: unknown[]) {
          return { sql, values };
        }
      };
    },
    async batch(statements: BoundStatement[]) {
      batches.push(statements);
      return [];
    }
  };
  return { db: db as unknown as D1Database, batches };
}

function executionHarness() {
  const promises: Promise<unknown>[] = [];
  return {
    promises,
    context: {
      waitUntil(promise: Promise<unknown>) {
        promises.push(promise);
      }
    },
    async settle() {
      await Promise.all(promises);
    }
  };
}

describe("request metrics recorder", () => {
  it("aggregates one minute and flushes it when the next minute arrives", async () => {
    const { db, batches } = fakeD1();
    let now = 1_800_000;
    const recorder = createRequestMetricsRecorder(db, () => now);
    const execution = executionHarness();

    recorder.record({ route: "/t/:tenant/jwks.json", method: "get", status: 200 }, execution.context);
    recorder.record({ route: "/t/:tenant/jwks.json", method: "GET", status: 404 }, execution.context);
    expect(batches).toHaveLength(0);

    now += 60_000;
    recorder.record({ route: "/t/:tenant/token", method: "POST", status: 200 }, execution.context);
    await execution.settle();

    expect(batches).toHaveLength(1);
    expect(batches[0]).toHaveLength(1);
    expect(batches[0]?.[0]?.sql).toContain("ON CONFLICT (minute_ts, route, method)");
    expect(batches[0]?.[0]?.values).toEqual([1_800_000, "/t/:tenant/jwks.json", "GET", 2, 1, 0]);
  });

  it("drops metric writes when the database flush fails instead of rejecting the request path", async () => {
    const db = {
      prepare() {
        return { bind() { return {}; } };
      },
      async batch() {
        throw new Error("d1 unavailable");
      }
    } as unknown as D1Database;
    let now = 60_000;
    const recorder = createRequestMetricsRecorder(db, () => now);
    const execution = executionHarness();
    recorder.record({ route: "/jwks.json", method: "GET", status: 200 }, execution.context);
    now += 60_000;
    recorder.record({ route: "/jwks.json", method: "GET", status: 200 }, execution.context);
    await expect(execution.settle()).resolves.toBeUndefined();
  });

  it("does nothing without an execution context", () => {
    const { db, batches } = fakeD1();
    const recorder = createRequestMetricsRecorder(db, () => 0);
    expect(() => recorder.record({ route: "/token", method: "POST", status: 200 })).not.toThrow();
    expect(batches).toHaveLength(0);
  });
});
