import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { WORKSPACE_RECEIPT_SWEEP_CRON } from "../../src/app/identity-schedule";
import {
  checkResolved, checkTemplate, guardBuild, parseJsonc, renderDeployment,
} from "../../scripts/ma-auth-deploy-plan.mjs";

const fixture = () => parseJsonc(readFileSync("wrangler.jsonc", "utf8"));
const DB = "11111111-1111-4111-8111-111111111111";
const W5 = "22222222-2222-4222-8222-222222222222";
const input = { root: resolve("."), identityId: DB, receiptId: W5 };

describe("ma-auth automatic release binding plan", () => {
  it("resolves the exact references and does not write triggers outside the approved migration", () => {
    const base = fixture();
    const got = renderDeployment(base, input);
    expect(got.d1_databases.map((entry: { binding: string; database_id: string }) =>
      [entry.binding, entry.database_id])).toEqual([["DB", DB], ["WORKSPACE_SCOPE_RECEIPT_DB", W5]]);
    expect(got.d1_databases.map((entry: { migrations_dir: string }) => entry.migrations_dir))
      .toEqual([resolve("drizzle/migrations"), resolve("workers/w5-scope-receipts/migrations")]);
    expect(got.kv_namespaces).toEqual(base.kv_namespaces);
    expect(got.r2_buckets).toEqual(base.r2_buckets);
    expect(got.vars).toEqual(base.vars);
    expect(got.services).toEqual([{ binding: "WORKSPACE_SCOPE_RECEIPT_AUTHORITY", service: "surreal-ck-hono-edge" }]);
    expect(got.compatibility_date).toBe(base.compatibility_date);
    expect(got.compatibility_flags ?? []).not.toContain("global_fetch_strictly_public");
    expect(got.triggers).toBeUndefined();
    expect(got.secrets_store_secrets).toBeUndefined();
    expect(got.keep_vars).not.toBe(true);
    expect(base.d1_databases[0].database_id).toBe("replace-with-identity-d1-id");
    expect(base.d1_databases[1].database_id).toBe("replace-with-w5-receipts-d1-id");
  });

  it("permits one approved Cron replacement, rejects extra slots and preserves all other bindings", () => {
    const raw = fixture();
    const expected = { crons: [WORKSPACE_RECEIPT_SWEEP_CRON] };
    const evolved = renderDeployment(raw, { ...input, syncCron: true });
    expect(evolved.triggers).toEqual(expected);
    expect(evolved.vars).toEqual(raw.vars);
    expect(evolved.services).toEqual(raw.services);
    expect(() => checkResolved(evolved, { syncCron: true })).not.toThrow();
    expect(() => checkResolved(evolved)).toThrow("unexpected_cron_write_without_approved_transition");
    for (const triggers of [
      undefined, { crons: [] }, { crons: ["17 19 * * *"] },
      { crons: [WORKSPACE_RECEIPT_SWEEP_CRON, "17 19 * * *"] },
      { ...expected, events: [] },
    ]) {
      expect(() => checkTemplate({ ...raw, triggers })).toThrow("expected_exactly_one_approved_w5_cron");
      expect(() => checkResolved({ ...evolved, triggers }, { syncCron: true })).toThrow("expected_exactly_one_approved_w5_cron");
    }
  });

  it("rejects an absent, replaceable or broader authority target before upload", () => {
    const raw = fixture();
    const authority = { binding: "WORKSPACE_SCOPE_RECEIPT_AUTHORITY", service: "surreal-ck-hono-edge" };
    for (const services of [
      undefined, [], [authority, authority], [{ ...authority, service: "ma-auth" }],
      [{ ...authority, entrypoint: "other" }], [{ ...authority, environment: "preview" }],
    ]) {
      expect(() => checkTemplate({ ...raw, services })).toThrow("unexpected_w5_authority_service");
      expect(() => checkResolved({ ...renderDeployment(raw, input), services })).toThrow("unexpected_w5_authority_service");
    }
    expect(() => renderDeployment({
      ...raw, vars: { WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET: "synthetic-fixture-only" },
    }, input)).toThrow("receipt_credentials_must_not_come_from_the_template");
  });

  it("refuses aliases, unknown resources, swapped placeholders, plain W5 keys, and written schedules", () => {
    expect(() => renderDeployment(fixture(), { ...input, receiptId: DB })).toThrow("unresolved_or_aliased_d1_bindings");
    expect(() => renderDeployment(fixture(), { ...input, receiptId: "bad" })).toThrow("unresolved_or_aliased_d1_bindings");
    const raw = fixture();
    [raw.d1_databases[0].database_id, raw.d1_databases[1].database_id] = [raw.d1_databases[1].database_id, raw.d1_databases[0].database_id];
    expect(() => checkTemplate(raw)).toThrow("unexpected_d1_placeholder_or_migration_path");
    const extra = fixture();
    extra.d1_databases.push({ ...extra.d1_databases[0] });
    expect(() => checkTemplate(extra)).toThrow("unexpected_worker_or_number_of_d1_bindings");
    const resolved = renderDeployment(fixture(), input);
    expect(() => checkResolved({ ...resolved, triggers: { crons: [] } })).toThrow("unexpected_cron_write");
    expect(() => checkResolved({ ...resolved, vars: { WORKSPACE_SCOPE_RECEIPT_MODE: "enabled" } })).toThrow("override_receipt_credentials");
  });

  it("fails closed on the raw Cloudflare production/preview path even with a resolved config, but permits local development", () => {
    const folder = mkdtempSync(join(tmpdir(), "w5-deploy-plan-test-"));
    try {
      const output = join(folder, "worker.json");
      writeFileSync(output, JSON.stringify(renderDeployment(fixture(), input)));
      expect(() => guardBuild({ WORKERS_CI: "1", MA_AUTH_BOUND_CONFIG: output })).toThrow("not_workers_builds");
      expect(() => guardBuild({ WORKERS_CI_BUILD_UUID: "preview", MA_AUTH_LOCAL_DEV: "1" })).toThrow("not_workers_builds");
      expect(() => guardBuild({ CI: "true", MA_AUTH_LOCAL_DEV: "1" })).toThrow("missing_verified");
      expect(() => guardBuild({ MA_AUTH_LOCAL_DEV: "1" })).not.toThrow();
      expect(() => guardBuild({ GITHUB_ACTIONS: "true", MA_AUTH_BOUND_CONFIG: output })).not.toThrow();
      const authorized = { GITHUB_ACTIONS: "true", MA_AUTH_SYNC_W5_CRON: "1", MA_AUTH_BOUND_CONFIG: output };
      expect(() => guardBuild(authorized)).toThrow("expected_exactly_one_approved_w5_cron");
      writeFileSync(output, JSON.stringify(renderDeployment(fixture(), { ...input, syncCron: true })));
      expect(() => guardBuild(authorized)).not.toThrow();
      expect(() => guardBuild({ ...authorized, GITHUB_ACTIONS: "" })).toThrow("unexpected_cron_write");
      expect(() => guardBuild({ ...authorized, MA_AUTH_SYNC_W5_CRON: "0" })).toThrow("unexpected_cron_write");
    } finally {
      rmSync(folder, { recursive: true, force: true });
    }
  });
});
