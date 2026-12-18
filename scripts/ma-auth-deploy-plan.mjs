import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const workerName = "ma-auth";
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iu;
const identity = {
  binding: "DB", database_name: "ma-hono", database_id: "replace-with-identity-d1-id", migrations_dir: "drizzle/migrations",
};
const receipt = {
  binding: "WORKSPACE_SCOPE_RECEIPT_DB", database_name: "ma-auth-w5-receipts",
  database_id: "replace-with-w5-receipts-d1-id", migrations_dir: "workers/w5-scope-receipts/migrations",
};
const requiredBindingNames = [
  "WORKSPACE_SCOPE_RECEIPT_CLIENT_ID", "WORKSPACE_SCOPE_RECEIPT_KEK", "WORKSPACE_SCOPE_RECEIPT_MODE",
  "WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET", "WORKSPACE_SCOPE_RECEIPT_AUTHORITY",
];

function check(ok, problem) {
  if (!ok) throw new Error(problem);
}

export function parseJsonc(text) {
  const clean = text.replace(/"(?:[^"\\]|\\.)*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//gu,
    x => x.startsWith('"') ? x : " ".repeat(x.length))
    .replace(/"(?:[^"\\]|\\.)*"|,(?=\s*[}\]])/gu, x => x === "," ? "" : x);
  return JSON.parse(clean);
}

function d1Map(config) {
  check(config?.name === workerName && Array.isArray(config.d1_databases) &&
    config.d1_databases.length === 2, "unexpected_worker_or_number_of_d1_bindings");
  const rows = config.d1_databases;
  const basic = (expected) => {
    const matching = rows.filter(row => row?.binding === expected.binding);
    check(matching.length === 1 && matching[0].database_name === expected.database_name,
      "unexpected_or_duplicate_d1_binding");
    return matching[0];
  };
  return { identity: basic(identity), receipt: basic(receipt) };
}

function checkAuthorityService(config) {
  const list = config?.services;
  check(Array.isArray(list) && list.length === 1 && list[0] !== null && typeof list[0] === "object" &&
    Object.keys(list[0]).length === 2 && list[0].binding === "WORKSPACE_SCOPE_RECEIPT_AUTHORITY" &&
    list[0].service === "surreal-ck-hono-edge", "unexpected_w5_authority_service");
}

export function checkTemplate(config) {
  const db = d1Map(config);
  checkAuthorityService(config);
  for (const [given, expected] of [[db.identity, identity], [db.receipt, receipt]]) {
    check(given.database_id === expected.database_id && given.migrations_dir === expected.migrations_dir,
      "unexpected_d1_placeholder_or_migration_path");
  }
  check(config.main === "src/index.ts" && config.build?.command === "node scripts/ma-auth-deploy-plan.mjs" &&
    !("routes" in config) && !("route" in config) && !("env" in config), "unexpected_worker_entry_or_trigger_layout");
  check(JSON.stringify(config.triggers) === JSON.stringify({ crons: ["17 19 * * *"] }), "unexpected_template_cron");
  check(!requiredBindingNames.some(key => key in (config.vars ?? {})) && !config.secrets_store_secrets?.length,
    "receipt_credentials_must_not_come_from_the_template");
}

export function checkResolved(config) {
  const db = d1Map(config);
  checkAuthorityService(config);
  check(uuid.test(db.identity.database_id) && uuid.test(db.receipt.database_id) &&
    db.identity.database_id.toLowerCase() !== db.receipt.database_id.toLowerCase(),
  "unresolved_or_aliased_d1_bindings");
  check(!("triggers" in config) && !("routes" in config) && !("route" in config) && !("env" in config),
    "automatic_deploy_cannot_write_the_owner_cron_or_routes_from_wrangler");
  check(!requiredBindingNames.some(key => key in (config.vars ?? {})) && !config.secrets_store_secrets?.length &&
    config.keep_vars !== true, "automatic_deploy_cannot_override_receipt_credentials");
  return db;
}

export function renderDeployment(config, { root, identityId, receiptId, kvIds = {} }) {
  checkTemplate(config);
  const output = structuredClone(config);
  output.main = resolve(root, config.main);
  output.build.cwd = root;
  const db = d1Map(output);
  for (const [given, id] of [[db.identity, identityId], [db.receipt, receiptId]]) {
    given.database_id = id;
    given.migrations_dir = resolve(root, given.migrations_dir);
  }
  if (output.kv_namespaces) {
    for (const entry of output.kv_namespaces) {
      const placeholder = "replace-with-" + entry.binding.toLowerCase().replaceAll("_", "-") + "-id";
      if (entry.id === placeholder) {
        const val = kvIds[entry.binding];
        check(typeof val === "string" && /^[0-9a-f]{32}$/iu.test(val), "unresolved_kv_binding");
        entry.id = val;
      }
    }
  }
  // Omission differs from crons: []: Wrangler skips the schedules PUT only
  // when the value is undefined. The authenticated deployment compares GETs.
  delete output.triggers;
  checkResolved(output);
  return output;
}

export function guardBuild(environment) {
  check(!environment.WORKERS_CI && !environment.WORKERS_CI_BUILD_UUID,
    "ma-auth_deploy_flow_is_github_actions_not_workers_builds");
  if (environment.MA_AUTH_LOCAL_DEV === "1" && !environment.CI && !environment.GITHUB_ACTIONS) return;
  check(typeof environment.MA_AUTH_BOUND_CONFIG === "string" && environment.MA_AUTH_BOUND_CONFIG.length > 0,
    "missing_verified_ma-auth_deploy_plan");
  const supplied = JSON.parse(readFileSync(environment.MA_AUTH_BOUND_CONFIG, "utf8"));
  checkResolved(supplied);
}

function main(args) {
  if (args[0] === "validate-template" && args.length === 2) {
    checkTemplate(parseJsonc(readFileSync(args[1], "utf8")));
  } else if (args[0] === "render" && args.length === 3) {
    const config = parseJsonc(readFileSync(args[1], "utf8"));
    const rendered = renderDeployment(config, {
      root: dirname(resolve(args[1])),
      identityId: process.env.MA_AUTH_IDENTITY_D1_ID,
      receiptId: process.env.MA_AUTH_RECEIPT_D1_ID,
      kvIds: {
        ADMIN_SESSIONS_KV: process.env.MA_AUTH_ADMIN_KV_ID,
        USER_SESSIONS_KV: process.env.MA_AUTH_USER_KV_ID,
        REGISTRATION_TOKENS_KV: process.env.MA_AUTH_REGISTRATION_KV_ID,
      },
    });
    writeFileSync(args[2], JSON.stringify(rendered, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  } else if (args.length === 0) {
    guardBuild(process.env);
  } else {
    throw new Error("invalid_deploy_plan_command");
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    const safe = error instanceof Error && /^[A-Za-z0-9_-]+$/u.test(error.message)
      ? error.message : "invalid_or_unavailable_local_deploy_config";
    console.error("ma_auth_deploy_plan status=refused reason=" + safe);
    process.exitCode = 2;
  }
}
