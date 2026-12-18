// Opt-in subprocess for the other repository's isolated integration. No input or output contains
// a raw source/ticket/proof. The synthetic JWTs and proof are only on the intended loopback request.
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { exportJWK, generateKeyPair } from "jose";

const require = createRequire(import.meta.url);
const requireWrangler = createRequire(require.resolve("wrangler/package.json"));
const { build } = requireWrangler("esbuild");
const { Miniflare, convertV4MiniflareOptions } = requireWrangler("miniflare");
const bundled = await build({
  entryPoints: [fileURLToPath(new URL("./workspace-scope-receipt-worker.ts", import.meta.url))],
  bundle: true, write: false, format: "esm", platform: "browser", target: "es2022",
});
const script = bundled.outputFiles[0].text;
const persist = await mkdtemp(join(tmpdir(), "w5-cross-local-d1-"));
const schema = new URL("../../workers/w5-scope-receipts/migrations/0001_init.sql", import.meta.url);
const tenantId = "workspace-receipt-test";
const sourceType = { id: "cross-local-source", tenantId, kid: "cross-local-source", alg: "RS256", kty: "RSA", status: "overlap" };
const ticketType = { id: "cross-local-ticket", tenantId, kid: "cross-local-ticket", alg: "RS256", kty: "RSA", status: "active" };
let mf;
let options;
const write = value => process.stdout.write(JSON.stringify(value) + "\n");

async function start(initialize) {
  mf = new Miniflare(convertV4MiniflareOptions(options));
  const url = await mf.ready;
  const database = await mf.getD1Database("DB");
  if (initialize) {
    const sql = (await readFile(schema, "utf8")).replace(/^--.*$/gmu, "");
    await database.batch(sql.split(";").map(s => s.trim()).filter(Boolean).map(s => database.prepare(s)));
  }
  write({ port: Number(url.port) });
}

try {
  // No asynchronous gap between the readline interface and its async iterator:
  // on slow fixture startup a queued control line must not be consumed early.
  const incoming = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of incoming) {
    const input = JSON.parse(line);
    if (!options && input.action === "initialize") {
      if (!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}\/current$/.test(input.origin)) throw new Error("only loopback authorized");
      const { publicKey, privateKey } = await generateKeyPair("RS256", { extractable: true });
      const keys = [
        { key: { ...sourceType, publicJwk: { ...input.sourcePublic, kid: sourceType.kid, alg: "RS256", use: "sig" } } },
        { key: { ...ticketType, publicJwk: { ...(await exportJWK(publicKey)), kid: ticketType.kid, alg: "RS256", use: "sig" } }, privateJwk: await exportJWK(privateKey) },
      ];
      options = {
        script, modules: true, compatibilityDate: "2026-03-21", host: "127.0.0.1", port: 0,
        d1Databases: { DB: "w5_local_cross_proof" },
        resourcePersistencePath: persist,
        bindings: { W5_FIXTURE_KEYS: JSON.stringify(keys), W5_FIXTURE_SEAL: randomBytes(32).toString("hex"), W5_CROSS_FIXTURE: JSON.stringify(input.identity) },
        serviceBindings: {
          ORIGIN_PROOF: async request => fetch(input.origin, {
            method: "POST", body: await request.text(), redirect: "error",
            headers: { "Content-Type": "application/json", "X-Local-Fixture-Proof": input.internal },
          }),
        },
      };
      await start(true);
    } else if (options && input.action === "restart") {
      await mf.dispose();
      await start(false);
    } else if (options && input.action === "audit") {
      const db = await mf.getD1Database("DB");
      write(await db.prepare("SELECT count(*) AS total, count(capsule) AS finished FROM workspace_scope_receipt").first());
    } else if (input.action === "stop") {
      break;
    } else {
      throw new Error("unexpected fixture action");
    }
  }
} finally {
  await mf?.dispose();
  await rm(persist, { recursive: true, force: true });
}
