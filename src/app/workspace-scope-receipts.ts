import { bodyLimit } from "hono/body-limit";
import type { Context, Hono } from "hono";
import { z } from "zod";
import { createD1WorkspaceScopeReceiptStore } from "../adapters/db/drizzle/workspace-scope-receipt-store";
import type { ClientRepository } from "../domain/clients/repository";
import type { AccessTokenRevocationRepository } from "../domain/tokens/access-token-revocation-repository";
import type { ScopeTokenRequest, ScopeTokenResult, WorkspaceScopeReceiptOptions } from "../domain/tokens/token-service";
import { importScopeReceiptSeal } from "../domain/tokens/workspace-scope-receipt";
import { isWorkspaceScopeReceiptClient } from "../domain/tokens/workspace-scope-receipt-client";
import { sha256Base64Url } from "../lib/hash";
import type { W5ReadinessCategory, W5ReadinessTrace } from "./workspace-receipt-readiness-log";

export const WORKSPACE_RECEIPT_PROTOCOL = "workspace-scope-receipt/v1";
export const WORKSPACE_RECEIPT_RECOVERY_HEADER = "x-workspace-scope-receipt-recovery";
export const WORKSPACE_RECEIPT_RECOVERY_MODE = "primary-read-only/v1";
const tenantSlug = "ck";
const statusPath = `/t/${tenantSlug}/scope-receipt/status`;
const issuePath = `/t/${tenantSlug}/scope-receipt`;
export function isWorkspaceScopeReceiptRequest(url: URL, oidcHost: string) {
  return url.origin === `https://${oidcHost}` && (url.pathname === statusPath || url.pathname === issuePath);
}
// This hosted-only callback is never taken from a request, client registration,
// IdP setting, Origin response, or environment variable.
const authorityUrl = "https://l.maplayer.top/api/internal/idp/workspace-receipt-authority";
const authorityProtocolHeader = "x-workspace-scope-receipt-protocol";
const authorityProbeTimeoutMs = 1_200;
const authorityProbeHoldMs = 5_000;
const body = z.strictObject({
  subject_token: z.string().min(1).max(16384),
  claims: z.strictObject({
    db: z.string().regex(/^ws_[a-z0-9_]{1,74}$/u),
    ac: z.enum(["admin", "participant"]),
    RL: z.tuple([z.enum(["Owner", "Editor", "Viewer"])]),
  }),
  operation_id: z.string().regex(/^[1-9]\d{12}\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u),
  proof: z.string().regex(/^[a-zA-Z0-9_-]{43}$/u),
  recover_only: z.literal(true).optional(),
}).refine(({ claims }) => claims.ac === "admin"
  ? claims.RL[0] === "Owner" || claims.RL[0] === "Viewer"
  : claims.RL[0] === "Editor");

type ListenerMode = "off" | "prepared" | "enabled";
export type WorkspaceScopeReceiptRuntime = {
  mode: ListenerMode;
  status(tenantId?: string, trace?: W5ReadinessTrace): Promise<boolean>;
  clientId?: string;
  options(tenantId: string, wire: z.infer<typeof body>): WorkspaceScopeReceiptOptions | null;
  sweep?: () => Promise<number>;
};

type AuthorityService = { fetch(request: Request): Promise<Response> };
type DedicatedD1 = D1Database;
type ProbeResult = { ready: boolean; category: W5ReadinessCategory };
type ReadinessProbe = { fingerprint: string; startedAt: number; result: Promise<ProbeResult> };
// Cache/coalesce only the empty GET and only within this isolate. The raw
// credential is not the cache key. Actual receipt authorization never uses it.
const readinessByTransport = new WeakMap<AuthorityService, ReadinessProbe>();

function isAuthorityService(value: unknown): value is AuthorityService {
  return typeof value === "object" && value !== null && "fetch" in value && typeof value.fetch === "function";
}
function authorityRequest(init: RequestInit): Request {
  // Even through a service binding, the existing edge proxy sees and checks
  // the same exact public host and path. No redirects or global-fetch fallback.
  return new Request(authorityUrl, { ...init, redirect: "manual", cache: "no-store" });
}

async function checkOriginCredential(authorization: string, transport: AuthorityService, trace?: W5ReadinessTrace): Promise<boolean> {
  const fingerprint = await sha256Base64Url(authorization);
  const now = Date.now();
  const prior = readinessByTransport.get(transport);
  if (prior?.fingerprint === fingerprint && now >= prior.startedAt && now - prior.startedAt < authorityProbeHoldMs) {
    const result = await prior.result;
    trace?.finish(result.category, "cached");
    return result.ready;
  }
  const result = (async (): Promise<ProbeResult> => {
    let signal: AbortSignal | undefined;
    let invoked = false;
    try {
      signal = AbortSignal.timeout(authorityProbeTimeoutMs);
      const request = authorityRequest({
        method: "GET", signal,
        headers: { Authorization: authorization },
      });
      trace?.dispatched();
      invoked = true;
      const reply = await transport.fetch(request);
      const ready = reply.status === 204 && !reply.redirected && !reply.headers.has("Location")
        && reply.headers.get(authorityProtocolHeader) === WORKSPACE_RECEIPT_PROTOCOL;
      if (ready) return { ready, category: "probe_verified" };
      void reply.body?.cancel().catch(() => {});
      const category =
        reply.redirected || reply.headers.has("Location") || [301, 302, 303, 307, 308].includes(reply.status)
          ? "probe_redirect_rejected"
          : reply.status === 401 ? "probe_unauthorized"
          : reply.status === 403 ? "probe_forbidden"
          : reply.status === 404 ? "probe_not_found"
          : reply.status === 429 ? "probe_rate_limited"
          : reply.status >= 500 ? "probe_upstream_error"
          : reply.status === 204 ? "probe_protocol_rejected" : "probe_status_rejected";
      return { ready, category };
    } catch {
      return { ready: false, category: !invoked ? "probe_setup_failed"
        : signal?.aborted ? "probe_timeout" : "probe_transport_failed" };
    }
  })();
  readinessByTransport.set(transport, { fingerprint, startedAt: now, result });
  const checked = await result;
  trace?.finish(checked.category);
  return checked.ready;
}

function isDedicatedD1(value: unknown): value is DedicatedD1 {
  return typeof value === "object" && value !== null && "withSession" in value && typeof value.withSession === "function";
}
function chooseMode(value: unknown): ListenerMode {
  return value === "prepared" || value === "enabled" ? value : "off";
}

// Treat a readiness probe as binding/schema/registered client validation, not an issuance test.
export function createWorkspaceScopeReceiptRuntime({
  env, platformRoot, identityDb, clients, revocations,
}: {
  env: Record<string, unknown>; platformRoot: string; identityDb: D1Database;
  clients: ClientRepository; revocations: Pick<AccessTokenRevocationRepository, "isRevoked">;
}): WorkspaceScopeReceiptRuntime {
  const mode = chooseMode(env.WORKSPACE_SCOPE_RECEIPT_MODE);
  const db = env.WORKSPACE_SCOPE_RECEIPT_DB;
  const secret = env.WORKSPACE_SCOPE_RECEIPT_KEK;
  const clientId = env.WORKSPACE_SCOPE_RECEIPT_CLIENT_ID;
  const originSecret = env.WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET;
  const transport = env.WORKSPACE_SCOPE_RECEIPT_AUTHORITY;
  const dormant = (category: W5ReadinessCategory): WorkspaceScopeReceiptRuntime => ({
    mode, async status(_tenantId, trace) { trace?.finish(category); return false; }, options: () => null,
  });
  if (mode === "off") return dormant("runtime_off");
  if (platformRoot !== "maplayer.top") return dormant("platform_root_rejected");
  if (db === identityDb) return dormant("db_binding_aliased");
  if (!isDedicatedD1(db)) return dormant("db_binding_unavailable");
  if (typeof secret !== "string" || !/^[a-fA-F0-9]{64}$/u.test(secret)) return dormant("seal_config_rejected");
  if (typeof clientId !== "string" || !/^[a-zA-Z0-9_-]{1,128}$/u.test(clientId)) return dormant("client_id_config_rejected");
  if (typeof originSecret !== "string") return dormant("authority_credential_missing");
  if (originSecret === secret || originSecret.length < 8 || originSecret.length > 1024
    || !/^[!-~]+$/u.test(originSecret)) return dormant("authority_credential_rejected");
  if (!isAuthorityService(transport)) return dormant("authority_service_unavailable");
  const store = createD1WorkspaceScopeReceiptStore(db);
  const authorization = `Bearer ${originSecret}`;
  const linked = async (tenantId: string) => {
    const client = await clients.findByClientId(clientId);
    return client !== null && isWorkspaceScopeReceiptClient(client, tenantId, clientId);
  };
  // The current version alone provides the encryption key, never D1 or a
  // previous version. It is independent from the reverse authority credential.
  const resolveSeal = () => importScopeReceiptSeal(secret);

  const checkedConfiguration = async (tenantId?: string, trace?: W5ReadinessTrace) => {
    const fail = (category: W5ReadinessCategory) => { trace?.finish(category); return false; };
    if (!tenantId) return fail("tenant_unresolved");
    let failure: W5ReadinessCategory = "client_read_failed";
    try {
      const client = await clients.findByClientId(clientId);
      if (client === null) return fail("client_missing");
      if (!isWorkspaceScopeReceiptClient(client, tenantId, clientId)) return fail("client_rejected");
      failure = "receipt_schema_read_failed";
      if (!await store.ready()) return fail("receipt_schema_rejected");
      failure = "seal_import_failed";
      if (await resolveSeal() === null) return fail("seal_import_rejected");
      failure = "probe_setup_failed";
      return await checkOriginCredential(authorization, transport, trace);
    } catch {
      return fail(failure);
    }
  };

  return {
    mode, status: checkedConfiguration, clientId,
    sweep: () => store.collectExpiredIfDue(),
    options(tenantId, wire) {
      if (mode !== "enabled") return null;
      let ready: Promise<boolean> | undefined;
      return {
        expectedClientId: clientId, store, revocations,
        resolveSeal: async () => await (ready ??= store.ready()) ? resolveSeal() : null,
        envelope: { operationId: wire.operation_id, proof: wire.proof,
          ...(wire.recover_only === true ? { recoveryOnly: true } : {}) },
        async readCurrentWorkspaceRevision(input) {
          // Trusted linked metadata is re-read. A supplied URL, role or revision
          // from an HTTP caller cannot substitute for a current Origin proof.
          if (input.tenant !== tenantId) return null;
          try {
            if (!await linked(tenantId)) return null;
            // Do not rely on the readiness GET or its cache. Every real proof
            // has its own exact credential, operation and current checks.
            const response = await transport.fetch(authorityRequest({
              method: "POST", signal: AbortSignal.timeout(2500),
              headers: { Authorization: authorization, "Content-Type": "application/json", Accept: "application/json" },
              body: JSON.stringify({
                operationId: wire.operation_id, subject: input.subject, database: input.db, role: input.access,
                sourceDigest: await sha256Base64Url(wire.subject_token),
              }),
            }));
            // A live rejection proves the local readiness snapshot is stale
            // (for example Origin rotated the credential without draining).
            if (response.status === 401) readinessByTransport.delete(transport);
            if (response.status !== 200 || response.redirected || response.headers.has("Location")) {
              void response.body?.cancel().catch(() => {});
              return null;
            }
            const verdict = z.strictObject({
              protocol: z.literal(WORKSPACE_RECEIPT_PROTOCOL),
              revision: z.string().regex(/^[a-zA-Z0-9._:-]{1,128}$/u),
              workspace_read_only: z.literal(true).optional(),
            }).safeParse(await response.json());
            if (!verdict.success) return null;
            return verdict.data.workspace_read_only === true
              ? { revision: verdict.data.revision, workspaceReadOnly: true }
              : verdict.data.revision;
          } catch {
            return null;
          }
        },
      };
    },
  };
}

export function mountWorkspaceScopeReceiptRoutes(
  app: Hono,
  {
    runtime, oidcHost, resolveTenant, issue, record, trace,
  }: {
    runtime?: WorkspaceScopeReceiptRuntime; oidcHost: string; trace?: W5ReadinessTrace;
    resolveTenant(url: string): Promise<string | null>;
    issue(context: Context, request: ScopeTokenRequest, options: WorkspaceScopeReceiptOptions): Promise<ScopeTokenResult | null>;
    record(outcome: "minted" | "replayed" | "rejected", status: number): void;
  },
) {
  const belongs = (c: Context) => new URL(c.req.url).origin === `https://${oidcHost}`;
  const header = (c: Context) => { c.header("Cache-Control", "no-store"); c.header("Pragma", "no-cache"); };
  app.get(statusPath, async c => {
    if (!belongs(c)) {
      trace?.finish("route_not_matched");
      return c.notFound();
    }
    header(c);
    c.header(WORKSPACE_RECEIPT_RECOVERY_HEADER, WORKSPACE_RECEIPT_RECOVERY_MODE);
    const mode = runtime?.mode ?? "off";
    if (mode === "off" || runtime === undefined) {
      trace?.finish("runtime_off");
      return c.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, mode, bindingsReady: false }, 200);
    }
    let tenant: string | null;
    try {
      tenant = await resolveTenant(c.req.url);
    } catch {
      trace?.finish("tenant_read_failed");
      tenant = null;
    }
    if (tenant === null) trace?.finish("tenant_unresolved");
    const bindingsReady = tenant !== null && await runtime.status(tenant, trace);
    return c.json({ protocol: WORKSPACE_RECEIPT_PROTOCOL, mode, bindingsReady }, 200);
  });
  app.post(issuePath, async (c, next) => {
    if (!belongs(c) || runtime?.mode !== "enabled") return c.notFound();
    header(c);
    return next();
  }, bodyLimit({ maxSize: 20_480 }), async c => {
    const auth = c.req.header("authorization");
    // Never accept a publicly registered client or browser token alone.
    if (typeof auth !== "string" || auth.length > 4096 || !/^Basic [A-Za-z0-9+/]+=*$/iu.test(auth)) {
      return c.json({ error: "invalid_client" }, 401);
    }
    if (c.req.header("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
      return c.json({ error: "invalid_request" }, 400);
    }
    const parsed = body.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const tenant = await resolveTenant(c.req.url).catch(() => null);
    if (tenant === null) return c.notFound();
    const options = runtime!.options(tenant, parsed.data);
    if (options === null) return c.json({ error: "temporarily_unavailable" }, 503);
    try {
      const result = await issue(c, {
        authorizationHeader: auth, claims: parsed.data.claims, subjectToken: parsed.data.subject_token,
        requestedClientId: null, requestedClientSecret: null,
      }, options);
      if (result === null || result.kind !== "success") {
        const status = result?.status ?? 400;
        record("rejected", status);
        if (status === 401) c.header("WWW-Authenticate", 'Basic realm="scope-receipt", error="invalid_client"');
        return c.json({ error: result?.error ?? "invalid_grant" }, status);
      }
      if ((result.receiptSource !== "minted" && result.receiptSource !== "replayed")
          || (parsed.data.recover_only === true && result.receiptSource !== "replayed")) {
        record("rejected", 503);
        return c.json({ error: "temporarily_unavailable" }, 503);
      }
      c.header("X-Workspace-Scope-Receipt-Protocol", WORKSPACE_RECEIPT_PROTOCOL);
      c.header(WORKSPACE_RECEIPT_RECOVERY_HEADER, WORKSPACE_RECEIPT_RECOVERY_MODE);
      record(result.receiptSource, 200);
      return c.json(result.response, 200);
    } catch {
      record("rejected", 503);
      return c.json({ error: "temporarily_unavailable" }, 503);
    }
  });
}

export async function sweepWorkspaceScopeReceipts(env: Record<string, unknown>) {
  const mode = chooseMode(env.WORKSPACE_SCOPE_RECEIPT_MODE);
  if (mode === "off") return { result: "off" } as const;
  const db = env.WORKSPACE_SCOPE_RECEIPT_DB;
  const identityDb = env.DB;
  if (!isDedicatedD1(identityDb) || db === identityDb || !isDedicatedD1(db)) {
    return { result: "binding_unavailable" } as const;
  }
  const store = createD1WorkspaceScopeReceiptStore(db);
  if (!await store.ready().catch(() => false)) return { result: "binding_unavailable" } as const;
  let removed = 0;
  for (let batch = 0; batch < 4; batch++) {
    const count = await store.collectExpired(512);
    removed += count;
    if (count < 512) break;
  }
  return { result: "ok", removed, oldestExpiredAgeMs: await store.oldestExpiredAgeMs() } as const;
}

export async function observeScheduledWorkspaceScopeReceiptSweep(
  env: Record<string, unknown>,
  scheduledTime: number | null,
) {
  const event = "workspace_scope_receipt_cleanup";
  try {
    const outcome = await sweepWorkspaceScopeReceipts(env);
    if (outcome.result === "off") return;
    const line = JSON.stringify({ event, scheduledTime, ...outcome });
    // Log aggregate backlog, never a receipt fingerprint, time of issuance,
    // ciphertext, or raw failure. A successful batch is not a proof of SLA.
    if (outcome.result !== "ok" || outcome.oldestExpiredAgeMs !== null) console.warn(line);
    else console.info(line);
  } catch {
    console.warn(JSON.stringify({ event, scheduledTime, result: "unavailable" }));
  }
}
