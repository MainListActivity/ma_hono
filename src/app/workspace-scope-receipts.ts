import { bodyLimit } from "hono/body-limit";
import type { Context, Hono } from "hono";
import { z } from "zod";
import { createD1WorkspaceScopeReceiptStore } from "../adapters/db/drizzle/workspace-scope-receipt-store";
import type { ClientRepository } from "../domain/clients/repository";
import type { ClaimHookConfig, ClaimHookContext, ClaimHookFetcher } from "../domain/clients/claim-hook-client";
import type { AccessTokenRevocationRepository } from "../domain/tokens/access-token-revocation-repository";
import type { ScopeTokenRequest, ScopeTokenResult, WorkspaceScopeReceiptOptions } from "../domain/tokens/token-service";
import { importScopeReceiptSeal } from "../domain/tokens/workspace-scope-receipt";
import { sha256Base64Url } from "../lib/hash";

export const WORKSPACE_RECEIPT_PROTOCOL = "workspace-scope-receipt/v1";
export const WORKSPACE_RECEIPT_RECOVERY_HEADER = "x-workspace-scope-receipt-recovery";
export const WORKSPACE_RECEIPT_RECOVERY_MODE = "primary-read-only/v1";
const tenantSlug = "ck";
const statusPath = `/t/${tenantSlug}/scope-receipt/status`;
const issuePath = `/t/${tenantSlug}/scope-receipt`;
export function isWorkspaceScopeReceiptRequest(url: URL, oidcHost: string) {
  return url.origin === `https://${oidcHost}` && (url.pathname === statusPath || url.pathname === issuePath);
}
const defaultHook = "/api/internal/idp/default-scope";
const authorityHook = "/api/internal/idp/workspace-receipt-authority";
const body = z.strictObject({
  subject_token: z.string().min(1).max(16384),
  claims: z.strictObject({
    db: z.string().regex(/^ws_[a-z0-9_]{1,74}$/u),
    ac: z.enum(["admin", "participant"]),
    RL: z.tuple([z.enum(["Owner", "Editor"])]),
  }),
  operation_id: z.string().regex(/^[1-9]\d{12}\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u),
  proof: z.string().regex(/^[a-zA-Z0-9_-]{43}$/u),
  recover_only: z.literal(true).optional(),
}).refine(({ claims }) => claims.RL[0] === (claims.ac === "admin" ? "Owner" : "Editor"));

type ListenerMode = "off" | "prepared" | "enabled";
export type WorkspaceScopeReceiptRuntime = {
  mode: ListenerMode;
  status(tenantId?: string): Promise<boolean>;
  clientId?: string;
  options(tenantId: string, wire: z.infer<typeof body>): WorkspaceScopeReceiptOptions | null;
  claimHookFetcher?: ClaimHookFetcher;
  sweep?: () => Promise<number>;
};

type Fetcher = (input: URL, init: RequestInit) => Promise<Response>;
type DedicatedD1 = D1Database;
type SecretReference = { get(): Promise<unknown> };

function isDedicatedD1(value: unknown): value is DedicatedD1 {
  return typeof value === "object" && value !== null && "withSession" in value && typeof value.withSession === "function";
}
function isSecretReference(value: unknown): value is SecretReference {
  return typeof value === "object" && value !== null && "get" in value && typeof value.get === "function";
}
function chooseMode(value: unknown): ListenerMode {
  return value === "prepared" || value === "enabled" ? value : "off";
}

// Treat a readiness probe as binding/schema/registered client validation, not an issuance test.
export function createWorkspaceScopeReceiptRuntime({
  env, platformRoot, identityDb, clients, revocations, transport = (url, init) => fetch(url, init),
}: {
  env: Record<string, unknown>; platformRoot: string; identityDb: D1Database;
  clients: ClientRepository; revocations: Pick<AccessTokenRevocationRepository, "isRevoked">;
  transport?: Fetcher;
}): WorkspaceScopeReceiptRuntime {
  const mode = chooseMode(env.WORKSPACE_SCOPE_RECEIPT_MODE);
  const db = env.WORKSPACE_SCOPE_RECEIPT_DB;
  const secret = env.WORKSPACE_SCOPE_RECEIPT_KEK;
  const clientId = env.WORKSPACE_SCOPE_RECEIPT_CLIENT_ID;
  if (mode === "off" || db === identityDb || !isDedicatedD1(db) || !isSecretReference(secret)
    || typeof clientId !== "string" || !/^[a-zA-Z0-9_-]{1,128}$/u.test(clientId)) {
    return { mode, status: async () => false, options: () => null };
  }
  const store = createD1WorkspaceScopeReceiptStore(db);
  const expectedOrigin = `https://l.${platformRoot}`;
  const linked = async (tenantId: string) => {
    const client = await clients.findByClientId(clientId);
    if (client === null || client.tenantId !== tenantId || client.clientId !== clientId
      || client.applicationType !== "web" || client.trustLevel !== "first_party_trusted"
      || client.tokenEndpointAuthMethod !== "client_secret_basic" || client.clientSecretHash === null) return null;
    const header = client.claimHookAuthHeaderValue;
    if (client.claimHookUrl !== expectedOrigin + defaultHook
      || client.claimHookAuthHeaderName?.toLowerCase() !== "authorization"
      || typeof header !== "string" || header.length > 1024 || !/^Bearer [^\s]+$/u.test(header)) return null;
    return { auth: header, url: new URL(authorityHook, expectedOrigin) };
  };
  // Unlike secret_text, this mandatory binding is a Secrets Store reference;
  // no mutable value or old key is cached in the Worker.
  const resolveSeal = async () => importScopeReceiptSeal(await secret.get());

  async function checkedConfiguration(tenantId?: string) {
    if (!tenantId) return false;
    try {
      return (await linked(tenantId)) !== null && await store.ready() && (await resolveSeal()) !== null;
    } catch {
      return false;
    }
  }

  const claimHookFetcher: ClaimHookFetcher = async (config: ClaimHookConfig, input: ClaimHookContext) => {
    // The older application endpoint and claim semantics stay unchanged; only
    // the new protocol disables redirect-following and fails closed on a bad response.
    if (config.url !== expectedOrigin + defaultHook
      || config.authHeaderName?.toLowerCase() !== "authorization"
      || typeof config.authHeaderValue !== "string" || !/^Bearer [^\s]+$/u.test(config.authHeaderValue)) {
      throw new Error("workspace-delegation-config-invalid");
    }
    const url = new URL(config.url);
    url.searchParams.set("subject", input.subject);
    if (input.email) url.searchParams.set("email", input.email);
    const response = await transport(url, {
      headers: { Accept: "application/json", Authorization: config.authHeaderValue },
      redirect: "manual", signal: AbortSignal.timeout(2500), cache: "no-store",
    });
    if (!response.ok) throw new Error("workspace-delegation-unavailable");
    const value: unknown = await response.json();
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error("workspace-delegation-invalid");
    return value as Record<string, unknown>;
  };

  return {
    mode, status: checkedConfiguration, clientId, claimHookFetcher,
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
            const link = await linked(tenantId);
            if (link === null) return null;
            const response = await transport(link.url, {
              method: "POST", redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(2500),
              headers: { Authorization: link.auth, "Content-Type": "application/json", Accept: "application/json" },
              body: JSON.stringify({
                operationId: wire.operation_id, subject: input.subject, database: input.db, role: input.access,
                sourceDigest: await sha256Base64Url(wire.subject_token),
              }),
            });
            if (!response.ok) return null;
            const verdict = z.strictObject({
              protocol: z.literal(WORKSPACE_RECEIPT_PROTOCOL),
              revision: z.string().regex(/^[a-zA-Z0-9._:-]{1,128}$/u),
            }).safeParse(await response.json());
            return verdict.success ? verdict.data.revision : null;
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
    runtime, oidcHost, resolveTenant, issue, record,
  }: {
    runtime?: WorkspaceScopeReceiptRuntime; oidcHost: string;
    resolveTenant(url: string): Promise<string | null>;
    issue(context: Context, request: ScopeTokenRequest, options: WorkspaceScopeReceiptOptions, hook?: ClaimHookFetcher): Promise<ScopeTokenResult | null>;
    record(outcome: "minted" | "replayed" | "rejected", status: number): void;
  },
) {
  const belongs = (c: Context) => new URL(c.req.url).origin === `https://${oidcHost}`;
  const header = (c: Context) => { c.header("Cache-Control", "no-store"); c.header("Pragma", "no-cache"); };
  app.get(statusPath, async c => {
    if (!belongs(c)) return c.notFound();
    header(c);
    c.header(WORKSPACE_RECEIPT_RECOVERY_HEADER, WORKSPACE_RECEIPT_RECOVERY_MODE);
    const mode = runtime?.mode ?? "off";
    const tenant = mode === "off" ? null : await resolveTenant(c.req.url).catch(() => null);
    const bindingsReady = runtime !== undefined && tenant !== null && await runtime.status(tenant);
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
      }, options, runtime!.claimHookFetcher);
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
