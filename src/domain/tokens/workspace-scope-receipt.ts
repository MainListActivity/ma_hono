// Prototype: no HTTP endpoint accepts this envelope. Origin must assign creation
// time from its durable operation, not from a browser clock or request field.
export const SCOPE_RECEIPT_WINDOW_MS = 60_000;
export const SCOPE_RECEIPT_FUTURE_SKEW_MS = 2_000;
const VERSION = "workspace-scope-receipt/v1";
const MAX_TICKET_BYTES = 16_384;
const utf8 = new TextEncoder();

export interface ScopeReceiptEnvelope {
  operationId: string;
  proof: string; // 32 random bytes; volatile per-operation material, never a D1 field.
}

type ScopeReceiptKey = { key: string; binding: string };
export type ScopeReceiptClaim = ScopeReceiptKey & {
  createdAtMs: number;
  expiresAtMs: number;
};

export interface WorkspaceScopeReceiptStore {
  reserve(claim: ScopeReceiptClaim): Promise<boolean>;
  read(key: string): Promise<{ binding: string; capsule: string | null; observedAtMs: number } | null>;
  complete(receipt: ScopeReceiptKey & { capsule: string; expiresAtMs: number }): Promise<{ observedAtMs: number } | null>;
}

export interface ScopeReceiptAuthority {
  tenant: string;
  issuer: string;
  client: string;
  sourceClient: string;
  audience: string;
  subject: string;
  accountRevision: string;
  workspaceRevision: string;
  sourceTokenDigest: string;
  sourceExpiresAtSeconds: number;
  scope: string;
  effectiveClaims: Record<string, unknown>;
}

type ReceiptResult =
  | { kind: "ready"; source: "minted" | "replayed"; accessToken: string; expiresIn: number }
  | { kind: "denied" | "pending" | "unavailable" };

function base64url(bytes: Uint8Array<ArrayBuffer>): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function unbase64url(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[a-zA-Z0-9_-]+$/u.test(value)) throw new Error("Invalid receipt encoding");
  const bytes = Uint8Array.from(atob(value.replace(/-/gu, "+").replace(/_/gu, "/")), c => c.charCodeAt(0));
  if (base64url(bytes) !== value) throw new Error("Invalid receipt encoding");
  return bytes;
}

async function digest(value: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", value));
}

function canonicalJson(value: unknown, depth = 0): string {
  if (depth > 20) throw new Error("Invalid receipt claims");
  if (typeof value !== "object" || value === null) return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(item => canonicalJson(item, depth + 1)).join(",") + "]";
  const obj = value as Record<string, unknown>;
  return "{" + Object.keys(obj).sort().map(k => JSON.stringify(k) + ":" + canonicalJson(obj[k], depth + 1)).join(",") + "}";
}

function parseWindow(operationId: string, now: number) {
  // The timestamp is embedded in the ID, so deleting a row cannot let a
  // request choose a later expiry for that same ID.
  const match = /^([1-9]\d{12})\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.exec(operationId);
  if (match === null || !Number.isSafeInteger(now)) return null;
  const createdAtMs = Number(match[1]);
  const expiresAtMs = createdAtMs + SCOPE_RECEIPT_WINDOW_MS;
  return createdAtMs <= now + SCOPE_RECEIPT_FUTURE_SKEW_MS && now < expiresAtMs
    ? { createdAtMs, expiresAtMs }
    : null;
}

async function material(envelope: ScopeReceiptEnvelope, authority: ScopeReceiptAuthority) {
  const proof = unbase64url(envelope.proof);
  if (proof.byteLength !== 32) throw new Error("Invalid receipt proof");
  const sourceDigest = unbase64url(authority.sourceTokenDigest);
  if (sourceDigest.byteLength !== 32) throw new Error("Invalid receipt source");
  const rawClaims = JSON.stringify(authority.effectiveClaims);
  if (rawClaims.length > MAX_TICKET_BYTES) throw new Error("Invalid receipt claims");
  const claims = canonicalJson(JSON.parse(rawClaims));
  // Keep the key shared across subjects of this tenant/client. If a different
  // account reuses the same ID, it must conflict, not allocate another slot.
  const key = base64url(await digest(utf8.encode(JSON.stringify([
    VERSION, "lookup", authority.tenant, authority.client, envelope.operationId,
  ]))));
  const binding = base64url(await digest(utf8.encode(JSON.stringify([
    VERSION, "binding", key, authority.issuer, authority.audience, authority.sourceClient,
    authority.subject, authority.accountRevision, authority.workspaceRevision,
    authority.sourceTokenDigest, authority.sourceExpiresAtSeconds,
    authority.scope, claims, base64url(await digest(proof)),
  ]))));
  const additionalData = utf8.encode(JSON.stringify([VERSION, key, binding]));
  const ikm = await crypto.subtle.importKey("raw", proof, "HKDF", false, ["deriveKey"]);
  const sealingKey = await crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt: sourceDigest, info: additionalData,
  }, ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  return { key, binding, sealingKey, additionalData };
}

async function seal(token: string, key: CryptoKey, additionalData: Uint8Array<ArrayBuffer>) {
  const plaintext = utf8.encode(token);
  if (plaintext.length === 0 || plaintext.length > MAX_TICKET_BYTES) throw new Error("Invalid receipt ticket");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const bytes = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, plaintext));
  return base64url(iv) + "." + base64url(bytes);
}

async function unseal(capsule: string, key: CryptoKey, additionalData: Uint8Array<ArrayBuffer>) {
  if (capsule.length > 22_000) throw new Error("Invalid receipt capsule");
  const [encodedIv, encodedBytes, ...rest] = capsule.split(".");
  if (!encodedIv || !encodedBytes || rest.length !== 0) throw new Error("Invalid receipt capsule");
  const iv = unbase64url(encodedIv);
  const encoded = unbase64url(encodedBytes);
  if (iv.length !== 12 || encoded.length <= 16 || encoded.length > MAX_TICKET_BYTES + 16) {
    throw new Error("Invalid receipt capsule");
  }
  return new TextDecoder("utf-8", { fatal: true }).decode(await crypto.subtle.decrypt({
    name: "AES-GCM", iv, additionalData,
  }, key, encoded));
}

/** Must be called only after the confidential client, source JWT and effective
 * scope were checked. current() must be a fresh server-side permission proof.
 * A reserved row never transfers ownership, even if signing timed out or the
 * isolate died before publication. No token is released before durable commit.
 */
export async function runWorkspaceScopeReceipt({
  envelope, authority, store, current, mint, verify, now = Date.now,
}: {
  envelope: ScopeReceiptEnvelope;
  authority: ScopeReceiptAuthority;
  store: WorkspaceScopeReceiptStore;
  current(): Promise<boolean>;
  mint(): Promise<string>;
  verify(token: string): Promise<number | null>;
  now?: () => number;
}): Promise<ReceiptResult> {
  const proposed = typeof envelope?.operationId === "string" ? parseWindow(envelope.operationId, now()) : null;
  if (proposed === null || typeof envelope.proof !== "string" || envelope.proof.length !== 43
      || !Number.isSafeInteger(authority.sourceExpiresAtSeconds)
      || authority.sourceExpiresAtSeconds <= Math.floor(now() / 1000)) return { kind: "denied" };

  // An originally short-lived user session also shortens the durable record;
  // updating a later "remaining time" response cannot extend either limit.
  const window = {
    createdAtMs: proposed.createdAtMs,
    expiresAtMs: Math.min(proposed.expiresAtMs, authority.sourceExpiresAtSeconds * 1000),
  };
  if (window.expiresAtMs <= Math.max(now(), window.createdAtMs)) return { kind: "denied" };

  let handles: Awaited<ReturnType<typeof material>>;
  try {
    handles = await material(envelope, authority);
  } catch {
    return { kind: "denied" };
  }

  try {
    if (!await current()) return { kind: "denied" };
    const { key, binding, sealingKey, additionalData } = handles;
    let accessToken: string;
    let observedAtMs: number;
    const owner = await store.reserve({ key, binding, ...window });
    if (owner) {
      accessToken = await mint();
      // No transfer if the insert or commit acknowledgement is lost. A
      // duplicate may read the published capsule, but may not re-sign.
      const signedExp = await verify(accessToken);
      if (signedExp === null || !Number.isSafeInteger(signedExp) || signedExp > authority.sourceExpiresAtSeconds) {
        return { kind: "denied" };
      }
      const capsule = await seal(accessToken, sealingKey, additionalData);
      const stored = await store.complete({ key, binding, capsule, expiresAtMs: signedExp * 1000 });
      if (stored === null) return { kind: "unavailable" };
      observedAtMs = stored.observedAtMs;
    } else {
      const receipt = await store.read(key);
      if (receipt === null) return { kind: "unavailable" };
      if (receipt.binding !== binding) return { kind: "denied" };
      if (receipt.capsule === null) return { kind: "pending" };
      observedAtMs = receipt.observedAtMs;
      accessToken = await unseal(receipt.capsule, sealingKey, additionalData);
    }

    // Checks are mandatory on recovery, not only during the original mint.
    const exp = await verify(accessToken);
    if (exp === null || !Number.isSafeInteger(exp) || exp > authority.sourceExpiresAtSeconds || !await current()) {
      return { kind: "denied" };
    }
    // A Worker whose clock moves back cannot grow the reported lifetime
    // beyond the primary's observation during this same receipt check.
    const time = Math.max(now(), observedAtMs);
    const expiresIn = exp - Math.floor(time / 1000);
    return time < window.expiresAtMs && expiresIn > 0
      ? { kind: "ready", source: owner ? "minted" : "replayed", accessToken, expiresIn }
      : { kind: "denied" };
  } catch {
    // Never turn uncertainty into a new mint; do not log tags, proof or ticket.
    return { kind: "unavailable" };
  }
}
