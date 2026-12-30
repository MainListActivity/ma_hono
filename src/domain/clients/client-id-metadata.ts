import type { Client } from "./types";
import type { ManagedResourcePolicy } from "../oidc/resource-policy";
import { sha256Base64Url } from "../../lib/hash";
import { isMcpRedirectUri, isNativeMcpRedirectUri } from "./mcp-redirect-uri";

export type PublicMetadataFetch = (url: URL, signal: AbortSignal) => Promise<Response>;
type Metadata = { clientName: string; redirectUris: string[]; grantTypes: string[]; applicationType: "native" | "web" };

const maxBytes = 65_536;
const cacheLimit = 128;
const maxAgeSeconds = 3600;

export const isMetadataClientId = (value: string): boolean => /^https?:/iu.test(value.trim());

// All IP literals are forbidden, including WHATWG-normalized legacy IPv4 syntax
// and mapped IPv6. Also avoid names with local/special-use DNS semantics and the
// entire AS's own zone, which Worker fetch might route directly to an origin.
export function metadataUrl(value: string, protectedRoot?: string): URL | null {
  if (value.length > 2048 || !value.startsWith("https://") || /[\s\u0000-\u001f\u007f\\]/u.test(value)) return null;
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase();
    if (url.protocol !== "https:" || url.port || url.username || url.password || value.includes("#") ||
        url.pathname === "/" || url.pathname.length === 0 ||
        host.endsWith(".") || !host.includes(".") || host.includes(":") ||
        /^\d+\.\d+\.\d+\.\d+$/u.test(host) ||
        !host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(label)) ||
        /(?:^|\.)(?:localhost|local|internal|home|lan|test|invalid|example|onion|arpa)$/u.test(host) ||
        (protectedRoot && (host === protectedRoot || host.endsWith("." + protectedRoot)))) return null;
    // Explicit empty userinfo still represents a credential-bearing URL syntax.
    if (value.slice(8).split(/[/?#]/u, 1)[0]?.includes("@")) return null;
    const rawPath = value.slice(8).replace(/^[^/?#]*/u, "").split(/[?#]/u, 1)[0] ?? "";
    if (rawPath.split("/").some(segment => /^(?:\.|%2e){1,2}$/iu.test(segment))) return null;
    return url;
  } catch { return null; }
}

/**
 * CIMD draft-ietf-oauth-client-id-metadata-document-03 §5: the plural
 * field advertises alternatives; the singular field, when also present,
 * must name an alternative in that array. This issuer supports only
 * public (none) CIMD, as published in discovery. Select it BEFORE issuing
 * a code, never by falling back from a failed proof at the token endpoint.
 * Shared-secret methods cannot be established through public metadata.
 */
const supportsPublicClient = (item: Record<string, unknown>): boolean => {
  const singular = item.token_endpoint_auth_method;
  const plural = item.token_endpoint_auth_methods_supported;
  const method = (value: unknown): value is string =>
    typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/u.test(value) &&
    !/^client_secret(?:_|$)/iu.test(value);
  if (singular !== undefined && !method(singular)) return false;
  if (plural === undefined) return singular === undefined || singular === "none";
  return Array.isArray(plural) && plural.length > 0 && plural.length <= 16 &&
    plural.every(method) && new Set(plural).size === plural.length &&
    (singular === undefined || plural.includes(singular)) && plural.includes("none");
};

const validate = (object: unknown, expectedId: string): Metadata | null => {
  if (object === null || typeof object !== "object" || Array.isArray(object)) return null;
  const item = object as Record<string, unknown>;
  if (item.client_id !== expectedId || typeof item.client_name !== "string" ||
      item.client_name.trim() === "" || item.client_name.length > 200 ||
      !Array.isArray(item.redirect_uris) || item.redirect_uris.length === 0 ||
      item.redirect_uris.length > 16 || !item.redirect_uris.every(uri => typeof uri === "string" && isMcpRedirectUri(uri)) ||
      !supportsPublicClient(item) ||
      "client_secret" in item || "client_secret_expires_at" in item) return null;
  const grants = item.grant_types ?? ["authorization_code"];
  const responses = item.response_types ?? ["code"];
  if (!Array.isArray(grants) || !grants.includes("authorization_code") ||
      grants.some(g => g !== "authorization_code" && g !== "refresh_token") ||
      new Set(grants).size !== grants.length || !Array.isArray(responses) ||
      responses.length !== 1 || responses[0] !== "code") return null;
  return { clientName: item.client_name, redirectUris: [...item.redirect_uris], grantTypes: [...grants],
    applicationType: item.redirect_uris.some(isNativeMcpRedirectUri) ? "native" : "web" };
};

const readDocument = async (response: Response, signal: AbortSignal): Promise<unknown> => {
  if (signal.aborted || response.status !== 200 || response.redirected ||
      response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json" ||
      response.body === null) {
    void response.body?.cancel().catch(() => {});
    throw new Error("invalid metadata response");
  }
  const length = response.headers.get("content-length");
  if (length !== null && (!/^\d+$/u.test(length) || Number(length) > maxBytes)) {
    void response.body.cancel().catch(() => {});
    throw new Error("oversized metadata response");
  }
  const reader = response.body.getReader();
  const cancel = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", cancel, { once: true });
  const buffer = new Uint8Array(maxBytes);
  let offset = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      if (offset + next.value.byteLength > maxBytes) throw new Error("oversized metadata response");
      buffer.set(next.value, offset);
      offset += next.value.byteLength;
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, offset)));
  } finally {
    signal.removeEventListener("abort", cancel);
    cancel();
    reader.releaseLock();
  }
};

// No error caching; absent freshness => do not cache. Keep only a bounded
// projection of validated data, never fetched arbitrary metadata/credentials.
export function createMetadataResolver(publicFetch: PublicMetadataFetch, protectedRoot?: string) {
  const cache = new Map<string, { expiresAt: number; metadata: Metadata }>();
  return async (clientId: string): Promise<Metadata | null> => {
    const url = metadataUrl(clientId, protectedRoot);
    if (!url) return null;
    const cached = cache.get(clientId);
    if (cached && cached.expiresAt > Date.now()) return cached.metadata;
    cache.delete(clientId);
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        (async () => {
          const response = await publicFetch(url, controller.signal);
          const metadata = validate(await readDocument(response, controller.signal), clientId);
          if (controller.signal.aborted || !metadata) return null;
          const directives = (response.headers.get("cache-control") ?? "").toLowerCase().split(",").map(v => v.trim());
          const ages = directives.filter(v => /^(?:s-maxage|max-age)=\d+$/u.test(v)).map(v => Number(v.split("=")[1]));
          const age = Number(response.headers.get("age") ?? 0);
          const ttl = Math.min(maxAgeSeconds, ...ages) - age;
          if (ages.length > 0 && Number.isFinite(age) && age >= 0 && ttl > 0 &&
              !directives.some(v => /^(?:no-store|no-cache|private)(?:=|$)/u.test(v))) {
            while (cache.size >= cacheLimit) cache.delete(cache.keys().next().value!);
            cache.set(clientId, { expiresAt: Date.now() + ttl * 1000, metadata });
          }
          return metadata;
        })(),
        new Promise<null>(resolve => { timer = setTimeout(() => { controller.abort(); resolve(null); }, 5000); }),
      ]);
    } catch { return null; }
    finally { clearTimeout(timer); controller.abort(); }
  };
}

export type MetadataResolver = ReturnType<typeof createMetadataResolver>;

export async function metadataClient(tenantId: string, clientId: string, metadata: Metadata, policy: ManagedResourcePolicy): Promise<Client> {
  return {
    id: "cimd:" + await sha256Base64Url(tenantId + "\0" + clientId),
    tenantId, clientId, clientName: metadata.clientName,
    redirectUris: metadata.redirectUris, grantTypes: metadata.grantTypes,
    responseTypes: ["code"], applicationType: metadata.applicationType,
    // Selection is fixed to public none by validate(); unused JWKS hints are never fetched or stored.
    tokenEndpointAuthMethod: "none", clientSecretHash: null, trustLevel: "third_party",
    consentPolicy: "require", clientProfile: metadata.applicationType === "native" ? "native" : "spa",
    accessTokenAudience: policy.resource, allowedScopes: [...policy.scopes],
    initiateLoginUri: null, claimHookUrl: null, claimHookAuthHeaderName: null, claimHookAuthHeaderValue: null,
  };
}
