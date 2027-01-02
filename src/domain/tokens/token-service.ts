import { canonicalOwnerGrant, isCompanyOwnerGrant, listedOwner, OwnerGrantDenied, protectsClient, type OwnerPolicy } from "./owner-policy";
import { createLocalJWKSet, importJWK, jwtVerify, SignJWT } from "jose";

import type { AuthorizationCodeRepository } from "../authorization/repository";
import { verifyPkce } from "../authorization/pkce";
import type { AccessTokenClaimsRepository } from "../clients/access-token-claims-repository";
import {
  resolveCustomClaims,
  resolveFixedCustomClaims,
  type ResolveCustomClaimsHookDeps
} from "../clients/resolve-custom-claims";
import type { ClaimHookFetcher } from "../clients/claim-hook-client";
import type {
  ClientAuthMethodPolicyRepository,
  ClientRepository
} from "../clients/repository";
import type { Client, ClientAuthMethodName } from "../clients/types";
import { matchesMcpRegisteredRedirect } from "../clients/mcp-redirect-uri";
import {
  CLIENT_CREDENTIALS_GRANT_TYPE,
  DEFAULT_TOKEN_TTL_SECONDS,
  MACHINE_TOKEN_MAX_TTL_SECONDS,
  MCP_ACCESS_TOKEN_TTL_SECONDS,
  MCP_REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS,
  MCP_REFRESH_TOKEN_ROTATION_GRACE_SECONDS,
  REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS,
  isManagedResourceAudience
} from "../clients/types";
import {
  buildRefreshGraceAad,
  sealRotatedTokenResponse,
  unsealRotatedTokenResponse
} from "./refresh-rotation-grace";
import type { AccessTokenIssuanceRepository, CloudAgentRepository } from "../cloud-agent/repository";
import type { SigningKeySigner } from "../keys/signer";
import type { ResolvedIssuerContext } from "../tenants/types";
import type { UserRepository } from "../users/repository";
import type { User } from "../users/types";
import { sha256Base64Url } from "../../lib/hash";
import { isUserExpired } from "../users/expired-user-purge";
import { buildAccessTokenClaims, buildIdTokenClaims } from "./claims";
import type { OidcTokenErrorResponse, OidcTokenSuccessResponse } from "../oidc/token-response";
import type { ManagedResourcePolicy } from "../oidc/resource-policy";
import type {
  RefreshTokenRecord,
  RefreshTokenRepository
} from "./refresh-token-repository";
import type { RemoteGrantRepository } from "./remote-grant-repository";
import type { AccessTokenRevocationRepository } from "./access-token-revocation-repository";
import {
  runWorkspaceScopeReceipt,
  type ResolveScopeReceiptSeal,
  type ScopeReceiptEnvelope,
  type WorkspaceScopeReceiptStore
} from "./workspace-scope-receipt";
import { isWorkspaceScopeReceiptClient } from "./workspace-scope-receipt-client";
import {
  computeContentReaderTtlSeconds,
  isContentReaderIdentity,
  isContentReaderIssuanceAllowed,
  mergeContentReaderClaims,
  type ContentReaderIssuancePolicy
} from "./content-reader-policy";

type TokenErrorCode = OidcTokenErrorResponse["error"];

export type ScopeTokenErrorCode =
  | "invalid_client"
  | "invalid_grant"
  | "invalid_request"
  | "invalid_scope"
  | "invalid_lifetime"
  | "temporarily_unavailable"
  | "server_error";

export interface ScopeTokenSuccessResponse {
  access_token: string;
  expires_in: number;
  scope: string;
  token_type: "Bearer";
}

export interface ScopeTokenRequest {
  authorizationHeader: string | undefined;
  claims: unknown;
  requestedClientId: string | null;
  requestedClientSecret: string | null;
  subjectToken: string;
}

/** Only the default-off, versioned scope-receipt route opts in. The Origin
 * must return a fresh, non-reused membership revision, never an assertion
 * supplied by the browser. */
export interface WorkspaceScopeReceiptOptions {
  expectedClientId: string;
  envelope: ScopeReceiptEnvelope;
  store: WorkspaceScopeReceiptStore;
  resolveSeal: ResolveScopeReceiptSeal;
  revocations: Pick<AccessTokenRevocationRepository, "isRevoked">;
  readCurrentWorkspaceRevision(input: {
    tenant: string; subject: string; db: string; access: "admin" | "participant";
  }): Promise<string | { revision: string; workspaceReadOnly: true } | null>;
  now?: () => number;
}

export interface TokenRevokeRequest {
  authorizationHeader: string | undefined;
  requestedClientId: string | null;
  requestedClientSecret: string | null;
  token: string;
}

export interface TokenIntrospectionRequest {
  authorizationHeader: string | undefined;
  requestedClientId: string | null;
  requestedClientSecret: string | null;
  token: string;
}

export type TokenRevokeResult =
  | { kind: "success"; clientId: string }
  | { kind: "error"; clientId: string | null; error: "invalid_client"; status: 401 };

export type TokenIntrospectionResult =
  | { kind: "success"; active: boolean; sessionId?: string }
  | { kind: "error"; error: "invalid_client"; status: 401 };

type ScopeTokenErrorResult = {
  kind: "error";
  clientId: string | null;
  error: ScopeTokenErrorCode;
  mode: "workspace" | "content_reader" | null;
  status: 400 | 401 | 503;
  tenantId: string | null;
  userId: string | null;
  workspaceId?: string | null;
  entitlementRevision?: string | null;
  contentDatabase?: string | null;
};

type ScopeTokenSuccessResult = {
  kind: "success";
  clientId: string;
  /** subject token 里的 client_id（可能与签发 client 不同，例如 remote client）。 */
  subjectClientId?: string;
  mode: "workspace" | "content_reader";
  receiptSource?: "minted" | "replayed"; // Internal marker; never an HTTP token field.
  response: ScopeTokenSuccessResponse;
  tenantId: string;
  userId: string;
  workspaceId?: string | null;
  entitlementRevision?: string | null;
  contentDatabase?: string | null;
};

export type ScopeTokenResult = ScopeTokenErrorResult | ScopeTokenSuccessResult;

type WorkspaceScopeClaims = {
  mode: "workspace";
  claims: Record<string, unknown>;
};

type ContentReaderScopeClaims = {
  mode: "content_reader";
  claims: {
    ac: "content_reader";
    db: string;
    workspace_id: string;
    entitlement_revision: string;
    lease_end: number;
  };
};

type NormalizedScopeClaims = WorkspaceScopeClaims | ContentReaderScopeClaims;

type ClientCredentials =
  | { kind: "basic"; clientId: string; clientSecret: string }
  | { kind: "post"; clientId: string; clientSecret: string | null };

export interface TokenExchangeRequest {
  authorizationHeader: string | undefined;
  code: string;
  codeVerifier: string;
  grantType: string;
  refreshToken: string | null;
  redirectUri: string;
  subjectToken?: string | null;
  subjectTokenType?: string | null;
  resource?: string | null;
  /** Agent exchange only: the task the agent token is bound to. */
  taskId?: string | null;
  /** Agent exchange only: requested lifetime in seconds, as sent by the caller. */
  ttl?: string | null;
  requestedClientId: string | null;
  requestedClientSecret: string | null;
  /** Neither registered nor CIMD clients support JWT client assertion authentication here. */
  clientAssertionProvided?: boolean;
}

type TokenExchangeErrorResult = {
  kind: "error";
  clientId: string | null;
  error: TokenErrorCode;
  status: 400 | 401;
  /** Remote-grant attempt metadata for app-level audit (never the code itself). */
  remoteGrantId?: string | null;
  remoteGrantRevoked?: boolean;
  /** Agent-exchange attempt metadata; present only when the task id was well-formed. */
  taskId?: string;
};

type TokenExchangeSuccessResult = {
  kind: "success";
  clientId: string;
  remoteGrantId?: string;
  response: OidcTokenSuccessResponse;
  tenantId: string;
  /** Absent for client_credentials, which has no end user. */
  userId?: string;
  /** Set for agent exchange: the task the agent token is bound to. */
  taskId?: string;
};

export const TOKEN_EXCHANGE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const REMOTE_GRANT_CODE_TOKEN_TYPE =
  "urn:ma-hono:params:oauth:token-type:remote-grant-code";
export const AGENT_ID_TOKEN_TYPE = "urn:ma-hono:params:oauth:token-type:agent-id";
const AGENT_TASK_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/u;

/**
 * Token exchange with subject_token_type=agent-id is the agent path. Anything
 * else under the token-exchange URN stays on the remote-grant path.
 */
export const isAgentTokenExchangeRequest = ({
  grantType,
  subjectTokenType
}: {
  grantType: string;
  subjectTokenType?: string | null;
}): boolean =>
  grantType === TOKEN_EXCHANGE_GRANT_TYPE && subjectTokenType === AGENT_ID_TOKEN_TYPE;

export type TokenExchangeResult = TokenExchangeErrorResult | TokenExchangeSuccessResult;

const parseBasicAuthorization = (
  authorizationHeader: string | undefined
): ClientCredentials | "invalid" | null => {
  if (authorizationHeader === undefined) {
    return null;
  }

  const basicPrefixMatch = authorizationHeader.match(/^basic\s+/iu);

  if (basicPrefixMatch === null) {
    return "invalid";
  }

  const encoded = authorizationHeader.slice(basicPrefixMatch[0].length).trim();

  if (encoded.length === 0) {
    return "invalid";
  }

  try {
    const decoded = atob(encoded);
    const separatorIndex = decoded.indexOf(":");

    if (separatorIndex <= 0) {
      return "invalid";
    }

    const clientId = decoded.slice(0, separatorIndex);
    const clientSecret = decoded.slice(separatorIndex + 1);

    return {
      kind: "basic",
      clientId,
      clientSecret
    };
  } catch {
    return "invalid";
  }
};

const authenticateClient = async ({
  authorizationHeader,
  clientRepository,
  issuerContext,
  requireClientSecret = false,
  requestedClientId,
  requestedClientSecret
}: {
  authorizationHeader: string | undefined;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  requireClientSecret?: boolean;
  requestedClientId: string | null;
  requestedClientSecret: string | null;
}): Promise<
  | { ok: true; client: Client }
  | { ok: false; clientId: string | null; error: TokenErrorCode; status: 401 }
> => {
  const basicCredentials = parseBasicAuthorization(authorizationHeader);

  if (basicCredentials === "invalid") {
    return {
      ok: false,
      clientId: null,
      error: "invalid_client",
      status: 401
    };
  }

  const hasBodyCredentials = requestedClientId !== null;
  const credentials: ClientCredentials | null =
    basicCredentials !== null
      ? basicCredentials
      : hasBodyCredentials
        ? {
            kind: "post",
            clientId: requestedClientId,
            clientSecret: requestedClientSecret
          }
        : null;

  if (credentials === null || credentials.clientId.trim().length === 0) {
    return {
      ok: false,
      clientId: null,
      error: "invalid_client",
      status: 401
    };
  }

  // A repeated client identifier is not a second authentication method if
  // it exactly names the authenticated client and no body secret is supplied.
  if (basicCredentials !== null &&
      ((hasBodyCredentials && requestedClientId !== basicCredentials.clientId) ||
        requestedClientSecret !== null)) {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  const client = await clientRepository.findByClientId(credentials.clientId);

  if (client === null || client.tenantId !== issuerContext.tenant.id) {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  if (client.tokenEndpointAuthMethod === "none") {
    if (requireClientSecret) {
      return {
        ok: false,
        clientId: credentials.clientId,
        error: "invalid_client",
        status: 401
      };
    }

    // Public clients may serialize a missing secret as an empty form field.
    // Never normalize empty secrets for confidential client authentication.
    if (credentials.kind !== "post" ||
        (credentials.clientSecret !== null && credentials.clientSecret !== "")) {
      return {
        ok: false,
        clientId: credentials.clientId,
        error: "invalid_client",
        status: 401
      };
    }

    return {
      ok: true,
      client
    };
  }

  if (client.tokenEndpointAuthMethod === "client_secret_basic" && credentials.kind !== "basic") {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  if (client.tokenEndpointAuthMethod === "client_secret_post" && credentials.kind !== "post") {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  if (credentials.clientSecret === null || client.clientSecretHash === null) {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  if ((await sha256Base64Url(credentials.clientSecret)) !== client.clientSecretHash) {
    return {
      ok: false,
      clientId: credentials.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  return {
    ok: true,
    client
  };
};

const createSignedJwt = async ({
  fixedPlatform = false,
  readerDatabase,
  claims,
  signer,
  tenantId
}: {
  fixedPlatform?: boolean;
  readerDatabase?: string;
  claims: Record<string, unknown>;
  signer: SigningKeySigner;
  tenantId: string;
}) => {
  if (!validSigningDatabase(claims, readerDatabase, [], fixedPlatform)) throw new OwnerGrantDenied();
  const signingKeyMaterial = await signer.ensureActiveSigningKeyMaterial(tenantId);
  const privateKey = await importJWK(signingKeyMaterial.privateJwk, signingKeyMaterial.key.alg);

  return await new SignJWT(claims)
    .setProtectedHeader({
      alg: signingKeyMaterial.key.alg,
      kid: signingKeyMaterial.key.kid,
      typ: "JWT"
    })
    .sign(privateKey);
};

const verifyTenantSignedJwt = async (
  signer: SigningKeySigner, tenantId: string, token: string, issuer: string
) => {
  if (signer.listVerificationKeys) {
    const keys = await signer.listVerificationKeys(tenantId);
    return jwtVerify(token, createLocalJWKSet({
      keys: keys.filter((row) => row.status !== "prepublished").map((row) => row.publicJwk)
    }), { issuer, algorithms: ["RS256"] });
  }
  // Compatibility for callers supplying a custom signer adapter. The Worker always
  // injects the durable repository's key set.
  const active = await signer.loadActiveSigningKeyMaterial(tenantId);
  if (active === null) throw new Error("No tenant verification key");
  return jwtVerify(token, await importJWK(active.key.publicJwk, active.key.alg),
                   { issuer, algorithms: [active.key.alg] });
};

const verifyTenantAccessToken = async ({
  accessTokenIssuanceRepository,
  accessTokenRevocationRepository,
  cloudAgentRepository,
  issuerContext,
  signer,
  tenantId,
  token
}: {
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  accessTokenRevocationRepository?: Pick<AccessTokenRevocationRepository, "isRevoked">;
  cloudAgentRepository?: CloudAgentRepository;
  issuerContext: ResolvedIssuerContext;
  signer: SigningKeySigner | undefined;
  tenantId: string;
  token: string;
}): Promise<Record<string, unknown> | null> => {
  if (signer === undefined) return null;

  // 已签发访问令牌的即时吊销：撤销名单命中，或签发台账所在浏览器会话已吊销/过期。
  // （自包含 JWT 只有经在线校验的资源端才受此约束；离线验签方仍依赖短 TTL。）
  try {
    const tokenHash = await sha256Base64Url(token);
    if (
      accessTokenRevocationRepository !== undefined &&
      await accessTokenRevocationRepository.isRevoked(tokenHash)
    ) {
      return null;
    }
    if (accessTokenIssuanceRepository?.findByTokenHash !== undefined) {
      const issuance = await accessTokenIssuanceRepository.findByTokenHash(tokenHash);
      if (issuance !== null && issuance !== undefined) {
        if (issuance.expiresAt !== null && Date.parse(issuance.expiresAt) <= Date.now()) return null;
        if (issuance.browserSessionId !== null && issuance.browserSessionId !== undefined
            && cloudAgentRepository !== undefined) {
          const session = await cloudAgentRepository.findSession(issuance.tenantId, issuance.browserSessionId);
          if (session === null || session.revokedAt !== null || Date.parse(session.expiresAt) <= Date.now()) {
            return null;
          }
        }
      }
    }
  } catch {
    // fail closed：无法核实吊销状态时视为无效。
    return null;
  }

  try {
    const verification = await verifyTenantSignedJwt(signer, tenantId, token, issuerContext.issuer);
    return verification.payload as Record<string, unknown>;
  } catch {
    return null;
  }
};

const mutableWorkspaceScopeClaimNames = new Map([
  ["db", "db"],
  ["ac", "ac"],
  ["email", "email"],
  ["RL", "RL"]
]);

// Inspect the effective grant after fixed/user/hook claims and request overrides.
// Alternative SurrealDB database spellings cannot coexist with the canonical
// workspace grant: consumers may reject duplicates or resolve them differently.
const validSigningDatabase = (
  claims: Record<string, unknown>,
  readerDatabase?: string,
  contentDatabases: readonly string[] = [],
  fixedPlatform = false
): boolean => {
  for (const key of Object.keys(claims)) {
    const name = key.toLowerCase().replace(/^(?:https?:\/\/)?surrealdb\.com\/(?:claims\/)?/u, "");
    if (key !== "db" && (name === "db" || name === "database")) return false;
    if (readerDatabase !== undefined && key !== "ac" && (name === "ac" || name === "access")) return false;
  }
  if (!Object.hasOwn(claims, "db")) return readerDatabase === undefined;
  const db = claims.db;
  if (typeof db !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(db)) return false;
  const target = db.toLowerCase();
  if (target === "_system") {
    const nsKey = Object.hasOwn(claims, "ns") ? "ns" : "https://surrealdb.com/ns";
    return fixedPlatform && readerDatabase === undefined && db === "_system"
      && claims[nsKey] === "main" && claims.ac === "madocs"
      && Object.keys(claims).every(key => !/^(?:(?:https?:\/\/)?surrealdb\.com\/(?:claims\/)?)?(ns|namespace|ac|access|rl|roles|id)$/i.test(key)
        || key === nsKey || key === "ac");
  }
  // Only the policy-checked exchange supplies this argument, never client claims.
  if (readerDatabase !== undefined) return claims.ac === "content_reader" && db === readerDatabase;
  return target !== "platform_content" && !contentDatabases.some(name => name.toLowerCase() === target);
};

const contentReaderScopeClaimNames = new Set([
  "ac",
  "db",
  "workspace_id",
  "entitlement_revision",
  "lease_end"
]);

const surrealDbRoleClaimValues = new Set(["Viewer", "Editor", "Owner"]);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

const normalizeSurrealDbRoleClaims = (value: unknown): string[] | null => {
  if (!Array.isArray(value) || value.length === 0 || value.length > surrealDbRoleClaimValues.size) {
    return null;
  }

  const roles: string[] = [];
  const seen = new Set<string>();

  for (const role of value) {
    if (
      typeof role !== "string" ||
      !surrealDbRoleClaimValues.has(role) ||
      seen.has(role)
    ) {
      return null;
    }

    roles.push(role);
    seen.add(role);
  }

  return roles;
};

const normalizeContentReaderScopeClaims = (
  input: Record<string, unknown>
): { ok: true; value: ContentReaderScopeClaims } | { ok: false } => {
  const keys = Object.keys(input);

  if (keys.length !== contentReaderScopeClaimNames.size) {
    return { ok: false };
  }

  for (const key of keys) {
    if (!contentReaderScopeClaimNames.has(key)) {
      return { ok: false };
    }
  }

  const ac = input.ac;
  const db = input.db;
  const workspaceId = input.workspace_id;
  const entitlementRevision = input.entitlement_revision;
  const leaseEnd = input.lease_end;

  if (ac !== "content_reader") {
    return { ok: false };
  }

  if (typeof db !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(db)) {
    return { ok: false };
  }

  if (!isContentReaderIdentity(workspaceId) || !isContentReaderIdentity(entitlementRevision)) {
    return { ok: false };
  }

  if (typeof leaseEnd !== "number" || !Number.isInteger(leaseEnd)) {
    return { ok: false };
  }

  return {
    ok: true,
    value: {
      mode: "content_reader",
      claims: {
        ac: "content_reader",
        db,
        workspace_id: workspaceId,
        entitlement_revision: entitlementRevision,
        lease_end: leaseEnd
      }
    }
  };
};

const normalizeWorkspaceScopeClaims = (
  input: Record<string, unknown>
): { ok: true; value: WorkspaceScopeClaims } | { ok: false } => {
  const claims: Record<string, unknown> = {};

  for (const [claimName, value] of Object.entries(input)) {
    const normalizedClaimName = mutableWorkspaceScopeClaimNames.get(claimName);

    if (normalizedClaimName === undefined || normalizedClaimName in claims) {
      return { ok: false };
    }

    if (normalizedClaimName === "db") {
      if (typeof value !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value)) {
        return { ok: false };
      }

      claims[normalizedClaimName] = value;
      continue;
    }

    if (normalizedClaimName === "ac") {
      if (value !== "admin" && value !== "participant") {
        return { ok: false };
      }

      claims[normalizedClaimName] = value;
      continue;
    }

    if (normalizedClaimName === "email") {
      if (
        typeof value !== "string" ||
        value.length > 320 ||
        !/^[^\s@]+@[^\s@]+$/.test(value)
      ) {
        return { ok: false };
      }

      claims[normalizedClaimName] = value;
      continue;
    }

    if (normalizedClaimName === "RL") {
      const roles = normalizeSurrealDbRoleClaims(value);

      if (roles === null) {
        return { ok: false };
      }

      claims[normalizedClaimName] = roles;
      continue;
    }

    return { ok: false };
  }

  return Object.keys(claims).length === 0
    ? { ok: false }
    : { ok: true, value: { mode: "workspace", claims } };
};

const normalizeScopeClaims = (
  input: unknown
): { ok: true; value: NormalizedScopeClaims } | { ok: false } => {
  if (!isRecord(input)) {
    return { ok: false };
  }

  if (input.ac === "content_reader") {
    return normalizeContentReaderScopeClaims(input);
  }

  return normalizeWorkspaceScopeClaims(input);
};

const resolveSubjectTokenAudience = (payload: Record<string, unknown>): string | null => {
  const audience = payload.aud;

  if (typeof audience === "string" && audience.length > 0) {
    return audience;
  }

  if (Array.isArray(audience)) {
    const values = audience.filter(
      (value): value is string => typeof value === "string" && value.length > 0
    );
    return values.length === 1 ? values[0]! : null;
  }

  return null;
};

const resolveConfiguredAccessTokenClaims = async ({
  accessTokenClaimsRepository,
  claimHookFetcher,
  client,
  tenantId,
  user,
  userRepository,
  userId,
  workspaceClaims
}: {
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  claimHookFetcher?: ClaimHookFetcher;
  client: Client;
  tenantId: string;
  user?: User;
  userRepository: UserRepository;
  userId: string;
  workspaceClaims?: Record<string, unknown>;
}): Promise<{ claims: Record<string, unknown>; fixedPlatform: boolean } | null> => {
  const customClaimConfigs = await accessTokenClaimsRepository.listByClientIdAndTenantId(
    client.id,
    tenantId
  );

  if (customClaimConfigs.length === 0) {
    return { claims: workspaceClaims ?? {}, fixedPlatform: false };
  }

  const resolvedUser = user ?? (await userRepository.findUserById(tenantId, userId));

  if (resolvedUser === null) {
    return null;
  }

  const claimHook: ResolveCustomClaimsHookDeps | undefined =
    client.claimHookUrl !== undefined &&
    client.claimHookUrl !== null &&
    client.claimHookUrl !== ""
      ? {
          config: {
            url: client.claimHookUrl,
            authHeaderName: client.claimHookAuthHeaderName ?? null,
            authHeaderValue: client.claimHookAuthHeaderValue ?? null
          },
          ...(claimHookFetcher === undefined ? {} : { fetcher: claimHookFetcher })
        }
      : undefined;

  const claims = await resolveCustomClaims(customClaimConfigs, resolvedUser, claimHook, workspaceClaims);
  // Provenance must come from the same configuration snapshot as the resolved claims.
  const fixedPlatform = workspaceClaims === undefined && claims.db === "_system"
    && Object.entries({ ns: "main", db: "_system", ac: "madocs" }).every(([key, value]) => {
      const entries = customClaimConfigs.filter(c => c.claimName.replace(/^https:\/\/surrealdb\.com\//u, "") === key);
      return entries.length === 1 && entries[0]?.sourceType === "fixed" && entries[0].fixedValue === value;
    });
  return { claims, fixedPlatform };
};

const mintClientAccessToken = async ({
  client,
  extraClaims = {},
  issuer,
  now = new Date(),
  scope,
  signer,
  subject,
  tenantId,
  ttlSeconds = DEFAULT_TOKEN_TTL_SECONDS,
  username
}: {
  client: Client;
  extraClaims?: Record<string, unknown>;
  issuer: string;
  now?: Date;
  scope: string;
  signer: SigningKeySigner;
  subject: string;
  tenantId: string;
  ttlSeconds?: number;
  username?: string;
}, readerDatabase?: string): Promise<string> => {
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const resolvedAudience = client.accessTokenAudience ?? client.clientId;
  const accessTokenClaims = buildAccessTokenClaims({
    audience: resolvedAudience,
    clientId: client.clientId,
    extraClaims: {
      ...extraClaims,
      ...(username === undefined ? {} : { username })
    },
    issuer,
    nowSeconds,
    scope,
    tokenId: crypto.randomUUID(),
    ttlSeconds,
    userId: subject
  });

  // All direct mint paths are machine, delegated, template or re-scope paths, never owner web login.
  if (isCompanyOwnerGrant(accessTokenClaims)) throw new OwnerGrantDenied();
  return await createSignedJwt({
    readerDatabase,
    claims: accessTokenClaims,
    signer,
    tenantId
  });
};

export const issueClientAccessToken = (input: Parameters<typeof mintClientAccessToken>[0]) => mintClientAccessToken(input);

const resolveTokenTtlSeconds = async ({
  authMethod,
  client,
  clientAuthMethodPolicyRepository
}: {
  authMethod: ClientAuthMethodName | null | undefined;
  client: Client;
  clientAuthMethodPolicyRepository: ClientAuthMethodPolicyRepository;
}) => {
  const defaultTtl = isManagedResourceAudience(client.accessTokenAudience)
    ? Math.max(DEFAULT_TOKEN_TTL_SECONDS, MCP_ACCESS_TOKEN_TTL_SECONDS)
    : DEFAULT_TOKEN_TTL_SECONDS;

  if (authMethod == null) {
    return defaultTtl;
  }

  const policy = await clientAuthMethodPolicyRepository.findByClientId(client.id);

  if (policy === null) {
    return defaultTtl;
  }

  let resolved: number;
  switch (authMethod) {
    case "password":
      resolved = policy.password.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "magic_link":
      resolved = policy.emailMagicLink.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "passkey":
      resolved = policy.passkey.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "google":
      resolved = policy.google.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "apple":
      resolved = policy.apple.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "facebook":
      resolved = policy.facebook.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
    case "wechat":
      resolved = policy.wechat.tokenTtlSeconds ?? DEFAULT_TOKEN_TTL_SECONDS;
      break;
  }

  return isManagedResourceAudience(client.accessTokenAudience)
    ? Math.max(resolved, MCP_ACCESS_TOKEN_TTL_SECONDS)
    : resolved;
};

const issueRefreshToken = async ({
  authMethod,
  browserSessionId,
  client,
  issuer,
  now,
  refreshAbsoluteExpiresAt,
  refreshTokenRepository,
  remoteGrantId,
  resource,
  scope,
  tenantId,
  userId
}: {
  browserSessionId?: string | null;
  refreshAbsoluteExpiresAt?: string;
  remoteGrantId?: string | null;
  authMethod: ClientAuthMethodName | null;
  client: Client;
  issuer: string;
  now: Date;
  refreshTokenRepository: RefreshTokenRepository;
  resource: string | null;
  scope: string;
  tenantId: string;
  userId: string;
}) => {
  const refreshToken = crypto.randomUUID().replaceAll("-", "");
  const refreshTokenRecord: RefreshTokenRecord = {
    id: crypto.randomUUID(),
    tenantId,
    issuer,
    clientId: client.clientId,
    userId,
    scope,
    resource,
    authMethod,
    tokenHash: await sha256Base64Url(refreshToken),
    absoluteExpiresAt:
      refreshAbsoluteExpiresAt
      ?? new Date(now.getTime() + resolveRefreshTokenAbsoluteTtlSeconds(client) * 1000).toISOString(),
    remoteGrantId: remoteGrantId ?? null,
    consumedAt: null,
    parentTokenId: null,
    replacedByTokenId: null,
    browserSessionId: browserSessionId ?? null,
    createdAt: now.toISOString()
  };

  await refreshTokenRepository.create(refreshTokenRecord);

  return {
    refreshToken,
    record: refreshTokenRecord
  };
};

/**
 * 受管 MCP 资源客户端（access token audience 命中托管资源策略，含 company 独立资源）
 * 的默认刷新期至少 90 天；其余客户端保持原有 60 天默认，旧客户端语义不变。
 */
const resolveRefreshTokenAbsoluteTtlSeconds = (client: Client): number =>
  isManagedResourceAudience(client.accessTokenAudience)
    ? Math.max(REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS, MCP_REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS)
    : REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS;

const issueTokenSet = async ({
  accessTokenClaimsRepository,
  accessTokenIssuanceRepository,
  browserSessionId,
  client,
  clientAuthMethodPolicyRepository,
  issuer,
  refreshTokenRepository,
  resource,
  scope,
  signer,
  tenantId,
  userId,
  authMethod,
  nonce,
  now,
  remoteGrant,
  ttlSecondsOverride,
  userRepository,
  claimHookFetcher,
  ownerPolicy,
  noRefreshTokenClientIds
}: {
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  browserSessionId?: string | null;
  remoteGrant?: { id: string; expiresAt: string };
  ttlSecondsOverride?: number;
  ownerPolicy?: OwnerPolicy;
  noRefreshTokenClientIds?: readonly string[];
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  client: Client;
  clientAuthMethodPolicyRepository: ClientAuthMethodPolicyRepository;
  issuer: string;
  refreshTokenRepository: RefreshTokenRepository;
  resource: string | null;
  scope: string;
  signer: SigningKeySigner;
  tenantId: string;
  userId: string;
  authMethod: ClientAuthMethodName | null | undefined;
  nonce: string | null;
  now: Date;
  userRepository: UserRepository;
  claimHookFetcher?: ClaimHookFetcher;
}): Promise<OidcTokenSuccessResponse | null> => {
  const resolved = await resolveConfiguredAccessTokenClaims({
    accessTokenClaimsRepository,
    client,
    tenantId,
    userRepository,
    userId,
    claimHookFetcher
  });

  if (resolved === null) {
    return null;
  }

  const { claims: extraClaims, fixedPlatform } = resolved;
  const ttlSeconds = ttlSecondsOverride ?? await resolveTokenTtlSeconds({
    authMethod,
    client,
    clientAuthMethodPolicyRepository
  });
  const resolvedAudience = resource ?? client.accessTokenAudience ?? client.clientId;
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const idTokenClaims = buildIdTokenClaims({
    audience: client.clientId,
    issuer,
    nonce,
    nowSeconds,
    scope,
    tokenId: crypto.randomUUID(),
    ttlSeconds,
    userId
  });
  const accessTokenClaims = buildAccessTokenClaims({
    audience: resolvedAudience,
    clientId: client.clientId,
    extraClaims,
    issuer,
    nowSeconds,
    scope,
    tokenId: crypto.randomUUID(),
    ttlSeconds,
    userId
  });
  // 停发名单（老板裁决 2026-12-11，取代 grant_types 门禁——管理接口根本登记不了
  // refresh_token，生产 6 个客户端未登记却在用）：只有名单内的客户端不签发不落库。
  // 网页客户端在名单内——它经代理剥离本来就用不了 refresh 链，停发消除泄露面；
  // 其余客户端（控制台、运营代理、连接器等）行为一字不变。
  if (protectsClient(ownerPolicy, tenantId, client.clientId) || isCompanyOwnerGrant(accessTokenClaims)) {
    if (remoteGrant || !canonicalOwnerGrant(accessTokenClaims) || !listedOwner(ownerPolicy, tenantId, client.clientId, userId)
      || resolvedAudience !== (client.accessTokenAudience ?? client.clientId)) throw new OwnerGrantDenied();
    const principal = await userRepository.findUserById(tenantId, userId).catch(() => null);
    if (!principal || principal.id !== userId || principal.tenantId !== tenantId || principal.kind !== "human"
      || principal.status !== "active" || isUserExpired(principal, now)) throw new OwnerGrantDenied();
  }
  if (!validSigningDatabase(accessTokenClaims, undefined, [], fixedPlatform)) throw new OwnerGrantDenied();
  const mayIssueRefreshToken = !(noRefreshTokenClientIds ?? []).includes(client.clientId) &&
    (!client.id.startsWith("cimd:") || client.grantTypes.includes("refresh_token"));
  const [idToken, accessToken] = await Promise.all([
    createSignedJwt({
      claims: idTokenClaims,
      signer,
      tenantId
    }),
    createSignedJwt({
      claims: accessTokenClaims,
      fixedPlatform,
      signer,
      tenantId
    })
  ]);

  // 访问令牌签发台账：用于管理端按凭证/用户立即吊销时，令在线校验（introspect）拒绝。
  // 写入失败必须失败关闭——不得吞错，否则吊销会找不到已签发的活跃凭据；
  // 台账写入成功后才创建 refresh token，避免失败时留下无主 refresh 记录。
  if (accessTokenIssuanceRepository !== undefined) {
    const tokenId = accessTokenClaims.jti;
    await accessTokenIssuanceRepository.record({
      id: crypto.randomUUID(),
      tenantId,
      clientId: client.clientId,
      userId,
      browserSessionId: browserSessionId ?? null,
      tokenHash: await sha256Base64Url(accessToken),
      jti: typeof tokenId === "string" ? tokenId : "",
      expiresAt: new Date((nowSeconds + ttlSeconds) * 1000).toISOString(),
      createdAt: now.toISOString()
    });
  }

  const refresh = mayIssueRefreshToken
    ? await issueRefreshToken({
        authMethod: authMethod ?? null,
        browserSessionId: browserSessionId ?? null,
        client,
        issuer,
        now,
        ...(remoteGrant === undefined
          ? {}
          : { refreshAbsoluteExpiresAt: remoteGrant.expiresAt, remoteGrantId: remoteGrant.id }),
        refreshTokenRepository,
        resource,
        scope,
        tenantId,
        userId
      })
    : null;

  return {
    token_type: "Bearer",
    expires_in: ttlSeconds,
    access_token: accessToken,
    id_token: idToken,
    ...(refresh === null ? {} : { refresh_token: refresh.refreshToken }),
    scope
  };
};

export const issueScopeToken = async ({
  ownerPolicy,
  accessTokenClaimsRepository,
  clientRepository,
  contentReaderPolicy,
  issuerContext,
  request,
  signer,
  userRepository,
  claimHookFetcher,
  workspaceReceipt
}: {
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  clientRepository: ClientRepository;
  contentReaderPolicy?: ContentReaderIssuancePolicy | null;
  ownerPolicy?: OwnerPolicy;
  issuerContext: ResolvedIssuerContext;
  request: ScopeTokenRequest;
  signer: SigningKeySigner | undefined;
  userRepository: UserRepository;
  claimHookFetcher?: ClaimHookFetcher;
  workspaceReceipt?: WorkspaceScopeReceiptOptions;
}): Promise<ScopeTokenResult> => {
  const normalizedClaims = normalizeScopeClaims(request.claims);

  if (!normalizedClaims.ok || request.subjectToken.trim().length === 0) {
    return {
      kind: "error",
      clientId: null,
      error: "invalid_request",
      mode: null,
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId: null
    };
  }

  const scopeMode = normalizedClaims.value.mode;
  if (workspaceReceipt && scopeMode !== "workspace") {
    return { kind: "error", clientId: null, error: "invalid_scope", mode: scopeMode, status: 400,
      tenantId: issuerContext.tenant.id, userId: null };
  }

  const authenticatedClient = await authenticateClient({
    authorizationHeader: request.authorizationHeader,
    clientRepository,
    issuerContext,
    requestedClientId: request.requestedClientId,
    requestedClientSecret: request.requestedClientSecret,
    requireClientSecret: true
  });

  if (!authenticatedClient.ok) {
    return {
      kind: "error",
      clientId: authenticatedClient.clientId,
      error: "invalid_client",
      mode: scopeMode,
      status: 401,
      tenantId: issuerContext.tenant.id,
      userId: null
    };
  }

  if (protectsClient(ownerPolicy, issuerContext.tenant.id, authenticatedClient.client.clientId)) {
    return {kind:"error", clientId:authenticatedClient.client.clientId, error:"invalid_scope", mode:scopeMode, status:400, tenantId:issuerContext.tenant.id, userId:null};
  }

  if (workspaceReceipt !== undefined && !isWorkspaceScopeReceiptClient(
    authenticatedClient.client, issuerContext.tenant.id, workspaceReceipt.expectedClientId,
  )) {
    return { kind: "error", clientId: null, error: "invalid_client", mode: scopeMode, status: 401,
      tenantId: issuerContext.tenant.id, userId: null };
  }

  if (signer === undefined) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: scopeMode === "content_reader" ? "temporarily_unavailable" : "server_error",
      mode: scopeMode,
      status: 503,
      tenantId: issuerContext.tenant.id,
      userId: null
    };
  }

  let payload: Record<string, unknown>;
  try {
    const verification = await verifyTenantSignedJwt(
      signer, issuerContext.tenant.id, request.subjectToken, issuerContext.issuer);
    payload = verification.payload as Record<string, unknown>;
  } catch {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      mode: scopeMode,
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId: null
    };
  }

  const clientId = typeof payload.client_id === "string" ? payload.client_id : null;
  const userId = typeof payload.sub === "string" ? payload.sub : null;
  const scope = typeof payload.scope === "string" ? payload.scope : null;
  const expiresAt = typeof payload.exp === "number" ? payload.exp : null;
  const subjectAudience = resolveSubjectTokenAudience(payload);
  const expectedAudience =
    authenticatedClient.client.accessTokenAudience ?? authenticatedClient.client.clientId;

  // subject token 的 client_id 必须等于已认证 client，或者是同一租户下
  // 以同一 audience 签发 token 的另一个可用 client（例如 remote client 签的
  // 产品 audience token 由产品 client 来换 scope）。aud 已先校验，签名仍用
  // 已认证 client 的身份。
  let subjectClientMatches = clientId === authenticatedClient.client.clientId;
  if (!subjectClientMatches && clientId !== null) {
    const subjectClient = await clientRepository.findByClientId(clientId);
    if (
      subjectClient !== null &&
      subjectClient.tenantId === issuerContext.tenant.id &&
      (subjectClient.accessTokenAudience ?? subjectClient.clientId) === expectedAudience
    ) {
      subjectClientMatches = true;
    }
  }
  if (
    clientId === null ||
    !subjectClientMatches ||
    userId === null ||
    scope === null ||
    expiresAt === null ||
    subjectAudience === null ||
    subjectAudience !== expectedAudience
  ) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      mode: scopeMode,
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId
    };
  }

  // content_reader credentials are not an elevation path into workspace or publisher scopes.
  if (payload.ac === "content_reader") {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_scope",
      mode: scopeMode,
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId
    };
  }

  const client = authenticatedClient.client;

  const user = await userRepository.findUserById(issuerContext.tenant.id, userId);

  // agent 账号只经令牌换发获得令牌，不接受人类授权码。
  if (
    user === null ||
    user.status !== "active" ||
    user.kind === "agent" ||
    isUserExpired(user, new Date())
  ) {
    return {
      kind: "error",
      clientId,
      error: "invalid_grant",
      mode: scopeMode,
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId
    };
  }

  if (scopeMode === "workspace") {
    const workspaceClaims = normalizedClaims.value.claims;

    if (
      typeof workspaceClaims.email === "string" &&
      workspaceClaims.email !== user.email
    ) {
      return {
        kind: "error",
        clientId,
        error: "invalid_request",
        mode: scopeMode,
        status: 400,
        tenantId: issuerContext.tenant.id,
        userId
      };
    }

    const resolved = await resolveConfiguredAccessTokenClaims({
      accessTokenClaimsRepository,
      client,
      tenantId: issuerContext.tenant.id,
      user,
      userRepository,
      userId,
      claimHookFetcher,
      workspaceClaims
    });

    if (resolved === null) {
      return {
        kind: "error",
        clientId,
        error: "server_error",
        mode: scopeMode,
        status: 503,
        tenantId: issuerContext.tenant.id,
        userId
      };
    }

    const now = new Date();
    const nowSeconds = Math.floor(now.getTime() / 1000);
    const ttlSeconds = expiresAt - nowSeconds;

    if (ttlSeconds <= 0) {
      return {
        kind: "error",
        clientId,
        error: "invalid_grant",
        mode: scopeMode,
        status: 400,
        tenantId: issuerContext.tenant.id,
        userId
      };
    }

    const extraClaims = resolved.claims;
    if (!validSigningDatabase(extraClaims, undefined, contentReaderPolicy?.allowedContentDatabases)) {
      return {
        kind: "error", clientId, error: "invalid_scope", mode: scopeMode,
        status: 400, tenantId: issuerContext.tenant.id, userId
      };
    }

    try {
      const mint = () => issueClientAccessToken({
        client,
        extraClaims,
        issuer: issuerContext.issuer,
        now,
        scope,
        signer,
        subject: userId,
        tenantId: issuerContext.tenant.id,
        ttlSeconds
      });
      let accessToken: string;
      let remaining = ttlSeconds;
      let receiptSource: "minted" | "replayed" | undefined;
      if (workspaceReceipt === undefined) {
        accessToken = await mint();
      } else {
        const rejected = (status: 400 | 503): ScopeTokenErrorResult => ({
          kind: "error", clientId, error: status === 400 ? "invalid_grant" : "temporarily_unavailable",
          mode: "workspace", status, tenantId: issuerContext.tenant.id, userId,
        });
        // Opt-in proof is narrower than the legacy endpoint. It cannot be
        // used by a remote/source client of the same audience, or for a
        // platform database, extra claims or alternate roles.
        const { db, ac, RL } = workspaceClaims;
        if (clientId !== client.clientId || typeof db !== "string" || !/^ws_[a-z0-9_]+$/u.test(db)
            || (ac !== "admin" && ac !== "participant") || Object.keys(workspaceClaims).length !== 3
            || !Array.isArray(RL) || RL.length !== 1
            || (ac === "admin" ? RL[0] !== "Owner" && RL[0] !== "Viewer" : RL[0] !== "Editor")) {
          return rejected(400);
        }
        const tenant = issuerContext.tenant.id;
        const lookup = { tenant, subject: userId, db, access: ac } as const;
        const account = { revision: user.updatedAt, email: user.email, emailVerified: user.emailVerified };
        const originalHash = await sha256Base64Url(request.subjectToken);
        if (await workspaceReceipt.revocations.isRevoked(originalHash)) return rejected(400);
        // Old authorities return only a revision. A Viewer receipt requires
        // an explicit read-only verdict from the linked Origin on every use.
        const readMatchingRevision = async () => {
          const proof = await workspaceReceipt.readCurrentWorkspaceRevision(lookup);
          if (proof === null) return null;
          const readOnly = typeof proof !== "string";
          if (readOnly && (proof.workspaceReadOnly !== true || ac !== "admin")) return null;
          const role = readOnly ? "Viewer" : ac === "admin" ? "Owner" : "Editor";
          const value = readOnly ? proof.revision : proof;
          return role === RL[0] && /^[a-zA-Z0-9._:-]{1,128}$/u.test(value) ? value : null;
        };
        const revision = await readMatchingRevision();
        if (revision === null) return rejected(400);
        const retried = await runWorkspaceScopeReceipt({
          envelope: workspaceReceipt.envelope,
          store: workspaceReceipt.store,
          resolveSeal: workspaceReceipt.resolveSeal,
          now: workspaceReceipt.now,
          authority: {
            tenant, issuer: issuerContext.issuer, client: client.clientId, sourceClient: clientId,
            audience: expectedAudience, subject: userId, accountRevision: account.revision,
            workspaceRevision: revision, sourceTokenDigest: originalHash, sourceExpiresAtSeconds: expiresAt,
            scope, effectiveClaims: extraClaims,
          },
          current: async () => {
            // An in-progress request may have been overtaken by a disable,
            // role change, rejoin, or revocation. None may recover the old ticket.
            const latest = await userRepository.findUserById(tenant, userId);
            return latest !== null && latest.tenantId === tenant && latest.id === userId
              && latest.status === "active" && latest.kind !== "agent" && !isUserExpired(latest, new Date())
              && latest.updatedAt === account.revision
              && latest.email === account.email && latest.emailVerified === account.emailVerified
              && !await workspaceReceipt.revocations.isRevoked(originalHash)
              && await readMatchingRevision() === revision;
          },
          mint,
          verify: async (issued) => {
            const { payload: token } = await verifyTenantSignedJwt(signer, tenant, issued, issuerContext.issuer);
            if (token.sub !== userId || token.client_id !== client.clientId || token.scope !== scope
                || resolveSubjectTokenAudience(token) !== expectedAudience
                || token.db !== db || token.ac !== ac || !Array.isArray(token.RL)
                || token.RL.length !== 1 || token.RL[0] !== RL[0]
                || typeof token.exp !== "number"
                || await workspaceReceipt.revocations.isRevoked(await sha256Base64Url(issued))) return null;
            return token.exp;
          },
        });
        if (retried.kind !== "ready") return rejected(retried.kind === "denied" ? 400 : 503);
        accessToken = retried.accessToken;
        remaining = retried.expiresIn;
        receiptSource = retried.source;
      }

      return {
        kind: "success",
        clientId,
        subjectClientId: clientId,
        mode: "workspace",
        tenantId: issuerContext.tenant.id,
        userId,
        ...(receiptSource === undefined ? {} : { receiptSource }),
        response: {
          access_token: accessToken,
          expires_in: remaining,
          scope,
          token_type: "Bearer"
        }
      };
    } catch {
      return {
        kind: "error",
        clientId,
        error: "server_error",
        mode: scopeMode,
        status: 503,
        tenantId: issuerContext.tenant.id,
        userId
      };
    }
  }

  const contentClaims = normalizedClaims.value.claims;

  if (
    !isContentReaderIssuanceAllowed({
      clientId: client.clientId,
      policy: contentReaderPolicy,
      tenantId: issuerContext.tenant.id
    })
  ) {
    return {
      kind: "error",
      clientId,
      error: "invalid_scope",
      mode: "content_reader",
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db
    };
  }

  const policy = contentReaderPolicy!;

  if (contentClaims.db.toLowerCase() === "_system" || !policy.allowedContentDatabases.includes(contentClaims.db)) {
    return {
      kind: "error",
      clientId,
      error: "invalid_scope",
      mode: "content_reader",
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db
    };
  }

  const now = new Date();
  const nowSeconds = Math.floor(now.getTime() / 1000);
  const ttl = computeContentReaderTtlSeconds({
    leaseEndSeconds: contentClaims.lease_end,
    maxTtlSeconds: policy.maxTtlSeconds,
    nowSeconds,
    subjectExpiresAt: expiresAt
  });

  if (!ttl.ok) {
    return {
      kind: "error",
      clientId,
      error: "invalid_lifetime",
      mode: "content_reader",
      status: 400,
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db
    };
  }

  const configuredClaims = await resolveConfiguredAccessTokenClaims({
    accessTokenClaimsRepository,
    client,
    tenantId: issuerContext.tenant.id,
    user,
    userRepository,
    userId,
    claimHookFetcher
  });

  if (configuredClaims === null) {
    return {
      kind: "error",
      clientId,
      error: "temporarily_unavailable",
      mode: "content_reader",
      status: 503,
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db
    };
  }

  try {
    const accessToken = await mintClientAccessToken({
      client,
      extraClaims: mergeContentReaderClaims({
        configuredClaims: configuredClaims.claims,
        contentClaims: {
          ac: contentClaims.ac,
          db: contentClaims.db,
          workspace_id: contentClaims.workspace_id,
          entitlement_revision: contentClaims.entitlement_revision
        }
      }),
      issuer: issuerContext.issuer,
      now,
      scope,
      signer,
      subject: userId,
      tenantId: issuerContext.tenant.id,
      ttlSeconds: ttl.ttlSeconds
    }, contentClaims.db);

    return {
      kind: "success",
      clientId,
      subjectClientId: clientId,
      mode: "content_reader",
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db,
      response: {
        access_token: accessToken,
        expires_in: ttl.ttlSeconds,
        scope,
        token_type: "Bearer"
      }
    };
  } catch {
    return {
      kind: "error",
      clientId,
      error: "temporarily_unavailable",
      mode: "content_reader",
      status: 503,
      tenantId: issuerContext.tenant.id,
      userId,
      workspaceId: contentClaims.workspace_id,
      entitlementRevision: contentClaims.entitlement_revision,
      contentDatabase: contentClaims.db
    };
  }
};

/**
 * RFC 6749 section 4.4: a machine token for the authenticated client itself.
 * No refresh or id token. `sub` is the client_id, and the lifetime is capped
 * at MACHINE_TOKEN_MAX_TTL_SECONDS (a client policy may shorten it).
 */
const issueClientCredentialsToken = async ({
  accessTokenClaimsRepository,
  client,
  issuerContext,
  signer
}: {
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  client: Client;
  issuerContext: ResolvedIssuerContext;
  signer: SigningKeySigner | undefined;
}): Promise<TokenExchangeResult> => {
  if (!client.grantTypes.includes(CLIENT_CREDENTIALS_GRANT_TYPE)) {
    return {
      kind: "error",
      clientId: client.clientId,
      error: "unauthorized_client",
      status: 400
    };
  }

  if (signer === undefined) {
    return {
      kind: "error",
      clientId: client.clientId,
      error: "server_error",
      status: 400
    };
  }

  const ttlSeconds = Math.min(
    MACHINE_TOKEN_MAX_TTL_SECONDS,
    client.machineTokenTtlSeconds ?? MACHINE_TOKEN_MAX_TTL_SECONDS
  );
  const claimConfigs = await accessTokenClaimsRepository.listByClientIdAndTenantId(
    client.id,
    issuerContext.tenant.id
  );
  const extraClaims = resolveFixedCustomClaims(claimConfigs);
  if (!validSigningDatabase(extraClaims)) {
    return { kind: "error", clientId: client.clientId, error: "invalid_grant", status: 400 };
  }
  const accessToken = await issueClientAccessToken({
    client,
    extraClaims,
    issuer: issuerContext.issuer,
    scope: "",
    signer,
    subject: client.clientId,
    tenantId: issuerContext.tenant.id,
    ttlSeconds
  });

  return {
    kind: "success",
    clientId: client.clientId,
    tenantId: issuerContext.tenant.id,
    response: {
      token_type: "Bearer",
      expires_in: ttlSeconds,
      access_token: accessToken,
      scope: ""
    }
  };
};

export const exchangeAuthorizationCode = async ({
  authorizationCodeRepository,
  accessTokenClaimsRepository,
  accessTokenIssuanceRepository,
  clientAuthMethodPolicyRepository,
  clientRepository,
  issuerContext,
  refreshTokenRepository,
  remoteGrantRepository,
  request,
  signer,
  userRepository,
  claimHookFetcher,
  ownerPolicy,
  noRefreshTokenClientIds,
  cloudAgentRepository,
  managedMcpResource
}: {
  cloudAgentRepository?: CloudAgentRepository;
  managedMcpResource?: string | null;
  ownerPolicy?: OwnerPolicy;
  noRefreshTokenClientIds?: readonly string[];
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  authorizationCodeRepository: AuthorizationCodeRepository;
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  clientAuthMethodPolicyRepository: ClientAuthMethodPolicyRepository;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  refreshTokenRepository: RefreshTokenRepository;
  remoteGrantRepository?: RemoteGrantRepository;
  request: TokenExchangeRequest;
  signer: SigningKeySigner | undefined;
  userRepository: UserRepository;
  claimHookFetcher?: ClaimHookFetcher;
}): Promise<TokenExchangeResult> => {
  // This token endpoint does not advertise assertion authentication. Never
  // ignore even empty/malformed/assertion-type-only input and treat it as a
  // public client, and never retry with a weaker authentication method.
  if (request.clientAssertionProvided) {
    return { kind: "error", clientId: request.requestedClientId, error: "invalid_client", status: 401 };
  }
  const authenticatedClient = await authenticateClient({
    authorizationHeader: request.authorizationHeader,
    clientRepository,
    issuerContext,
    requireClientSecret:
      request.grantType === CLIENT_CREDENTIALS_GRANT_TYPE ||
      isAgentTokenExchangeRequest(request),
    requestedClientId: request.requestedClientId,
    requestedClientSecret: request.requestedClientSecret
  });

  if (!authenticatedClient.ok) {
    return {
      kind: "error",
      clientId: authenticatedClient.clientId,
      error: authenticatedClient.error,
      status: authenticatedClient.status
    };
  }

  // CIMD uses only document-authorized code/refresh grants; stale/inert rows cannot mint.
  if (authenticatedClient.client.id.startsWith("cimd:") &&
      (!authenticatedClient.client.grantTypes.includes(request.grantType) ||
       (request.grantType !== "authorization_code" && request.grantType !== "refresh_token") ||
       (request.grantType === "authorization_code" &&
        !matchesMcpRegisteredRedirect(authenticatedClient.client.redirectUris, request.redirectUri, authenticatedClient.client.applicationType)))) {
    return { kind: "error", clientId: authenticatedClient.client.clientId, error: "invalid_grant", status: 400 };
  }
  const target = protectsClient(ownerPolicy, issuerContext.tenant.id, authenticatedClient.client.clientId);
  if (target && request.grantType !== "authorization_code" && request.grantType !== "refresh_token") {
    return {kind:"error",clientId:authenticatedClient.client.clientId,error:"unauthorized_client",status:400};
  }
  const browserSessionRevoked = async (
    tenantId: string,
    browserSessionId: string | null | undefined
  ): Promise<boolean> => {
    if (
      browserSessionId === undefined ||
      browserSessionId === null ||
      browserSessionId.length === 0 ||
      cloudAgentRepository === undefined
    ) {
      return false;
    }
    const session = await cloudAgentRepository.findSession(tenantId, browserSessionId);
    return (
      session === null ||
      session.revokedAt !== null ||
      Date.parse(session.expiresAt) <= Date.now()
    );
  };

  if (request.grantType === CLIENT_CREDENTIALS_GRANT_TYPE) {
    return await issueClientCredentialsToken({
      accessTokenClaimsRepository,
      client: authenticatedClient.client,
      issuerContext,
      signer
    });
  }

  if (request.grantType === "refresh_token") {
    // 停发名单（老板裁决 2026-12-11）：名单内客户端不得兑换——与签发侧对称，
    // 已签发的旧票一并失效。名单外客户端（含未登记 refresh_token 授权的）照旧。
    if ((noRefreshTokenClientIds ?? []).includes(authenticatedClient.client.clientId)) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "unauthorized_client",
        status: 400
      };
    }

    if (request.refreshToken === null || request.refreshToken.trim().length === 0) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_request",
        status: 400
      };
    }

    if (signer === undefined) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "server_error",
        status: 400
      };
    }

    const now = new Date();
    const refreshTokenHash = await sha256Base64Url(request.refreshToken);
    const refreshTokenRecord = await refreshTokenRepository.findActiveByTokenHash(
      refreshTokenHash
    );

    const tryGraceReplay = async (
      consumedRecord: RefreshTokenRecord | null
    ): Promise<TokenExchangeResult | null> => {
      if (
        consumedRecord === null ||
        !isManagedResourceAudience(authenticatedClient.client.accessTokenAudience) ||
        consumedRecord.remoteGrantId != null ||
        consumedRecord.clientId !== authenticatedClient.client.clientId ||
        consumedRecord.tenantId !== authenticatedClient.client.tenantId ||
        consumedRecord.issuer !== issuerContext.issuer ||
        consumedRecord.consumedAt === null ||
        consumedRecord.replacedByTokenId === null ||
        typeof consumedRecord.rotatedResponseSealed !== "string" ||
        consumedRecord.rotatedResponseSealed.length === 0 ||
        Date.parse(consumedRecord.absoluteExpiresAt) <= now.getTime()
      ) {
        return null;
      }

      const consumedMs = Date.parse(consumedRecord.consumedAt);
      const elapsedMs = now.getTime() - consumedMs;
      if (
        !Number.isFinite(consumedMs) ||
        elapsedMs < -5000 ||
        elapsedMs > MCP_REFRESH_TOKEN_ROTATION_GRACE_SECONDS * 1000
      ) {
        return null;
      }

      if (target && !listedOwner(ownerPolicy, consumedRecord.tenantId, consumedRecord.clientId, consumedRecord.userId)) {
        return null;
      }
      if (await browserSessionRevoked(consumedRecord.tenantId, consumedRecord.browserSessionId)) {
        return null;
      }

      const graceUser = await userRepository.findUserById(
        consumedRecord.tenantId,
        consumedRecord.userId
      );
      if (graceUser === null || graceUser.status !== "active" || isUserExpired(graceUser, now)) {
        return null;
      }

      if (
        consumedRecord.browserSessionId !== null &&
        consumedRecord.browserSessionId !== undefined &&
        (authenticatedClient.client.accessTokenAudience ?? null) !== (managedMcpResource ?? null)
      ) {
        return null;
      }

      const consumedResource = consumedRecord.resource ?? null;
      if (
        (request.resource !== undefined &&
          request.resource !== null &&
          request.resource !== consumedResource) ||
        (consumedResource !== null && consumedResource !== authenticatedClient.client.accessTokenAudience)
      ) {
        return null;
      }

      // 仅当下一代替代记录仍处于活跃态（未被再次轮换覆盖、未被吊销、未过期）时才允许幂等返回。
      const replacement = await refreshTokenRepository.findById(consumedRecord.replacedByTokenId);
      if (
        replacement === null ||
        replacement.consumedAt !== null ||
        replacement.tenantId !== consumedRecord.tenantId ||
        replacement.clientId !== consumedRecord.clientId ||
        replacement.userId !== consumedRecord.userId ||
        replacement.issuer !== consumedRecord.issuer ||
        Date.parse(replacement.absoluteExpiresAt) <= now.getTime()
      ) {
        return null;
      }

      const unsealed = await unsealRotatedTokenResponse(
        request.refreshToken!,
        buildRefreshGraceAad(consumedRecord),
        consumedRecord.rotatedResponseSealed
      );
      if (unsealed === null) {
        return null;
      }

      return {
        kind: "success",
        clientId: authenticatedClient.client.clientId,
        tenantId: consumedRecord.tenantId,
        userId: consumedRecord.userId,
        response: unsealed
      };
    };

    if (refreshTokenRecord === null) {
      const consumedRecord = await refreshTokenRepository.findAnyByTokenHash(refreshTokenHash);
      // Remote-grant 族重放检测：已消费的 refresh token 再次出现即撤销整个 grant。
      if (
        remoteGrantRepository !== undefined &&
        consumedRecord !== null &&
        consumedRecord.remoteGrantId !== undefined &&
        consumedRecord.remoteGrantId !== null &&
        consumedRecord.consumedAt !== null
      ) {
        const revokedNow = new Date().toISOString();
        await remoteGrantRepository.revoke(
          consumedRecord.tenantId,
          consumedRecord.remoteGrantId,
          revokedNow
        );
        return {
          kind: "error",
          clientId: authenticatedClient.client.clientId,
          error: "invalid_grant",
          status: 400,
          remoteGrantId: consumedRecord.remoteGrantId,
          remoteGrantRevoked: true
        };
      }

      const graceReplay = await tryGraceReplay(consumedRecord);
      if (graceReplay !== null) {
        return graceReplay;
      }
    }

    if (
      refreshTokenRecord === null ||
      refreshTokenRecord.clientId !== authenticatedClient.client.clientId ||
      refreshTokenRecord.tenantId !== authenticatedClient.client.tenantId ||
      refreshTokenRecord.issuer !== issuerContext.issuer ||
      new Date(refreshTokenRecord.absoluteExpiresAt).getTime() <= now.getTime()
    ) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }

    if (target && (refreshTokenRecord.remoteGrantId || !listedOwner(ownerPolicy, refreshTokenRecord.tenantId, refreshTokenRecord.clientId, refreshTokenRecord.userId))) {
      return {kind:"error",clientId:authenticatedClient.client.clientId,error:"invalid_grant",status:400};
    }
    // 会话级即时吊销：绑定到已吊销/不存在浏览器会话的 refresh 族一律拒绝。
    if (await browserSessionRevoked(refreshTokenRecord.tenantId, refreshTokenRecord.browserSessionId)) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }
    // 所有 refresh：用户必须存在、active 且未到期。
    const refreshUser = refreshTokenRecord === null
      ? null
      : await userRepository.findUserById(
          refreshTokenRecord.tenantId,
          refreshTokenRecord.userId
        );
    // 失败即拒（dot 复核 2026-12-11）：用户行缺失同样拒绝——不得为无法核实
    // 状态的身份续票。
    if (
      refreshUser === null ||
      refreshUser.status !== "active" ||
      isUserExpired(refreshUser, now)
    ) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }

    // 经云 Agent 免密会话建立的 refresh 族只允许换受管 MCP 资源的票；旧客户端/旧主体语义不变。
    if (
      refreshTokenRecord.browserSessionId !== null &&
      refreshTokenRecord.browserSessionId !== undefined &&
      (authenticatedClient.client.accessTokenAudience ?? null) !== (managedMcpResource ?? null)
    ) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }

    const refreshResource = refreshTokenRecord?.resource ?? null;
    // remote grant 族：grant 必须 active 且未过期；resource 必须在允许列表内。
    let remoteGrantForRefresh: { id: string; expiresAt: string } | undefined;
    if (
      refreshTokenRecord !== null &&
      refreshTokenRecord.remoteGrantId !== undefined &&
      refreshTokenRecord.remoteGrantId !== null &&
      remoteGrantRepository !== undefined
    ) {
      const grant = await remoteGrantRepository.findById(
        refreshTokenRecord.tenantId,
        refreshTokenRecord.remoteGrantId
      );
      const requestedResource = request.resource ?? refreshResource;
      if (
        grant === null ||
        grant.status !== "active" ||
        Date.parse(grant.expiresAt) <= now.getTime() ||
        (requestedResource !== null && !grant.resources.includes(requestedResource))
      ) {
        return {
          kind: "error",
          clientId: authenticatedClient.client.clientId,
          error: "invalid_grant",
          status: 400,
          remoteGrantId: refreshTokenRecord.remoteGrantId
        };
      }
      remoteGrantForRefresh = { id: grant.id, expiresAt: grant.expiresAt };
    }
    // remote 族的 audience 已由 grant.resources 白名单校验；旧检查只约束普通 refresh。
    if (
      remoteGrantForRefresh === undefined &&
      ((request.resource !== undefined &&
        request.resource !== null &&
        request.resource !== refreshResource) ||
      (refreshResource !== null && refreshResource !== authenticatedClient.client.accessTokenAudience))
    ) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }

    try {
      const tokenSet = await issueTokenSet({
        ownerPolicy,
        noRefreshTokenClientIds,
        accessTokenClaimsRepository,
        accessTokenIssuanceRepository,
        client: authenticatedClient.client,
        clientAuthMethodPolicyRepository,
        issuer: issuerContext.issuer,
        refreshTokenRepository,
        browserSessionId: refreshTokenRecord.browserSessionId ?? null,
        resource: remoteGrantForRefresh === undefined
          ? refreshResource
          : request.resource ?? refreshResource,
        scope: refreshTokenRecord.scope,
        signer,
        tenantId: refreshTokenRecord.tenantId,
        userId: refreshTokenRecord.userId,
        authMethod: refreshTokenRecord.authMethod,
        ...(remoteGrantForRefresh === undefined
          ? {}
          : {
              remoteGrant: remoteGrantForRefresh,
              ttlSecondsOverride: Math.min(
                await resolveTokenTtlSeconds({
                  authMethod: refreshTokenRecord.authMethod ?? null,
                  client: authenticatedClient.client,
                  clientAuthMethodPolicyRepository
                }),
                Math.floor(
                  (Date.parse(remoteGrantForRefresh.expiresAt) - now.getTime()) / 1000
                )
              )
            }),
        nonce: null,
        now,
        userRepository,
        claimHookFetcher
      });

      if (tokenSet === null) {
        return {
          kind: "error",
          clientId: authenticatedClient.client.clientId,
          error: "server_error",
          status: 400
        };
      }

      const replacementTokenHash = await sha256Base64Url(tokenSet.refresh_token ?? "");
      const replacementRecord = await refreshTokenRepository.findActiveByTokenHash(
        replacementTokenHash
      );
      const rotatedResponseSealed =
        isManagedResourceAudience(authenticatedClient.client.accessTokenAudience) &&
        remoteGrantForRefresh === undefined &&
        replacementRecord !== null
          ? await sealRotatedTokenResponse(
              request.refreshToken,
              buildRefreshGraceAad({
                id: refreshTokenRecord.id,
                tenantId: refreshTokenRecord.tenantId,
                clientId: refreshTokenRecord.clientId,
                replacedByTokenId: replacementRecord.id
              }),
              tokenSet
            )
          : null;

      const consumed = await refreshTokenRepository.consume(
        refreshTokenRecord.id,
        now.toISOString(),
        replacementRecord?.id ?? null,
        rotatedResponseSealed
      );

      if (!consumed) {
        const graceReplay = await tryGraceReplay(
          await refreshTokenRepository.findAnyByTokenHash(refreshTokenHash)
        );
        if (graceReplay !== null) {
          return graceReplay;
        }
        return {
          kind: "error",
          clientId: authenticatedClient.client.clientId,
          error: "invalid_grant",
          status: 400
        };
      }

      return {
        kind: "success",
        clientId: authenticatedClient.client.clientId,
        tenantId: refreshTokenRecord.tenantId,
        userId: refreshTokenRecord.userId,
        response: tokenSet
      };
    } catch (error) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: error instanceof OwnerGrantDenied ? "invalid_grant" : "server_error",
        status: 400
      };
    }
  }

  if (isAgentTokenExchangeRequest(request)) {
    return await redeemAgentToken({
      accessTokenClaimsRepository,
      client: authenticatedClient.client,
      clientRepository,
      issuerContext,
      now: new Date(),
      request,
      signer,
      userRepository
    });
  }

  if (request.grantType === TOKEN_EXCHANGE_GRANT_TYPE) {
    return await redeemRemoteGrant({
      noRefreshTokenClientIds,
      accessTokenClaimsRepository,
      accessTokenIssuanceRepository,
      client: authenticatedClient.client,
      clientAuthMethodPolicyRepository,
      issuerContext,
      now: new Date(),
      remoteGrantRepository,
      refreshTokenRepository,
      request,
      signer,
      userRepository,
      claimHookFetcher
    });
  }

  if (request.grantType !== "authorization_code") {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "unsupported_grant_type",
      status: 400
    };
  }

  if (request.code.length === 0 || request.codeVerifier.length === 0 || request.redirectUri.length === 0) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_request",
      status: 400
    };
  }

  const now = new Date();
  const codeRecord = await authorizationCodeRepository.findByTokenHash(
    await sha256Base64Url(request.code)
  );

  if (codeRecord === null) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      status: 400
    };
  }

  if (
    codeRecord.clientId !== authenticatedClient.client.clientId ||
    codeRecord.tenantId !== authenticatedClient.client.tenantId ||
    codeRecord.issuer !== issuerContext.issuer ||
    codeRecord.redirectUri !== request.redirectUri ||
    new Date(codeRecord.expiresAt).getTime() <= now.getTime() ||
    (request.resource !== undefined &&
      request.resource !== null &&
      request.resource !== (codeRecord.resource ?? null)) ||
    ((codeRecord.resource ?? null) !== null &&
      codeRecord.resource !== authenticatedClient.client.accessTokenAudience)
  ) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      status: 400
    };
  }

  const pkceMatches = await verifyPkce({
    codeChallenge: codeRecord.codeChallenge,
    codeChallengeMethod: codeRecord.codeChallengeMethod,
    codeVerifier: request.codeVerifier
  });

  if (!pkceMatches) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      status: 400
    };
  }

  if (target && !listedOwner(ownerPolicy, codeRecord.tenantId, codeRecord.clientId, codeRecord.userId)) {
    return {kind:"error",clientId:authenticatedClient.client.clientId,error:"invalid_grant",status:400};
  }
  const consumed = await authorizationCodeRepository.consumeById(codeRecord.id, now.toISOString());

  if (!consumed) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      status: 400
    };
  }

  if (signer === undefined) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "server_error",
      status: 400
    };
  }

  // 失败即拒（dot 复核 2026-12-11）：授权码兑换在铸票前必须核实用户存在、
  // active 且未到期——authorize 到 exchange 之间账号可能已被停用；缺行或
  // 读库异常一律 invalid_grant，不为无法核实状态的身份签票。
  // 经云 Agent 免密会话建立的授权码：会话必须仍未吊销/过期，且 client 的 audience
  // 必须是受管 MCP 资源；旧授权码（无 browserSessionId）语义不变。
  if (codeRecord.browserSessionId !== undefined && codeRecord.browserSessionId !== null) {
    if (
      authenticatedClient.client.accessTokenAudience === null ||
      authenticatedClient.client.accessTokenAudience !== managedMcpResource ||
      await browserSessionRevoked(codeRecord.tenantId, codeRecord.browserSessionId)
    ) {
      return {
        kind: "error",
        clientId: authenticatedClient.client.clientId,
        error: "invalid_grant",
        status: 400
      };
    }
  }
  let exchangeUser: Awaited<ReturnType<UserRepository["findUserById"]>> = null;
  try {
    exchangeUser = await userRepository.findUserById(codeRecord.tenantId, codeRecord.userId);
  } catch {
    exchangeUser = null;
  }
  if (
    exchangeUser === null ||
    exchangeUser.status !== "active" ||
    isUserExpired(exchangeUser, now)
  ) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: "invalid_grant",
      status: 400
    };
  }

  try {
    const client = authenticatedClient.client;
    const response = await issueTokenSet({
      ownerPolicy,
      noRefreshTokenClientIds,
      accessTokenClaimsRepository,
      client,
      clientAuthMethodPolicyRepository,
      issuer: issuerContext.issuer,
      refreshTokenRepository,
      resource: codeRecord.resource ?? null,
      scope: codeRecord.scope,
      signer,
      tenantId: codeRecord.tenantId,
      userId: codeRecord.userId,
      authMethod: codeRecord.authMethod ?? null,
      nonce: codeRecord.nonce,
      now,
      userRepository,
      claimHookFetcher,
      ...(codeRecord.browserSessionId !== undefined && codeRecord.browserSessionId !== null
        ? { browserSessionId: codeRecord.browserSessionId }
        : {}),
      accessTokenIssuanceRepository
    });

    if (response === null) {
      return {
        kind: "error",
        clientId: client.clientId,
        error: "server_error",
        status: 400
      };
    }

    return {
      kind: "success",
      clientId: client.clientId,
      tenantId: codeRecord.tenantId,
      userId: codeRecord.userId,
      response
    };
  } catch (error) {
    return {
      kind: "error",
      clientId: authenticatedClient.client.clientId,
      error: error instanceof OwnerGrantDenied ? "invalid_grant" : "server_error",
      status: 400
    };
  }
};

/** RFC 7009-style refresh-token revocation. Unknown or already consumed
 * tokens are deliberately treated as success to avoid token-existence leaks. */
export const revokeToken = async ({
  accessTokenRevocationRepository,
  clientRepository,
  issuerContext,
  refreshTokenRepository,
  request,
  signer
}: {
  accessTokenRevocationRepository: AccessTokenRevocationRepository;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  refreshTokenRepository: RefreshTokenRepository;
  request: TokenRevokeRequest;
  signer: SigningKeySigner | undefined;
}): Promise<TokenRevokeResult> => {
  const authenticatedClient = await authenticateClient({
    authorizationHeader: request.authorizationHeader,
    clientRepository,
    issuerContext,
    requestedClientId: request.requestedClientId,
    requestedClientSecret: request.requestedClientSecret
  });

  if (!authenticatedClient.ok) {
    return {
      kind: "error",
      clientId: authenticatedClient.clientId,
      error: "invalid_client",
      status: 401
    };
  }

  const token = request.token.trim();
  if (token.length > 0) {
    const record = await refreshTokenRepository.findActiveByTokenHash(
      await sha256Base64Url(token)
    );
    if (
      record !== null &&
      record.clientId === authenticatedClient.client.clientId &&
      record.tenantId === authenticatedClient.client.tenantId &&
      record.issuer === issuerContext.issuer
    ) {
      await refreshTokenRepository.consume(record.id, new Date().toISOString(), null);
    } else {
      const payload = await verifyTenantAccessToken({
        issuerContext,
        signer,
        tenantId: authenticatedClient.client.tenantId,
        token
      });
      const tokenClientId = typeof payload?.client_id === "string" ? payload.client_id : null;
      const expiresAtSeconds = typeof payload?.exp === "number" ? payload.exp : null;

      if (tokenClientId === authenticatedClient.client.clientId && expiresAtSeconds !== null) {
        await accessTokenRevocationRepository.revoke({
          id: crypto.randomUUID(),
          tenantId: authenticatedClient.client.tenantId,
          clientId: tokenClientId,
          tokenHash: await sha256Base64Url(token),
          expiresAt: new Date(expiresAtSeconds * 1000).toISOString(),
          revokedAt: new Date().toISOString()
        });
      }
    }
  }

  return { kind: "success", clientId: authenticatedClient.client.clientId };
};

/** RFC 7662-style minimal response for resource servers. */
export const introspectAccessToken = async ({
  accessTokenClaimsRepository,
  accessTokenIssuanceRepository,
  accessTokenRevocationRepository,
  clientRepository,
  cloudAgentRepository,
  issuerContext,
  managedMcpResourcePolicy,
  request,
  signer
}: {
  accessTokenClaimsRepository?: AccessTokenClaimsRepository;
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  accessTokenRevocationRepository: AccessTokenRevocationRepository;
  cloudAgentRepository?: CloudAgentRepository;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  managedMcpResourcePolicy?: ManagedResourcePolicy | null;
  request: TokenIntrospectionRequest;
  signer: SigningKeySigner | undefined;
}): Promise<TokenIntrospectionResult> => {
  const authenticatedClient = await authenticateClient({
    authorizationHeader: request.authorizationHeader,
    clientRepository,
    issuerContext,
    requestedClientId: request.requestedClientId,
    requestedClientSecret: request.requestedClientSecret,
    requireClientSecret: true
  });

  if (!authenticatedClient.ok) {
    return { kind: "error", error: "invalid_client", status: 401 };
  }

  const token = request.token.trim();
  if (token.length === 0) return { kind: "success", active: false };

  const payload = await verifyTenantAccessToken({
    accessTokenIssuanceRepository,
    accessTokenRevocationRepository,
    cloudAgentRepository,
    issuerContext,
    signer,
    tenantId: authenticatedClient.client.tenantId,
    token
  });
  if (payload === null || typeof payload.client_id !== "string") {
    return { kind: "success", active: false };
  }
  if (await accessTokenRevocationRepository.isRevoked(await sha256Base64Url(token))) {
    return { kind: "success", active: false };
  }
  // Only the company resource gateway may obtain the stable ID used for a
  // local revocation fence. This is an existing admin-assigned machine identity
  // (fixed ac=gateway), not a self-declared scope, token claim or client name.
  // Keep every unrelated introspection response in its legacy active-only form.
  const caller = authenticatedClient.client;
  const scopes = typeof payload.scope === "string" ? payload.scope.split(/\s+/u) : [];
  const newScene = scopes.some((scope) =>
    ["company.self_upgrade", "product.iterate", "product.ops"].includes(scope)
  );
  if (
    issuerContext.tenant.slug !== "company" ||
    managedMcpResourcePolicy == null ||
    payload.aud !== managedMcpResourcePolicy.resource ||
    !newScene ||
    scopes.some((scope) => scope !== "openid" && !managedMcpResourcePolicy.scopes.includes(scope)) ||
    caller.trustLevel !== "first_party_trusted" ||
    caller.accessTokenAudience !== "company" ||
    caller.grantTypes.length !== 1 ||
    caller.grantTypes[0] !== CLIENT_CREDENTIALS_GRANT_TYPE ||
    caller.tokenEndpointAuthMethod === "none" ||
    accessTokenClaimsRepository === undefined
  ) {
    return { kind: "success", active: true };
  }

  try {
    const fixedAccess = (
      await accessTokenClaimsRepository.listByClientIdAndTenantId(caller.id, caller.tenantId)
    ).filter((claim) => claim.claimName === "ac" || claim.claimName === "https://surrealdb.com/ac");
    if (
      fixedAccess.length !== 1 ||
      fixedAccess[0]?.clientId !== caller.id ||
      fixedAccess[0]?.tenantId !== caller.tenantId ||
      fixedAccess[0]?.sourceType !== "fixed" ||
      fixedAccess[0]?.fixedValue !== "gateway" ||
      (fixedAccess[0]?.valueType !== undefined && fixedAccess[0]?.valueType !== "string")
    ) {
      return { kind: "success", active: true };
    }
    if (
      typeof payload.sub !== "string" ||
      typeof payload.jti !== "string" ||
      cloudAgentRepository === undefined ||
      accessTokenIssuanceRepository?.findByTokenHash === undefined
    ) {
      return { kind: "success", active: false };
    }
    const tokenHash = await sha256Base64Url(token);
    const [issuance, binding] = await Promise.all([
      accessTokenIssuanceRepository.findByTokenHash(tokenHash),
      cloudAgentRepository.findBindingByUserId(caller.tenantId, payload.sub)
    ]);
    // Ordinary user tokens have no cloud Agent binding, and remain active-only.
    // A row claiming a cloud session without the corresponding binding is corrupt.
    if (binding === null && (issuance?.browserSessionId == null)) {
      return { kind: "success", active: true };
    }
    if (
      binding === null ||
      binding.tenantId !== caller.tenantId ||
      binding.userId !== payload.sub ||
      issuance == null ||
      issuance.tenantId !== caller.tenantId ||
      issuance.userId !== payload.sub ||
      issuance.clientId !== payload.client_id ||
      issuance.jti !== payload.jti ||
      issuance.tokenHash !== tokenHash ||
      !Number.isFinite(Date.parse(issuance.expiresAt)) ||
      Date.parse(issuance.expiresAt) <= Date.now() ||
      typeof issuance.browserSessionId !== "string" ||
      issuance.browserSessionId.length === 0
    ) {
      return { kind: "success", active: false };
    }
    const session = await cloudAgentRepository.findSession(caller.tenantId, issuance.browserSessionId);
    if (
      session === null ||
      session.id !== issuance.browserSessionId ||
      session.tenantId !== caller.tenantId ||
      session.userId !== payload.sub ||
      session.revokedAt !== null ||
      !Number.isFinite(Date.parse(session.expiresAt)) ||
      Date.parse(session.expiresAt) <= Date.now()
    ) {
      return { kind: "success", active: false };
    }
    return { kind: "success", active: true, sessionId: session.id };
  } catch {
    // A failed authorization/ledger/session read must not produce a usable ID.
    return { kind: "success", active: false };
  }
};

/**
 * Absent ttl means the ceiling. A present ttl must be a positive integer and is
 * capped at the ceiling, never rejected for being too long.
 */
const parseAgentTokenTtl = (raw: string | null): number | null => {
  if (raw === null) {
    return MACHINE_TOKEN_MAX_TTL_SECONDS;
  }

  if (!/^[1-9][0-9]*$/u.test(raw)) {
    return null;
  }

  return Math.min(Number(raw), MACHINE_TOKEN_MAX_TTL_SECONDS);
};

/**
 * Agent token exchange: a confidential client that the admin opted in trades an
 * agent user id for a short-lived token bound to one task. Human users are always
 * refused. No refresh or id token is issued.
 */
const redeemAgentToken = async ({
  accessTokenClaimsRepository,
  client,
  clientRepository,
  issuerContext,
  now,
  request,
  signer,
  userRepository
}: {
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  client: Client;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  now: Date;
  request: TokenExchangeRequest;
  signer: SigningKeySigner | undefined;
  userRepository: UserRepository;
}): Promise<TokenExchangeResult> => {
  const fail = (error: TokenErrorCode, taskId?: string): TokenExchangeErrorResult => ({
    kind: "error",
    clientId: client.clientId,
    error,
    status: 400,
    ...(taskId === undefined ? {} : { taskId })
  });

  if (client.agentTokenExchangeEnabled !== true) {
    return fail("unauthorized_client");
  }

  const taskId = request.taskId ?? null;
  if (taskId === null || !AGENT_TASK_ID_PATTERN.test(taskId)) {
    return fail("invalid_request");
  }

  const ttlSeconds = parseAgentTokenTtl(request.ttl ?? null);
  if (ttlSeconds === null) {
    return fail("invalid_request", taskId);
  }

  const agentUserId = (request.subjectToken ?? "").trim();
  if (agentUserId.length === 0) {
    return fail("invalid_request", taskId);
  }

  if (signer === undefined) {
    return fail("server_error", taskId);
  }

  // Missing, cross-tenant, human, disabled, and expired subjects all look the same to the caller.
  const agent = await userRepository.findUserById(issuerContext.tenant.id, agentUserId);
  if (
    agent === null ||
    agent.tenantId !== issuerContext.tenant.id ||
    agent.kind !== "agent" ||
    agent.status !== "active" ||
    isUserExpired(agent, now)
  ) {
    return fail("invalid_grant", taskId);
  }

  let fixedClaims: Record<string, unknown> = {};
  const claimSourceClientId = client.agentClaimSourceClientId ?? null;
  if (claimSourceClientId !== null) {
    const claimSource = await clientRepository.findByClientId(claimSourceClientId);
    // Fail closed: a configured claim source that is gone must not yield a token without its claims.
    if (claimSource === null || claimSource.tenantId !== issuerContext.tenant.id) {
      return fail("server_error", taskId);
    }

    fixedClaims = resolveFixedCustomClaims(
      await accessTokenClaimsRepository.listByClientIdAndTenantId(
        claimSource.id,
        issuerContext.tenant.id
      )
    );
  }

  if (!validSigningDatabase(fixedClaims)) return fail("invalid_grant", taskId);
  const accessToken = await issueClientAccessToken({
    client,
    // task and act are written last so no configured claim can shadow them.
    extraClaims: {
      ...fixedClaims,
      task: taskId,
      act: { sub: client.clientId }
    },
    issuer: issuerContext.issuer,
    now,
    scope: "",
    signer,
    subject: agent.id,
    tenantId: issuerContext.tenant.id,
    ttlSeconds
  });

  return {
    kind: "success",
    clientId: client.clientId,
    response: {
      token_type: "Bearer",
      expires_in: ttlSeconds,
      access_token: accessToken,
      scope: ""
    },
    taskId,
    tenantId: issuerContext.tenant.id,
    userId: agent.id
  };
};

const redeemRemoteGrant = async ({
  noRefreshTokenClientIds,
  accessTokenClaimsRepository,
  accessTokenIssuanceRepository,
  client,
  clientAuthMethodPolicyRepository,
  issuerContext,
  now,
  remoteGrantRepository,
  refreshTokenRepository,
  request,
  signer,
  userRepository,
  claimHookFetcher
}: {
  accessTokenIssuanceRepository?: AccessTokenIssuanceRepository;
  noRefreshTokenClientIds?: readonly string[];
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  client: Client;
  refreshTokenRepository: RefreshTokenRepository;
  clientAuthMethodPolicyRepository: ClientAuthMethodPolicyRepository;
  issuerContext: ResolvedIssuerContext;
  now: Date;
  remoteGrantRepository: RemoteGrantRepository | undefined;
  request: TokenExchangeRequest;
  signer: SigningKeySigner | undefined;
  userRepository: UserRepository;
  claimHookFetcher?: ClaimHookFetcher;
}): Promise<TokenExchangeResult> => {
  const invalid = (grantId?: string | null): TokenExchangeResult => ({
    kind: "error",
    clientId: client.clientId,
    error: "invalid_grant",
    status: 400,
    ...(grantId === undefined ? {} : { remoteGrantId: grantId })
  });

  if (
    remoteGrantRepository === undefined ||
    signer === undefined ||
    request.subjectTokenType !== REMOTE_GRANT_CODE_TOKEN_TYPE ||
    !client.grantTypes.includes(TOKEN_EXCHANGE_GRANT_TYPE)
  ) {
    return invalid();
  }

  const nowIso = now.toISOString();
  const grant = await remoteGrantRepository.redeemByCodeHash(
    await sha256Base64Url((request.subjectToken ?? "").trim()),
    nowIso
  );

  if (
    grant === null ||
    grant.tenantId !== issuerContext.tenant.id ||
    grant.clientId !== client.clientId ||
    (request.requestedClientId !== null && request.requestedClientId !== grant.clientId)
  ) {
    return invalid(grant?.id ?? null);
  }

  const user = await userRepository.findUserById(grant.tenantId, grant.userId);
  if (
    user === null ||
    user.status !== "active" ||
    user.kind === "agent" ||
    isUserExpired(user, now)
  ) {
    return invalid(grant.id);
  }

  const resource = request.resource ?? grant.resources[0] ?? null;
  if (resource === null || !grant.resources.includes(resource)) {
    return invalid(grant.id);
  }

  const grantRemainingSeconds = Math.floor(
    (Date.parse(grant.expiresAt) - now.getTime()) / 1000
  );
  if (grantRemainingSeconds <= 0) {
    return invalid(grant.id);
  }
  const policyTtlSeconds = await resolveTokenTtlSeconds({
    authMethod: null,
    client,
    clientAuthMethodPolicyRepository
  });
  const ttlSeconds = Math.min(policyTtlSeconds, grantRemainingSeconds);

  // 与产品 web client 登录一致的 scope（受 client.allowedScopes 交集约束），
  // 保证 claim hook / email 等 claim 与浏览器登录 token 相同。
  const REMOTE_SCOPES = "openid profile email offline_access".split(" ");
  const scope = (
    client.allowedScopes === undefined || client.allowedScopes.length === 0
      ? REMOTE_SCOPES
      : REMOTE_SCOPES.filter((candidate) => client.allowedScopes!.includes(candidate))
  ).join(" ");

  let tokenSet: OidcTokenSuccessResponse | null;
  try {
    tokenSet = await issueTokenSet({
      noRefreshTokenClientIds,
      accessTokenClaimsRepository,
      accessTokenIssuanceRepository,
      client,
      clientAuthMethodPolicyRepository,
      issuer: issuerContext.issuer,
      refreshTokenRepository,
      resource,
      scope,
      signer,
      tenantId: grant.tenantId,
      userId: user.id,
      authMethod: null,
      nonce: null,
      now,
      remoteGrant: { id: grant.id, expiresAt: grant.expiresAt },
      ttlSecondsOverride: ttlSeconds,
      userRepository,
      claimHookFetcher
    });
  } catch {
    // 签发台账写入失败等内部错误：失败关闭，不交付任何凭据。
    tokenSet = null;
  }

  if (tokenSet === null) {
    return {
      kind: "error",
      clientId: client.clientId,
      error: "server_error",
      status: 400,
      remoteGrantId: grant.id
    };
  }

  const { id_token: _idToken, ...response } = tokenSet;

  return {
    kind: "success",
    clientId: client.clientId,
    remoteGrantId: grant.id,
    tenantId: grant.tenantId,
    userId: user.id,
    response: {
      ...response,
      issued_token_type: "urn:ietf:params:oauth:token-type:access_token"
    }
  };
};
