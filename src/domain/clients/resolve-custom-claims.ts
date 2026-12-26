import type { User } from "../users/types";
import type { AccessTokenCustomClaim } from "./access-token-claims-types";
import {
  fetchClaimHook,
  type ClaimHookConfig,
  type ClaimHookFetcher
} from "./claim-hook-client";
import { resolveFixedClaimValue } from "./fixed-claim-value";

const customClaimNameAliases = new Map([
  ["https://surrealdb.com/db", "db"],
  ["https://surrealdb.com/ac", "ac"],
  ["https://surrealdb.com/email", "email"]
]);

const resolveUserField = (
  user: User,
  field: string
): string | boolean | null => {
  switch (field) {
    case "id":
      return user.id;
    case "email":
      return user.email;
    case "email_verified":
      return user.emailVerified;
    case "username":
      return user.username;
    case "display_name":
      return user.displayName;
    default:
      return null;
  }
};

const normalizeCustomClaimName = (claimName: string): string =>
  customClaimNameAliases.get(claimName) ?? claimName;

/**
 * Fixed claims only, for tokens issued without an end user (client_credentials).
 * Other sources need a user or a hook call and are not applied here.
 */
export const resolveFixedCustomClaims = (
  claims: AccessTokenCustomClaim[]
): Record<string, unknown> => {
  const result: Record<string, unknown> = {};

  for (const claim of claims) {
    if (claim.sourceType === "fixed" && claim.fixedValue !== null) {
      result[normalizeCustomClaimName(claim.claimName)] = resolveFixedClaimValue(claim);
    }
  }

  return result;
};

export interface ResolveCustomClaimsHookDeps {
  config: ClaimHookConfig;
  /** Override for tests; defaults to the network fetcher. */
  fetcher?: ClaimHookFetcher;
}

/**
 * Resolve a client's custom claim configs into a flat claim map.
 *
 * - `fixed` / `user_field` sources resolve synchronously off the user record.
 * - `hook` sources call the external hook **at most once** (deduped here), then
 *   map `hookField` → `claimName` off the single returned object. If the hook is
 *   unconfigured (no `hookDeps`) or returns no value for a field, that claim is
 *   simply omitted.
 */
export const resolveCustomClaims = async (
  claims: AccessTokenCustomClaim[],
  user: User,
  hookDeps?: ResolveCustomClaimsHookDeps,
  workspaceClaims?: Record<string, unknown>
): Promise<Record<string, unknown>> => {
  const result: Record<string, unknown> = {};

  const hasHookClaim = claims.some((claim) => claim.sourceType === "hook");
  let hookResult: Record<string, unknown> | null = null;

  if (hasHookClaim && hookDeps !== undefined) {
    const fetcher = hookDeps.fetcher ?? fetchClaimHook;
    hookResult = await fetcher(hookDeps.config, {
      subject: user.id,
      email: user.email
    });
  }

  // Only a single, explicit workspace hook mapping can use this legacy spelling.
  // Keep conflicting spellings visible to the signing guard.
  const canonicalDbConfigured = claims.some(claim => normalizeCustomClaimName(claim.claimName) === "db");
  for (const claim of claims) {
    const claimName = !canonicalDbConfigured && claim.sourceType === "hook"
      && claim.hookField === "db" && claim.claimName === "DB"
      ? "db" : normalizeCustomClaimName(claim.claimName);

    if (claim.sourceType === "fixed") {
      if (claim.fixedValue !== null) {
        result[claimName] = resolveFixedClaimValue(claim);
      }
      continue;
    }

    if (claim.sourceType === "user_field" && claim.userField !== null) {
      const value = resolveUserField(user, claim.userField);

      if (value !== null && value !== "") {
        result[claimName] = value;
      }
      continue;
    }

    if (claim.sourceType === "hook" && claim.hookField !== null && hookResult !== null) {
      const value = hookResult[claim.hookField];

      if (value !== undefined && value !== null && value !== "") {
        result[claimName] = value;
      }
    }
  }

  // A configured default-scope hook may attenuate *its own* workspace grant.
  // Apply this after authenticated scope overrides, never to another database,
  // participant, or arbitrary permission set. Unmarked clients are unchanged.
  const effective = workspaceClaims === undefined ? result : { ...result, ...workspaceClaims };
  if (hookResult !== null && hookResult.workspace_read_only !== undefined && hookResult.workspace_read_only !== false
      && typeof result.db === "string"
      && /^ws_[a-z0-9_]{1,74}$/u.test(result.db) && hookResult.db === result.db
      && hookResult.ac === "admin" && result.ac === "admin"
      && effective.db === result.db && effective.ac === "admin") {
    if (hookResult.workspace_read_only !== true) throw new Error("Invalid workspace read-only decision");
    const roles = effective.RL;
    if (roles !== undefined && (!Array.isArray(roles) || roles.length === 0
        || !roles.every(role => role === "Owner" || role === "Editor" || role === "Viewer"))) {
      throw new Error("Invalid workspace administrator role configuration");
    }
    effective.RL = ["Viewer"];
  }
  return effective;
};
