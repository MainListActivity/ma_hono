import type { AccessTokenCustomClaim } from "../../src/domain/clients/access-token-claims-types";
import type { Client } from "../../src/domain/clients/types";

export function platformClaims(client: Client, verified = false): AccessTokenCustomClaim[] {
  const fixed: Record<string, string> = { ns: "main", db: "_system", ac: "madocs" };
  return [...Object.keys(fixed), "email", ...(verified ? ["email_verified"] : [])].map(claimName => ({
    id: "field_" + claimName, clientId: client.id, tenantId: client.tenantId, claimName,
    sourceType: fixed[claimName] ? "fixed" : "user_field",
    fixedValue: fixed[claimName] ?? null, hookField: null,
    userField: claimName === "email" || claimName === "email_verified" ? claimName : null,
    createdAt: "2026-01-01T00:00:00Z", updatedAt: "2026-01-01T00:00:00Z"
  }));
}
