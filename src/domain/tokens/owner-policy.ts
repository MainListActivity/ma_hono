// Deployment-side identifiers; never put subjects or credential values in source or audit output.
export interface OwnerPolicy {
  tenant: string | null;
  client: string | null;
  subjects: ReadonlySet<string>;
}
const identifier = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/u.test(v);
export function readOwnerPolicy(env: Record<string, unknown>): OwnerPolicy {
  let value: Record<string,unknown> = {};
  try {
    const raw = env.COMPANY_OWNER_POLICY;
    if (typeof raw === "string" && raw.length <= 12288) {
      const parsed: unknown = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) value = parsed as Record<string,unknown>;
    }
  } catch { /* unavailable/invalid binding: reserved owner grant remains denied. */ }
  const tenant = value.tenant, client = value.client, list = value.subjects;
  const valid = Object.keys(value).every(k => ["tenant","client","subjects"].includes(k))
    && Array.isArray(list) && list.length > 0 && list.length <= 64 && list.every(identifier) && new Set(list).size === list.length;
  return { tenant: identifier(tenant) ? tenant : null, client: identifier(client) ? client : null,
    subjects: new Set(valid ? list as string[] : []) };
}
export function protectsClient(policy: OwnerPolicy | undefined, tenant: string, client: string): boolean {
  return !!policy && policy.client === client && (policy.tenant === tenant || policy.tenant === null);
}
export function listedOwner(policy: OwnerPolicy | undefined, tenant: string, client: string, sub: string): boolean {
  return !!policy && policy.tenant === tenant && policy.client === client && policy.subjects.has(sub);
}
// Match any recognized spelling rather than trusting first-key precedence in mixed-alias payloads.
export function isCompanyOwnerGrant(claims: Record<string, unknown>): boolean {
  const entries = Object.entries(claims).map(([key,value]) =>
    [key.toLowerCase().replace(/^https:\/\/surrealdb\.com\//u, ""), value] as const);
  const has = (names: string[], value: string) => entries.some(([k,v]) => names.includes(k) && v === value);
  return has(["ns","namespace"],"company") && has(["db","database"],"main") && has(["ac","access"],"owner");
}
export class OwnerGrantDenied extends Error { constructor() { super("access_denied"); } }

export function canonicalOwnerGrant(claims:Record<string,unknown>):boolean {
  // Do not forward alternate or conflicting representations on a privileged path.
  const names = ["ns","namespace","db","database","ac","access","rl","roles"];
  const canonical = ["ns","db","ac","rl"];
  return claims.ns === "company" && claims.db === "main" && claims.ac === "owner"
    && Array.isArray(claims.rl) && claims.rl.length === 1 && claims.rl[0] === "Owner"
    && Object.keys(claims).every(k => !names.includes(k.toLowerCase().replace(/^https:\/\/surrealdb\.com\//u,"")) || canonical.includes(k));
}
