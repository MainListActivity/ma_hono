import { z } from "zod";

export const OAUTH_INCIDENT_SCOPE = "oauth.incident.read" as const;
export const OAUTH_INCIDENT_PERMIT_KEY = "oauth_incident_read_permit" as const;
export const OAUTH_INCIDENT_PROJECT = "sck_company" as const;
const MAX_WINDOW_MS = 30 * 60 * 1000;

const utc = z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/)
  .refine(value => {
    const t = Date.parse(value);
    return Number.isFinite(t) && new Date(t).toISOString() === value.replace(/(?<!\.\d{3})Z$/, ".000Z");
  })
  .transform(value => new Date(value).toISOString());
const subject = z.string().regex(/^agent_[A-Za-z0-9_-]{8,120}$/);
export const incidentIdentifier = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const queryFields = {
  project: z.literal(OAUTH_INCIDENT_PROJECT),
  subject,
  from: utc,
  to: utc
};
const boundedWindow = (value: { from: string; to: string }) => {
  const span = Date.parse(value.to) - Date.parse(value.from);
  return span > 0 && span <= MAX_WINDOW_MS;
};

export const oauthIncidentQuery = z.strictObject({
  ...queryFields, limit: z.number().int().min(1).max(100).default(50)
}).refine(boundedWindow);
export type OAuthIncidentQuery = z.output<typeof oauthIncidentQuery>;

const permitSchema = z.strictObject({
  ...queryFields, principal_id: incidentIdentifier, tenant_id: incidentIdentifier,
  issued_at: utc, expires_at: utc
}).refine(boundedWindow);

export function matchesOAuthIncidentPermit(
  raw: string | null, principalId: string, tenantId: string, query: OAuthIncidentQuery, now: Date
): boolean {
  if (!raw || raw.length > 2048) return false;
  let input: unknown;
  try { input = JSON.parse(raw); } catch { return false; }
  const parsed = permitSchema.safeParse(input);
  if (!parsed.success) return false;
  const permit = parsed.data;
  const issued = Date.parse(permit.issued_at), expiry = Date.parse(permit.expires_at);
  return issued <= now.getTime() && now.getTime() < expiry && expiry - issued <= MAX_WINDOW_MS &&
    permit.principal_id === principalId && permit.tenant_id === tenantId &&
    permit.project === query.project && permit.subject === query.subject &&
    permit.from === query.from && permit.to === query.to;
}

// Audit payload values are never forwarded dynamically. These enums contain
// only protocol categories, not clients, credentials, raw URLs, or identifiers.
export const INCIDENT_EVENT_TYPES = [
  "oidc.authorization.deferred", "oidc.authorization.failed", "oidc.authorization.succeeded",
  "oidc.authorization.consent.granted", "oidc.authorization.consent.denied", "oidc.token.exchange.succeeded"
] as const;
export const INCIDENT_REASONS = [
  "invalid_request", "invalid_client", "invalid_grant", "invalid_scope", "invalid_redirect_uri",
  "unsupported_response_type", "unsupported_grant_type", "unauthorized_client", "access_denied",
  "login_required", "consent_required", "interaction_required", "server_error",
  "temporarily_unavailable", "too_many_requests", "request_not_supported"
] as const;
export type IncidentReason = (typeof INCIDENT_REASONS)[number] | null;
export interface IncidentClientProjection {
  application_type: "native" | "web" | null;
  token_endpoint_auth_method: "none" | "client_secret_basic" | "client_secret_post" | null;
  registered_redirect_count: number | null;
  redirect_kind: "https" | "loopback_http" | "custom_scheme" | "other";
}
export interface IncidentChallengeProjection {
  created_at: string;
  expires_at: string | null;
  consumed: boolean;
  consumed_at: string | null;
  client: IncidentClientProjection;
}
export interface OAuthIncidentProjection {
  observed_at: string;
  events: Array<{ at: string; event_type: (typeof INCIDENT_EVENT_TYPES)[number]; reason: IncidentReason }>;
  consent_challenges: IncidentChallengeProjection[];
  authorization_codes: IncidentChallengeProjection[];
  client_level_token_failures: {
    subject_attribution: false;
    events: Array<{ reason: IncidentReason; count: number }>;
    truncated: boolean;
  };
  anonymous_requests: "not_attributable";
  truncated: { events: boolean; consent_challenges: boolean; authorization_codes: boolean };
}
export interface OAuthIncidentStore {
  loadPermit(): Promise<string | null>;
  hasCompanyAgent(tenantId: string, subject: string): Promise<boolean>;
  read(tenantId: string, query: OAuthIncidentQuery, now: Date): Promise<OAuthIncidentProjection>;
}
