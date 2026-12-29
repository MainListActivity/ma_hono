import {
  INCIDENT_EVENT_TYPES, INCIDENT_REASONS, OAUTH_INCIDENT_PERMIT_KEY,
  type IncidentReason, type IncidentChallengeProjection, type OAuthIncidentProjection,
  type OAuthIncidentQuery, type OAuthIncidentStore
} from "../../../domain/audit/oauth-incident";

// Fixed SQL only; bind every caller value. In particular select no raw
// payload/client id/redirect URI, nonce, state, code challenge, or token/hash.
const REASON = `CASE WHEN json_valid(a.payload) THEN
  CASE WHEN json_extract(a.payload,'$.reason') IN (${INCIDENT_REASONS.map(r => "'" + r + "'").join(",")})
  THEN json_extract(a.payload,'$.reason') ELSE NULL END ELSE NULL END`;
const CLIENT_FIELDS = `
  CASE WHEN c.application_type IN ('native','web') THEN c.application_type ELSE NULL END AS application_type,
  CASE WHEN c.token_endpoint_auth_method IN ('none','client_secret_basic','client_secret_post')
    THEN c.token_endpoint_auth_method ELSE NULL END AS token_endpoint_auth_method,
  CASE WHEN json_valid(c.redirect_uris) THEN
    CASE WHEN json_type(c.redirect_uris)='array' THEN json_array_length(c.redirect_uris) ELSE NULL END
    ELSE NULL END AS registered_redirect_count,
  CASE WHEN lower(ch.redirect_uri) LIKE 'https://%' THEN 'https'
    WHEN lower(ch.redirect_uri) GLOB 'http://localhost:*' OR lower(ch.redirect_uri) GLOB 'http://localhost/*'
      OR lower(ch.redirect_uri)='http://localhost'
      OR lower(ch.redirect_uri) GLOB 'http://127.0.0.1:*' OR lower(ch.redirect_uri) GLOB 'http://127.0.0.1/*'
      OR lower(ch.redirect_uri)='http://127.0.0.1'
      OR substr(lower(ch.redirect_uri),1,12)='http://[::1]' THEN 'loopback_http'
    WHEN instr(ch.redirect_uri,':')>0 AND lower(ch.redirect_uri) NOT LIKE 'http://%' THEN 'custom_scheme'
    ELSE 'other' END AS redirect_kind`;

// All four statements share the positively identified company MCP lineage.
// The configured canonical resource and its single trailing-slash variant are
// the only positive resource values. A missing resource is accepted only
// when the registered audience or this subject's observed MCP record proves
// the lineage. An explicitly different resource is never included.
const CONTEXT = `WITH q(tenant_id,subject_id,from_at,to_at,resource,resource_slash) AS (VALUES(?,?,?,?,?,?)),
 mcp_clients(client_id) AS (
   SELECT c.client_id FROM oidc_clients c,q WHERE c.tenant_id=q.tenant_id
     AND c.access_token_audience IN (q.resource,q.resource_slash)
   UNION SELECT ch.client_id FROM consent_challenges ch,q
     WHERE ch.tenant_id=q.tenant_id AND ch.user_id=q.subject_id
     AND ch.created_at>=q.from_at AND ch.created_at<q.to_at
     AND ch.resource IN(q.resource,q.resource_slash)
   UNION SELECT ch.client_id FROM authorization_codes ch,q
     WHERE ch.tenant_id=q.tenant_id AND ch.user_id=q.subject_id
     AND ch.created_at>=q.from_at AND ch.created_at<q.to_at
     AND ch.resource IN(q.resource,q.resource_slash)
 )`;
const RECORD_SCOPE = `ch.tenant_id=q.tenant_id AND ch.user_id=q.subject_id
 AND ch.created_at>=q.from_at AND ch.created_at<q.to_at
 AND (ch.resource IN(q.resource,q.resource_slash) OR
 ((ch.resource IS NULL OR ch.resource='') AND ch.client_id IN(SELECT client_id FROM mcp_clients)))`;
const EVENT_RESOURCE = `CASE WHEN json_valid(a.payload) THEN json_extract(a.payload,'$.resource') ELSE NULL END`;
const EVENT_QUERY = `${CONTEXT}
 SELECT a.occurred_at AS at,a.event_type,${REASON} AS reason
 FROM audit_events a,q
 WHERE a.tenant_id=q.tenant_id AND a.occurred_at>=q.from_at AND a.occurred_at<q.to_at
 AND (${EVENT_RESOURCE} IN(q.resource,q.resource_slash) OR
   ((${EVENT_RESOURCE} IS NULL OR ${EVENT_RESOURCE}='') AND a.target_id IN(SELECT client_id FROM mcp_clients)))
 AND ((a.actor_type='end_user' AND a.actor_id=q.subject_id AND a.event_type IN (
 ${INCIDENT_EVENT_TYPES.filter(type => type !== "oidc.token.exchange.succeeded").map(t => "'" + t + "'").join(",")}))
 OR (a.actor_type='oidc_client' AND a.event_type='oidc.token.exchange.succeeded'
 AND (CASE WHEN json_valid(a.payload) THEN json_extract(a.payload,'$.user_id') ELSE NULL END)=q.subject_id))
 ORDER BY a.occurred_at,a.id LIMIT ?`;
const CONSENT_QUERY = `${CONTEXT}
 SELECT ch.created_at,ch.expires_at,ch.consumed_at,${CLIENT_FIELDS}
 FROM consent_challenges ch LEFT JOIN oidc_clients c ON ch.tenant_id=c.tenant_id AND ch.client_id=c.client_id CROSS JOIN q
 WHERE ${RECORD_SCOPE} ORDER BY ch.created_at,ch.id LIMIT ?`;
const CODE_QUERY = `${CONTEXT}
 SELECT ch.created_at,ch.expires_at,ch.consumed_at,${CLIENT_FIELDS}
 FROM authorization_codes ch LEFT JOIN oidc_clients c ON ch.tenant_id=c.tenant_id AND ch.client_id=c.client_id CROSS JOIN q
 WHERE ${RECORD_SCOPE} ORDER BY ch.created_at,ch.id LIMIT ?`;
// A failed /token audit currently identifies at most a client, not a user.
// Include only aggregates for clients seen in subject-bound MCP records in
// the requested window. Never alias them as events of this subject.
const CLIENT_FAILURE_QUERY = `${CONTEXT}
 SELECT ${REASON} AS reason FROM audit_events a,q
 WHERE a.tenant_id=q.tenant_id AND a.occurred_at>=q.from_at AND a.occurred_at<q.to_at
 AND a.actor_type='oidc_client' AND a.event_type='oidc.token.exchange.failed'
 AND a.target_id IN (
 SELECT ch.client_id FROM consent_challenges ch,q WHERE ${RECORD_SCOPE}
 UNION SELECT ch.client_id FROM authorization_codes ch,q WHERE ${RECORD_SCOPE}
 ) ORDER BY a.occurred_at,a.id LIMIT ?`;

const knownReason = (value: unknown): IncidentReason =>
  INCIDENT_REASONS.includes(value as NonNullable<IncidentReason>) ? value as IncidentReason : null;
function safeTime(value: unknown): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) ||
      !Number.isFinite(Date.parse(value))) throw new Error("invalid diagnostic timestamp");
  return new Date(value).toISOString();
}
const nullableTime = (value: unknown): string | null => value === null ? null : safeTime(value);
const challengeWire = (row: Record<string, unknown>): IncidentChallengeProjection => {
  const consumedAt = nullableTime(row.consumed_at);
  return {
    created_at: safeTime(row.created_at), expires_at: nullableTime(row.expires_at),
    consumed: consumedAt !== null, consumed_at: consumedAt,
    client: {
      application_type: row.application_type === "native" || row.application_type === "web"
        ? row.application_type : null,
      token_endpoint_auth_method: row.token_endpoint_auth_method === "none" ||
        row.token_endpoint_auth_method === "client_secret_basic" || row.token_endpoint_auth_method === "client_secret_post"
        ? row.token_endpoint_auth_method : null,
      registered_redirect_count: typeof row.registered_redirect_count === "number" &&
        Number.isSafeInteger(row.registered_redirect_count) && row.registered_redirect_count >= 0
        ? row.registered_redirect_count : null,
      redirect_kind: row.redirect_kind === "https" || row.redirect_kind === "loopback_http" ||
        row.redirect_kind === "custom_scheme" ? row.redirect_kind : "other"
    }
  };
};

export const createD1OAuthIncidentStore = (db: D1Database, companyResource: string): OAuthIncidentStore => ({
  async loadPermit() {
    // Fresh owner-controlled platform_config row; deletion immediately denies.
    const row = await db.prepare("SELECT value FROM platform_config WHERE key=?")
      .bind(OAUTH_INCIDENT_PERMIT_KEY).first<{value:string}>();
    return row?.value ?? null;
  },
  async hasCompanyAgent(tenantId, subject) {
    const row = await db.prepare(`SELECT 1 AS found FROM tenants t
      JOIN cloud_agent_identities i ON t.id=i.tenant_id
      JOIN users u ON i.tenant_id=u.tenant_id AND i.user_id=u.id
      WHERE t.id=? AND t.slug='company' AND u.id=? AND u.kind='agent' LIMIT 1`)
      .bind(tenantId,subject).first<{found:number}>();
    return row?.found === 1;
  },
  async read(tenantId: string, query: OAuthIncidentQuery, now: Date): Promise<OAuthIncidentProjection> {
    const {subject,from,to,limit}=query;
    const canonical=companyResource.endsWith("/") ? companyResource.slice(0,-1) : companyResource;
    const params=[tenantId,subject,from,to,canonical,canonical+"/",limit+1] as const;
    const result=await db.batch<Record<string,unknown>>([
      db.prepare(EVENT_QUERY).bind(...params),
      db.prepare(CONSENT_QUERY).bind(...params),
      db.prepare(CODE_QUERY).bind(...params),
      db.prepare(CLIENT_FAILURE_QUERY).bind(...params)
    ]);
    if (result.length !== 4 || result.some(r => !r.success || !Array.isArray(r.results)))
      throw new Error("diagnostic query unavailable");
    const [events,consents,codes,failures]=result.map(r=>r.results);
    const failureCounts=new Map<IncidentReason,number>();
    for (const row of failures!.slice(0,limit)) {
      const reason=knownReason(row.reason);
      failureCounts.set(reason,(failureCounts.get(reason)??0)+1);
    }
    return {
      observed_at:now.toISOString(),
      events:events!.slice(0,limit).map(row=>{
        const event_type=INCIDENT_EVENT_TYPES.find(type=>type===row.event_type);
        if (!event_type) throw new Error("invalid diagnostic event");
        return {at:safeTime(row.at),event_type,reason:knownReason(row.reason)};
      }),
      consent_challenges:consents!.slice(0,limit).map(challengeWire),
      authorization_codes:codes!.slice(0,limit).map(challengeWire),
      client_level_token_failures:{subject_attribution:false,
        events:Array.from(failureCounts,([reason,count])=>({reason,count})),truncated:failures!.length>limit},
      anonymous_requests:"not_attributable",
      truncated:{events:events!.length>limit,consent_challenges:consents!.length>limit,authorization_codes:codes!.length>limit}
    };
  }
});
