# Company MCP OAuth incident diagnostic (owner controlled)

This is a read-only business-data projection, not a general D1 query or log
reader. It performs one mandatory audit insert before returning a successful
projection. The endpoint is only available on the configured HTTPS OIDC host:

`POST /admin/tenants/{companyTenantId}/oauth-incident`

Strict JSON body: `project` (exactly `sck_company`), `subject` (exact cloud Agent
user ID), `from` and `to` (UTC ISO timestamps, half-open historical interval
[from,to), positive and at most 30 minutes), optional `limit` (1–100, default 50
per category). Subject and tenant must match a company cloud Agent identity.
No client-specified SQL, fields, log path, or data source. Human owner admin
sessions may invoke this endpoint directly.

## Optional machine reviewer: explicitly scoped, short-lived permit

1. The human owner mints a service principal via existing
   `POST /admin/service-principals`, with JSON label for this diagnostic,
   `scopes: ["oauth.incident.read"]` and `ttl_seconds: 900`. The new scope can
   only be minted alone with this lifetime; it grants no other admin operation.
   Keep its returned credential in the owner's existing private backend
   secret storage, never in an Agent prompt, report or logs. The minted
   principal's stable returned ID is the binding key.
2. The owner, using the existing authenticated D1 administrative channel,
   sets the single fixed `platform_config` row below. This row is not writable
   by ordinary admin/service-principal application APIs. Supply placeholders
   through a private SDK or 0600 SQL file, not an externally visible shell
   history or chat. The value contains explicit permitted identifiers and
   times only, not any credential.

   SQL template (use trusted owner values as bound parameters):

   ```sql
   INSERT INTO platform_config(key,value,updated_at)
   VALUES ('oauth_incident_read_permit', ?, ?)
   ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at
   ```

   Value (JSON shape, placeholders only):

   ```json
   {
     "principal_id": "<minted stable principal ID>",
     "tenant_id": "<company tenant ID>",
     "project": "sck_company",
     "subject": "<approved exact cloud Agent subject>",
     "from": "<approved UTC window start>",
     "to": "<approved UTC window end>",
     "issued_at": "<current UTC time>",
     "expires_at": "<UTC no more than 30 minutes after issued_at>"
   }
   ```

   The endpoint checks the matched owner permit on each request and again
   before disclosure. The permit is a single binding, not a wildcard, and
   cannot extend the principal's 15-minute lifetime. Missing, invalid,
   expired, or nonmatching permit fails closed. A company-side diagnostic
   proxy must independently authorize the caller's project and bound request;
   a machine credential and permit are never given to the calling Agent.
3. After investigation delete the one fixed permit row and explicitly revoke
   the temporary principal via existing
   `POST /admin/service-principals/{principalId}/revoke`. Each alone closes
   the corresponding authorization condition for new requests. Old broad
   service principals and unbound reviewers cannot use the endpoint.

## Projection boundaries

Only known company MCP resource lineage is considered, with exact configured
canonical resource plus one optional trailing slash. Missing resource fields
require positive registered MCP audience or linked subject-window MCP record;
an explicit other resource is excluded. The result contains whitelisted
OAuth event type, categorized protocol reason or null, event time, and
consent/code creation/expiration/consumption state (observed at query time).
Client metadata is limited to application type, authentication method, callback
kind and count. No client IDs, raw callback addresses, user identifiers,
raw audit payloads, state, nonce, authorization codes, hashes, secrets,
headers, cookies, browser sessions or IP addresses are returned.

Failed token exchanges are historically recorded at client level, not subject
level. Only counts by allowed reason for positively observed same-client MCP
records are returned separately as `subject_attribution: false`; this is not
proof that the target user made those requests. Anonymous failures and
unlinked history are not disclosed. Empty or truncated categories are not
proof of absence of an attempted request. The endpoint cannot establish
whether the resource server received an MCP request; use separate authorized
resource-server operational evidence. A missing audit write or storage failure
returns a fixed unavailable error without data.
