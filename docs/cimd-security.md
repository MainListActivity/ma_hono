# Company MCP Client ID Metadata Documents

The company tenant at the existing OIDC issuer opts in to CIMD when the
production deployment injects `CIMD_PUBLIC_FETCH=1`. The independent
`CIMD_ADVERTISE` switch controls the discovery advertisement. The production
release explicitly publishes `CIMD_ADVERTISE=0` while CIMD interoperability
is unresolved, so all four discovery paths omit
`client_id_metadata_document_supported` and direct new clients to the
existing RFC 7591 DCR endpoint. Existing CIMD client resolution remains
enabled for code redemption, refresh and authorization; no session is
revoked or changed by this switch. Only an explicit trusted runtime value
`CIMD_ADVERTISE=1` enables the advertisement. Clients which cached the earlier
CIMD advertisement may need to refresh discovery and choose DCR for a fresh
connection; this is not a repair of the unverified production CIMD fetch.
Other tenants do not advertise or accept CIMD: the existing client_id global
uniqueness constraint prevents safe reuse of one external URL across tenants.
No tenant/project permission is inferred from external metadata.

## Network boundary

The [Cloudflare Workers outbound fetch IP protections](https://developers.cloudflare.com/workers/runtime-apis/fetch/#outbound-fetch-ip-protections)
reject direct IP literals and private/loopback/link-local/broadcast and internal
Cloudflare IP targets in deployed Workers at the network routing layer. CIMD
uses that same HTTPS request's platform routing, not a pre-check followed by a
second, unpinned DNS lookup. The Worker rejects all IP literals (including
normalized IPv4 encodings and IPv6), special-use DNS names, credentials,
fragments, ports other than 443, root/empty/dot paths and the AS's own zone and
issuer host before egress. It makes a fresh GET with only an Accept header,
no incoming headers or cookies, redirect manual, cache no-store, a 5-second
deadline including streaming body reads and 64KiB body cap; only HTTP 200 JSON
is accepted. Referenced URLs (logo, JWKS and others) are never fetched.

This is an explicit platform trust dependency. No claim is made that the
application implements custom DNS pinning or independently observes the peer
IP. Cloudflare documentation enumerates specific private/internal ranges;
non-enumerated special-use ranges and DNS rebind behavior require the edge
operator's guarantee and are not proven by local mocked fetch tests. Local
workerd does not have the same network controls: CIMD egress is disabled by
default there, tests inject a synthetic adapter, and production must be
verified by a benign synthetic public document, never probing real internal
services.

## Authorization

The metadata document's own client_id must equal the input byte for byte.
The projection requires a nonempty client name and explicit redirect list;
only public-client authentication (none), code/refresh grants and code
response are supported. A client cannot confer trust, custom claims or
resource permissions on itself. User consent displays the document hostname.
HTTPS and native private-use callback URIs compare literally; only the
native HTTP loopback port can vary at authorization, while code redemption
binds the actual authorized URI including the port. PKCE S256 is mandatory.

Cache entries contain only the bounded validated projection, are memory-only
(128 entries, at most 1 hour), and respect origin max-age/no-store/no-cache.
Failures never cache. Login/consent/code and refresh redemption re-resolve
metadata through this cache. Because the existing relational FK model needs a
client identity row, first valid authorize creates a deterministic, inert
third-party client identity with no stored redirect, grant, audience, name
from the document, or secret; active grants come from freshly validated
metadata only. Authentication policy permits existing-user login, not signup.
No schema or cron change is introduced.

### Authentication method negotiation

For CIMD this issuer continues to support only public-client authentication
(`none`, authorization-code + S256 PKCE). In accordance with the current
[CIMD draft §5](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-5),
a document with an explicit `token_endpoint_auth_methods_supported` array
may also publish a different legacy singular preference, provided the singular
value appears in the array. The server selects its supported `none` method
before issuing a code, and revalidates that eligible mode when exchanging
codes and refresh credentials. Private-only, contradictory, malformed, or
shared-secret methods fail closed. The stored CIMD identity remains inert
and public-only; no advertised JWKS URL or key material is fetched or stored.
A request supplying any `client_assertion` or `client_assertion_type`
is rejected, including an empty value; no JWT assertion verification or
downgrade is attempted. This matches the
[ChatGPT CIMD transition contract](https://developers.openai.com/plugins/build/auth)
for authorization servers that publish `none` but not `private_key_jwt`.
The confidential method is explicitly not implemented or advertised here.

References: [October 2025 OAuth client ID metadata document draft](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-00),
[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252), [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700).
