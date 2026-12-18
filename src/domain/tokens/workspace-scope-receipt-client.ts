import type { Client } from "../clients/types";

/** Hosted W5 uses the Origin receipt authority, not legacy claim hooks.
 * Reject a registered custom hook rather than forwarding credentials, skipping
 * dynamic claims, or silently trusting a different source for scope. */
export function isWorkspaceScopeReceiptClient(client: Client, tenantId: string, clientId: string): boolean {
  return client.tenantId === tenantId && client.clientId === clientId
    && client.applicationType === "web" && client.trustLevel === "first_party_trusted"
    && client.tokenEndpointAuthMethod === "client_secret_basic" && client.clientSecretHash != null
    && !client.claimHookUrl && !client.claimHookAuthHeaderName && !client.claimHookAuthHeaderValue;
}
