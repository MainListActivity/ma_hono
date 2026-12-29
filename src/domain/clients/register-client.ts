import type { ResolvedIssuerContext } from "../tenants/types";
import { sha256Base64Url } from "../../lib/hash";
import type { AccessTokenClaimsRepository } from "./access-token-claims-repository";
import type { AccessTokenCustomClaim } from "./access-token-claims-types";
import { adminClientRegistrationSchema } from "./admin-registration-schema";
import type { ClientRepository } from "./repository";
import { dynamicClientRegistrationSchema } from "./registration-schema";
import { mcpClientRegistrationSchema } from "./mcp-registration-schema";
import type { ManagedResourcePolicy } from "../oidc/resource-policy";
import type { Client, ClientTokenEndpointAuthMethod, RegisterClientResult } from "./types";

export const createOpaqueToken = () => crypto.randomUUID().replaceAll("-", "");

export class DuplicateDbClientError extends Error {
  constructor() {
    super("tenant already has a DB client");
    this.name = "DuplicateDbClientError";
  }
}

export class AgentClaimSourceError extends Error {
  constructor() {
    super("agent_claim_source_client_id must reference a client in this tenant");
    this.name = "AgentClaimSourceError";
  }
}

/** A claim source must be another client of the same tenant. Null means no source. */
export const isValidAgentClaimSource = async ({
  clientId,
  clientRepository,
  tenantId
}: {
  clientId: string | null;
  clientRepository: ClientRepository;
  tenantId: string;
}): Promise<boolean> => {
  if (clientId === null) {
    return true;
  }

  const source = await clientRepository.findByClientId(clientId);
  return source !== null && source.tenantId === tenantId;
};

export const clientAuthMethodRequiresSecret = (
  authMethod: ClientTokenEndpointAuthMethod
) => authMethod !== "none";

export const registerClient = async ({
  clientRepository,
  input,
  issuerContext
}: {
  clientRepository: ClientRepository;
  input: unknown;
  issuerContext: ResolvedIssuerContext;
}): Promise<RegisterClientResult> => {
  const payload = dynamicClientRegistrationSchema.parse(input);
  const clientId = crypto.randomUUID();
  const clientSecret = clientAuthMethodRequiresSecret(payload.token_endpoint_auth_method)
    ? createOpaqueToken()
    : null;
  const registrationAccessToken = createOpaqueToken();

  const client: Client = {
    id: crypto.randomUUID(),
    tenantId: issuerContext.tenant.id,
    clientId,
    clientName: payload.client_name,
    applicationType: payload.application_type,
    grantTypes: payload.grant_types,
    redirectUris: payload.redirect_uris,
    responseTypes: payload.response_types,
    tokenEndpointAuthMethod: payload.token_endpoint_auth_method,
    clientSecretHash: clientSecret === null ? null : await sha256Base64Url(clientSecret),
    trustLevel: payload.trust_level,
    consentPolicy: payload.consent_policy,
    clientProfile: "web",
    accessTokenAudience: null,
    initiateLoginUri: null,
    claimHookUrl: null,
    claimHookAuthHeaderName: null,
    claimHookAuthHeaderValue: null
  };

  await clientRepository.create(client);

  return {
    client,
    clientSecret,
    registrationAccessToken
  };
};

/**
 * Registers an untrusted MCP/native client.  The caller supplies the managed
 * resource policy; no client-controlled trust, audience, claims, or database
 * scope is accepted here.
 */
export const registerMcpClient = async ({
  clientRepository,
  input,
  issuerContext,
  resourcePolicy
}: {
  clientRepository: ClientRepository;
  input: unknown;
  issuerContext: ResolvedIssuerContext;
  resourcePolicy: ManagedResourcePolicy;
}): Promise<RegisterClientResult> => {
  const payload = mcpClientRegistrationSchema.parse(input);
  const requestedResource = payload.resource ?? resourcePolicy.resource;

  if (requestedResource !== resourcePolicy.resource) {
    throw new Error("resource is not managed by this authorization server");
  }

  const requestedScopes = payload.scope?.split(" ").filter((scope) => scope !== "openid");
  if (requestedScopes?.some((scope) => !resourcePolicy.scopes.includes(scope))) {
    throw new Error("scope is not allowed for the managed MCP resource");
  }
  const allowedScopes = requestedScopes ?? [...(resourcePolicy.defaultScopes ?? resourcePolicy.scopes)];
  const clientId = crypto.randomUUID();
  const registrationAccessToken = createOpaqueToken();
  const clientSecret = clientAuthMethodRequiresSecret(payload.token_endpoint_auth_method)
    ? createOpaqueToken()
    : null;

  const client: Client = {
    id: crypto.randomUUID(),
    tenantId: issuerContext.tenant.id,
    clientId,
    clientName: payload.client_name,
    applicationType: payload.application_type,
    grantTypes: payload.grant_types,
    redirectUris: payload.redirect_uris,
    responseTypes: payload.response_types,
    tokenEndpointAuthMethod: payload.token_endpoint_auth_method,
    clientSecretHash: clientSecret === null ? null : await sha256Base64Url(clientSecret),
    trustLevel: "third_party",
    consentPolicy: "require",
    clientProfile: payload.application_type === "native" ? "native"
      : clientSecret === null ? "spa" : "web",
    accessTokenAudience: resourcePolicy.resource,
    allowedScopes,
    initiateLoginUri: null,
    claimHookUrl: null,
    claimHookAuthHeaderName: null,
    claimHookAuthHeaderValue: null
  };

  await clientRepository.create(client);

  return {
    client,
    clientSecret,
    registrationAccessToken
  };
};

export const registerClientFromAdmin = async ({
  accessTokenClaimsRepository,
  clientRepository,
  input,
  issuerContext
}: {
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  clientRepository: ClientRepository;
  input: unknown;
  issuerContext: ResolvedIssuerContext;
}): Promise<RegisterClientResult> => {
  const payload = adminClientRegistrationSchema.parse(input);

  if (payload.client_profile === "db") {
    const existingDbClient = await clientRepository.findDbClientByTenantId(
      issuerContext.tenant.id
    );

    if (existingDbClient !== null) {
      throw new DuplicateDbClientError();
    }
  }

  if (
    !(await isValidAgentClaimSource({
      clientId: payload.agent_claim_source_client_id ?? null,
      clientRepository,
      tenantId: issuerContext.tenant.id
    }))
  ) {
    throw new AgentClaimSourceError();
  }

  const clientId = crypto.randomUUID();
  const clientSecret = clientAuthMethodRequiresSecret(payload.token_endpoint_auth_method)
    ? createOpaqueToken()
    : null;
  const registrationAccessToken = createOpaqueToken();
  const internalId = crypto.randomUUID();
  const now = new Date().toISOString();

  const client: Client = {
    id: internalId,
    tenantId: issuerContext.tenant.id,
    clientId,
    clientName: payload.client_name,
    applicationType: payload.application_type,
    grantTypes: payload.grant_types,
    redirectUris: payload.redirect_uris,
    responseTypes: payload.response_types,
    tokenEndpointAuthMethod: payload.token_endpoint_auth_method,
    clientSecretHash: clientSecret === null ? null : await sha256Base64Url(clientSecret),
    trustLevel: payload.trust_level,
    consentPolicy: payload.consent_policy,
    clientProfile: payload.client_profile,
    accessTokenAudience: payload.access_token_audience ?? null,
    initiateLoginUri: payload.initiate_login_uri ?? null,
    claimHookUrl: payload.claim_hook_url ?? null,
    claimHookAuthHeaderName: payload.claim_hook_auth_header_name ?? null,
    claimHookAuthHeaderValue: payload.claim_hook_auth_header_value ?? null,
    machineTokenTtlSeconds: payload.machine_token_ttl_seconds ?? null,
    agentTokenExchangeEnabled: payload.agent_token_exchange_enabled ?? false,
    agentClaimSourceClientId: payload.agent_claim_source_client_id ?? null
  };

  await clientRepository.create(client);

  const claimInputs = payload.access_token_custom_claims ?? [];

  if (claimInputs.length > 0) {
    const claims: AccessTokenCustomClaim[] = claimInputs.map((claim) => ({
      id: crypto.randomUUID(),
      clientId: internalId,
      tenantId: issuerContext.tenant.id,
      claimName: claim.claim_name,
      sourceType: claim.source_type,
      fixedValue:
        claim.source_type === "fixed" ? (claim.fixed_value ?? null) : null,
      valueType: claim.value_type ?? "string",
      userField:
        claim.source_type === "user_field"
          ? ((claim.user_field ?? null) as AccessTokenCustomClaim["userField"])
          : null,
      hookField:
        claim.source_type === "hook" ? (claim.hook_field ?? null) : null,
      createdAt: now,
      updatedAt: now
    }));

    await accessTokenClaimsRepository.createMany(claims);
  }

  return {
    client,
    clientSecret,
    registrationAccessToken
  };
};
