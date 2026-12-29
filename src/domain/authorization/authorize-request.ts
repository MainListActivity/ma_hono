import { listedOwner, protectsClient, type OwnerPolicy } from "../tokens/owner-policy";
import { isMetadataClientId } from "../clients/client-id-metadata";
import { matchesMcpRegisteredRedirect } from "../clients/mcp-redirect-uri";
import type { ClientRepository } from "../clients/repository";
import type { ResolvedIssuerContext } from "../tenants/types";
import { sha256Base64Url } from "../../lib/hash";
import type { AuthorizationCodeRepository, LoginChallengeRepository } from "./repository";
import { validatePkceParameters } from "./pkce";
import {
  validateResourceRequest,
  isManagedMcpClient,
  type ManagedResourcePolicy
} from "../oidc/resource-policy";
import type {
  AuthorizationCode,
  AuthorizeRequestParameters,
  AuthorizeRequestResult,
  AuthorizeSession,
  LoginChallenge,
  ValidatedAuthorizeRequest
} from "./types";

const REGEX_PREFIX = "regex:";

const matchRedirectUri = (registeredUris: string[], redirectUri: string): boolean =>
  registeredUris.some((entry) => {
    if (entry.startsWith(REGEX_PREFIX)) {
      try {
        return new RegExp(`^${entry.slice(REGEX_PREFIX.length)}$`).test(redirectUri);
      } catch {
        return false;
      }
    }
    return entry === redirectUri;
  });

const authorizationCodeLifetimeMs = 5 * 60 * 1000;
const loginChallengeLifetimeMs = 10 * 60 * 1000;

const createOpaqueToken = () => crypto.randomUUID().replaceAll("-", "");

const canAutoApproveAuthorization = (request: ValidatedAuthorizeRequest) =>
  request.client.trustLevel === "first_party_trusted" &&
  request.client.consentPolicy === "skip";

const includesOpenIdScope = (scope: string) =>
  scope
    .split(/\s+/u)
    .map((value) => value.trim())
    .filter((value) => value.length > 0)
    .includes("openid");

const buildValidatedAuthorizeRequest = async ({
  clientRepository,
  issuerContext,
  request,
  resourcePolicy
}: {
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  request: AuthorizeRequestParameters;
  resourcePolicy: ManagedResourcePolicy | null;
}): Promise<ValidatedAuthorizeRequest | AuthorizeRequestResult> => {
  const metadataId = isMetadataClientId(request.clientId);
  const clientId = metadataId ? request.clientId : request.clientId.trim();
  const redirectUri = request.redirectUri.trim();

  if (clientId.length === 0) {
    return {
      kind: "error",
      error: "invalid_client",
      clientId: null,
      redirectUri: redirectUri.length > 0 ? redirectUri : null,
      state: request.state,
      shouldRedirect: false
    };
  }

  const client = await clientRepository.findByClientId(clientId);

  if (client === null || client.tenantId !== issuerContext.tenant.id) {
    return {
      kind: "error",
      error: "invalid_client",
      clientId,
      redirectUri: redirectUri.length > 0 ? redirectUri : null,
      state: request.state,
      shouldRedirect: false
    };
  }

  const strictMcpRedirect = metadataId || (isManagedMcpClient(client, resourcePolicy) &&
    client.trustLevel === "third_party" && client.allowedScopes !== undefined);
  if (!(strictMcpRedirect ? matchesMcpRegisteredRedirect(client.redirectUris, request.redirectUri, client.applicationType)
      : matchRedirectUri(client.redirectUris, redirectUri))) {
    return {
      kind: "error",
      error: "invalid_redirect_uri",
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: false
    };
  }

  if (!client.grantTypes.includes("authorization_code")) {
    return {
      kind: "error",
      error: "unauthorized_client",
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  if (!client.responseTypes.includes("code")) {
    return {
      kind: "error",
      error: "unauthorized_client",
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  if (request.responseType !== "code") {
    return {
      kind: "error",
      error: "unsupported_response_type",
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  if (!includesOpenIdScope(request.scope)) {
    return {
      kind: "error",
      error: "invalid_scope",
      errorDescription: "scope must include openid",
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  const resourceValidation = validateResourceRequest({
    client,
    policy: resourcePolicy,
    resource: request.resource ?? null,
    scope: request.scope
  });

  if (!resourceValidation.ok) {
    return {
      kind: "error",
      error: "invalid_scope",
      errorDescription: resourceValidation.reason,
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  const pkce = validatePkceParameters({
    codeChallenge: request.codeChallenge,
    codeChallengeMethod: request.codeChallengeMethod
  });

  if (!pkce.ok) {
    return {
      kind: "error",
      error: "invalid_request",
      errorDescription: pkce.errorDescription,
      clientId,
      redirectUri,
      state: request.state,
      shouldRedirect: true
    };
  }

  return {
    client,
    clientId,
    issuer: issuerContext.issuer,
    redirectUri,
    scope: resourceValidation.scope,
    resource: resourceValidation.resource,
    state: request.state,
    nonce: request.nonce,
    tenantId: issuerContext.tenant.id,
    codeChallenge: pkce.codeChallenge,
    codeChallengeMethod: pkce.codeChallengeMethod
  };
};

export const authorizeRequest = async ({
  ownerPolicy,
  authMethod = null,
  authorizationCodeRepository,
  clientRepository,
  issuerContext,
  loginChallengeRepository,
  now = new Date(),
  request,
  resourcePolicy = null,
  consentGranted = false,
  ownerEnrolledCompanyMcp,
  session,
  promptNone = false
}: {
  authMethod?: AuthorizationCode["authMethod"];
  authorizationCodeRepository: AuthorizationCodeRepository;
  clientRepository: ClientRepository;
  issuerContext: ResolvedIssuerContext;
  loginChallengeRepository: LoginChallengeRepository;
  now?: Date;
  request: AuthorizeRequestParameters;
  resourcePolicy?: ManagedResourcePolicy | null;
  /** Set only after an authenticated user approved a server-stored consent challenge. */
  consentGranted?: boolean;
  /** Supplied exclusively by the company /authorize browser entry point,
   * with a current owner-enrollment check backed by server-side repositories. */
  ownerEnrolledCompanyMcp?: {
    resource: string;
    verifySession: (session: AuthorizeSession, now: Date) => Promise<boolean>;
  };
  session: AuthorizeSession | null;
  /** OIDC prompt=none：禁止任何交互。无会话/需同意时必须按协议回错误重定向，
   * 绝不跳转登录页或同意页（否则 iframe 静默续期会变成框内登录页）。 */
  promptNone?: boolean;
  ownerPolicy?: OwnerPolicy;
}): Promise<AuthorizeRequestResult> => {
  const validatedRequest = await buildValidatedAuthorizeRequest({
    clientRepository,
    issuerContext,
    request,
    resourcePolicy
  });

  if ("kind" in validatedRequest) {
    return validatedRequest;
  }

  if (session === null && promptNone) {
    return {
      kind: "error",
      error: "login_required",
      clientId: validatedRequest.clientId,
      redirectUri: validatedRequest.redirectUri,
      state: validatedRequest.state,
      shouldRedirect: true
    };
  }

  if (session === null) {
    const loginChallengeToken = createOpaqueToken();
    const loginChallenge: LoginChallenge = {
      id: crypto.randomUUID(),
      tenantId: validatedRequest.tenantId,
      issuer: validatedRequest.issuer,
      clientId: validatedRequest.clientId,
      authMethod: null,
      redirectUri: validatedRequest.redirectUri,
      scope: validatedRequest.scope,
      resource: validatedRequest.resource,
      state: validatedRequest.state ?? "",
      codeChallenge: validatedRequest.codeChallenge,
      codeChallengeMethod: validatedRequest.codeChallengeMethod,
      nonce: validatedRequest.nonce,
      tokenHash: await sha256Base64Url(loginChallengeToken),
      expiresAt: new Date(now.getTime() + loginChallengeLifetimeMs).toISOString(),
      consumedAt: null,
      authenticatedUserId: null,
      mfaState: "none" as const,
      mfaAttemptCount: 0,
      enrollmentAttemptCount: 0,
      totpEnrollmentSecretEncrypted: null,
      createdAt: now.toISOString()
    };

    await loginChallengeRepository.create(loginChallenge);

    return {
      kind: "login_required",
      loginChallenge,
      loginChallengeToken
    };
  }

  if (protectsClient(ownerPolicy, validatedRequest.tenantId, validatedRequest.clientId)
    && (session.tenantId !== validatedRequest.tenantId || !listedOwner(ownerPolicy, session.tenantId, validatedRequest.clientId, session.userId))) {
    return { kind:"error", error:"access_denied", clientId:validatedRequest.clientId, redirectUri:validatedRequest.redirectUri,
      state:validatedRequest.state, shouldRedirect:true };
  }
  let approvalMode: "owner_enrolled_cloud_agent_mcp" | undefined;
  const registeredMcpClient = validatedRequest.client.trustLevel === "third_party" &&
    validatedRequest.client.consentPolicy === "require" &&
    Array.isArray(validatedRequest.client.allowedScopes) &&
    isManagedMcpClient(validatedRequest.client, resourcePolicy);
  if (!consentGranted && ownerEnrolledCompanyMcp !== undefined &&
      issuerContext.tenant.slug === "company" && session.tenantId === validatedRequest.tenantId &&
      session.cloudAgent === true && typeof session.browserSessionId === "string" &&
      session.browserSessionId.length > 0 && registeredMcpClient &&
      validatedRequest.resource === ownerEnrolledCompanyMcp.resource &&
      request.resource === ownerEnrolledCompanyMcp.resource &&
      resourcePolicy?.resource === ownerEnrolledCompanyMcp.resource &&
      validatedRequest.codeChallengeMethod === "S256" &&
      matchesMcpRegisteredRedirect(validatedRequest.client.redirectUris, request.redirectUri, validatedRequest.client.applicationType)) {
    // All request validation and protected owner-client policy checks already
    // passed. Re-read enrollment now, not just a boolean from a session
    // resolver. A lost/revoked row may not fall through to manual consent.
    const verified = await ownerEnrolledCompanyMcp.verifySession(session, now).catch(() => false);
    if (!verified) {
      return { kind: "error", error: "access_denied", clientId: validatedRequest.clientId,
        redirectUri: validatedRequest.redirectUri, state: validatedRequest.state, shouldRedirect: true };
    }
    approvalMode = "owner_enrolled_cloud_agent_mcp";
  }
  if (!canAutoApproveAuthorization(validatedRequest) && !consentGranted && approvalMode === undefined) {
    if (promptNone) {
      return {
        kind: "error",
        error: "consent_required",
        clientId: validatedRequest.clientId,
        redirectUri: validatedRequest.redirectUri,
        state: validatedRequest.state,
        shouldRedirect: true
      };
    }
    return {
      kind: "consent_required",
      request: validatedRequest
    };
  }

  const code = createOpaqueToken();
  const authorizationCode: AuthorizationCode = {
    id: crypto.randomUUID(),
    tenantId: validatedRequest.tenantId,
    issuer: validatedRequest.issuer,
    clientId: validatedRequest.clientId,
    authMethod,
    userId: session.userId,
    redirectUri: validatedRequest.redirectUri,
    scope: validatedRequest.scope,
    resource: validatedRequest.resource,
    nonce: validatedRequest.nonce,
    codeChallenge: validatedRequest.codeChallenge,
    codeChallengeMethod: validatedRequest.codeChallengeMethod,
    tokenHash: await sha256Base64Url(code),
    expiresAt: new Date(now.getTime() + authorizationCodeLifetimeMs).toISOString(),
    consumedAt: null,
    browserSessionId: session.cloudAgent === true ? (session.browserSessionId ?? null) : null,
    createdAt: now.toISOString()
  };

  try {
    await authorizationCodeRepository.create(authorizationCode);
  } catch (error) {
    if (approvalMode === undefined) throw error;
    // No authorization redirect is allowed when persistence is uncertain.
    // Keep credentials and SQL/error internals out of the response and logs.
    return { kind: "error", error: "temporarily_unavailable",
      clientId: validatedRequest.clientId, redirectUri: validatedRequest.redirectUri,
      state: validatedRequest.state, shouldRedirect: false };
  }

  return {
    kind: "authorization_granted",
    authorizationCode,
    code,
    request: validatedRequest,
    session,
    ...(approvalMode === undefined ? {} : { approvalMode })
  };
};
