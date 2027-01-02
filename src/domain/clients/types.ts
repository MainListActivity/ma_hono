export type ClientApplicationType = "web" | "native";

export type ClientTokenEndpointAuthMethod =
  | "client_secret_basic"
  | "client_secret_post"
  | "none";

export type ClientTrustLevel = "first_party_trusted" | "third_party";

export type ClientConsentPolicy = "skip" | "require";

export type ClientProfile = "spa" | "web" | "native" | "db";

export type ClientAuthMethodName =
  | "password"
  | "magic_link"
  | "passkey"
  | "google"
  | "apple"
  | "facebook"
  | "wechat";

export const DEFAULT_TOKEN_TTL_SECONDS = 60 * 60;
export const REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS = 60 * 24 * 60 * 60;
/** 仅 MCP OAuth（受管资源客户端）默认刷新期下限：90 天。 */
export const MCP_REFRESH_TOKEN_ABSOLUTE_TTL_SECONDS = 90 * 24 * 60 * 60;
/** 仅 MCP OAuth（受管资源客户端）默认 access_token 有效期下限：12 小时。 */
export const MCP_ACCESS_TOKEN_TTL_SECONDS = 12 * 60 * 60;
/** 仅 MCP OAuth（受管资源客户端）refresh_token 轮换短时幂等宽限期：120 秒。 */
export const MCP_REFRESH_TOKEN_ROTATION_GRACE_SECONDS = 120;

/**
 * 受管资源（运维 MCP 与公司 MCP）的受保护资源标识：它们所在主机的 `/api/.../mcp`
 * 路径。只按 HTTPS + 主机 + 路径前缀判断，不依赖某个部署域名，便于测试与多环境一致。
 */
export const isManagedResourceAudience = (audience: string | null | undefined): boolean => {
  if (audience === null || audience === undefined) {
    return false;
  }
  try {
    const url = new URL(audience);
    return url.protocol === "https:" && url.pathname.startsWith("/api/") && url.pathname.endsWith("/mcp");
  } catch {
    return false;
  }
};

/** Hard ceiling for machine (client_credentials) and agent access tokens. */
export const MACHINE_TOKEN_MAX_TTL_SECONDS = 15 * 60;
export const MACHINE_TOKEN_MIN_TTL_SECONDS = 60;
export const CLIENT_CREDENTIALS_GRANT_TYPE = "client_credentials";

/**
 * A machine client has client_credentials and no interactive flow, so it needs
 * no redirect URIs or response types.
 */
export const isMachineGrantSet = (grantTypes: readonly string[]): boolean =>
  grantTypes.includes(CLIENT_CREDENTIALS_GRANT_TYPE) && !grantTypes.includes("authorization_code");

export interface ClientPrimaryAuthMethodPolicy {
  enabled: boolean;
  allowRegistration: boolean;
  tokenTtlSeconds?: number;
}

export interface ClientSocialAuthMethodPolicy {
  enabled: boolean;
  tokenTtlSeconds?: number;
}

export interface ClientAuthMethodPolicy {
  clientId: string; // oidc_clients.id (UUID), NOT the OAuth client_id string
  tenantId: string;
  password: ClientPrimaryAuthMethodPolicy;
  emailMagicLink: ClientPrimaryAuthMethodPolicy;
  passkey: ClientPrimaryAuthMethodPolicy;
  google: ClientSocialAuthMethodPolicy;
  apple: ClientSocialAuthMethodPolicy;
  facebook: ClientSocialAuthMethodPolicy;
  wechat: ClientSocialAuthMethodPolicy;
  mfaRequired: boolean;
}

export interface Client {
  id: string;
  tenantId: string;
  clientId: string;
  clientName: string;
  applicationType: ClientApplicationType;
  grantTypes: string[];
  redirectUris: string[];
  responseTypes: string[];
  tokenEndpointAuthMethod: ClientTokenEndpointAuthMethod;
  clientSecretHash: string | null;
  trustLevel: ClientTrustLevel;
  consentPolicy: ClientConsentPolicy;
  clientProfile: ClientProfile;
  accessTokenAudience: string | null;
  /** Optional per-client ceiling for a managed resource (openid is implicit). */
  allowedScopes?: string[];
  initiateLoginUri?: string | null;
  claimHookUrl?: string | null;
  claimHookAuthHeaderName?: string | null;
  claimHookAuthHeaderValue?: string | null;
  authMethodPolicy?: ClientAuthMethodPolicy;
  /** Upper bound for client_credentials access tokens; absent means the default TTL applies. */
  machineTokenTtlSeconds?: number | null;
  /** Explicit opt-in: lets this client exchange an agent user id for an agent token. Absent means off. */
  agentTokenExchangeEnabled?: boolean;
  /** oidc_clients.client_id (same tenant) whose fixed claims are copied into agent tokens. */
  agentClaimSourceClientId?: string | null;
}

export interface RegisterClientResult {
  client: Client;
  clientSecret: string | null;
  registrationAccessToken: string;
}
