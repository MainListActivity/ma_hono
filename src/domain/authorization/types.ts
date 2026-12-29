import type { Client, ClientAuthMethodName } from "../clients/types";

export type PkceCodeChallengeMethod = "S256";

export interface AuthorizeSession {
  tenantId: string;
  userId: string;
  /** 仅限经单次免密登录网址建立的受控合成 agent 会话；用于把凭据族绑定到可吊销会话。 */
  browserSessionId?: string | null;
  /** 受控合成 agent 通道：允许 kind=agent 进入授权码流程。 */
  cloudAgent?: boolean;
}

export interface AuthorizeRequestParameters {
  clientId: string;
  redirectUri: string;
  responseType: string;
  scope: string;
  resource?: string | null;
  state: string | null;
  nonce: string | null;
  codeChallenge: string | null;
  codeChallengeMethod: string | null;
}

export interface ValidatedAuthorizeRequest {
  client: Client;
  clientId: string;
  issuer: string;
  redirectUri: string;
  scope: string;
  resource: string | null;
  state: string | null;
  nonce: string | null;
  tenantId: string;
  codeChallenge: string;
  codeChallengeMethod: PkceCodeChallengeMethod;
}

export interface LoginChallenge {
  id: string;
  tenantId: string;
  issuer: string;
  clientId: string;
  authMethod?: ClientAuthMethodName | null;
  redirectUri: string;
  scope: string;
  resource?: string | null;
  state: string;
  codeChallenge: string;
  codeChallengeMethod: PkceCodeChallengeMethod;
  nonce: string | null;
  tokenHash: string;
  expiresAt: string;
  consumedAt: string | null;
  authenticatedUserId: string | null;
  mfaState: "none" | "pending_totp" | "pending_passkey_step_up" | "pending_enrollment" | "satisfied";
  mfaAttemptCount: number;
  enrollmentAttemptCount: number;
  totpEnrollmentSecretEncrypted: string | null;
  createdAt: string;
}

export interface AuthorizationCode {
  id: string;
  tenantId: string;
  issuer: string;
  clientId: string;
  authMethod?: ClientAuthMethodName | null;
  userId: string;
  redirectUri: string;
  scope: string;
  resource?: string | null;
  nonce: string | null;
  codeChallenge: string;
  codeChallengeMethod: PkceCodeChallengeMethod;
  tokenHash: string;
  expiresAt: string;
  consumedAt: string | null;
  /** 合成 agent 经单次登录网址建立的浏览器会话；凭据可被该会话立即吊销。 */
  browserSessionId?: string | null;
  createdAt: string;
}

export type AuthorizeFailureError =
  | "access_denied"
  | "invalid_client"
  | "invalid_redirect_uri"
  | "invalid_scope"
  | "invalid_request"
  | "unauthorized_client"
  | "unsupported_response_type"
  | "login_required"
  | "consent_required"
  | "temporarily_unavailable";

export interface AuthorizeFailureResult {
  kind: "error";
  error: AuthorizeFailureError;
  errorDescription?: string;
  clientId: string | null;
  redirectUri: string | null;
  state: string | null;
  shouldRedirect: boolean;
}

export interface AuthorizeLoginRequiredResult {
  kind: "login_required";
  loginChallenge: LoginChallenge;
  loginChallengeToken: string;
}

export interface AuthorizeConsentRequiredResult {
  kind: "consent_required";
  request: ValidatedAuthorizeRequest;
}

export interface AuthorizeGrantedResult {
  kind: "authorization_granted";
  authorizationCode: AuthorizationCode;
  code: string;
  request: ValidatedAuthorizeRequest;
  session: AuthorizeSession;
  /** Only the verified owner-enrolled company MCP consent path sets this marker. */
  approvalMode?: "owner_enrolled_cloud_agent_mcp";
}

export type AuthorizeRequestResult =
  | AuthorizeFailureResult
  | AuthorizeLoginRequiredResult
  | AuthorizeConsentRequiredResult
  | AuthorizeGrantedResult;
