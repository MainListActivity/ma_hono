import type { ClientAuthMethodName } from "../clients/types";

export interface RefreshTokenRecord {
  id: string;
  tenantId: string;
  issuer: string;
  clientId: string;
  userId: string;
  scope: string;
  resource?: string | null;
  authMethod: ClientAuthMethodName | null;
  tokenHash: string;
  absoluteExpiresAt: string;
  remoteGrantId?: string | null;
  consumedAt: string | null;
  parentTokenId: string | null;
  replacedByTokenId: string | null;
  /** 签发该凭据族的合成 agent 浏览器会话（仅经会话的 OIDC 流）。 */
  browserSessionId?: string | null;
  createdAt: string;
}

export interface RefreshTokenRepository {
  create(record: RefreshTokenRecord): Promise<void>;
  findActiveByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  /** Includes consumed rows — needed for remote-grant refresh replay detection. */
  findAnyByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null>;
  consume(
    id: string,
    consumedAt: string,
    replacedByTokenId?: string | null
  ): Promise<boolean>;
  /** 立即吊销某浏览器会话关联的全部活跃 refresh 凭据。 */
  consumeActiveByBrowserSessionId(
    tenantId: string,
    browserSessionId: string,
    consumedAt: string
  ): Promise<number>;
  /** 立即吊销某合成主体（用户）的全部活跃 refresh 凭据。 */
  consumeActiveByUserId(
    tenantId: string,
    userId: string,
    consumedAt: string
  ): Promise<number>;
}
