import type {
  AccessTokenIssuanceRecord,
  CloudAgentIdentityBinding,
  CloudAgentLoginGrant,
  CloudAgentSessionRecord
} from "./types";

export interface CloudAgentRepository {
  findBinding(tenantId: string, identityKey: string): Promise<CloudAgentIdentityBinding | null>;
  findBindingByUserId(tenantId: string, userId: string): Promise<CloudAgentIdentityBinding | null>;
  createBinding(binding: CloudAgentIdentityBinding): Promise<void>;

  createLoginGrant(grant: CloudAgentLoginGrant): Promise<void>;
  findLoginGrantByCodeHash(codeHash: string): Promise<CloudAgentLoginGrant | null>;
  findLoginGrantById(tenantId: string, id: string): Promise<CloudAgentLoginGrant | null>;
  /** Atomically marks an unconsumed, unexpired grant consumed. Returns false on any race/loss. */
  consumeLoginGrant(id: string, consumedAt: string): Promise<boolean>;
  /** Invalidates every unconsumed login grant for the subject (admin revoke). Returns count. */
  invalidateUnconsumedLoginGrants(
    tenantId: string,
    userId: string,
    invalidatedAt: string
  ): Promise<number>;

  createSession(record: CloudAgentSessionRecord): Promise<void>;
  findSession(tenantId: string, sessionId: string): Promise<CloudAgentSessionRecord | null>;
  listActiveSessionsByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<CloudAgentSessionRecord[]>;
  listActiveSessionsByTenant(tenantId: string, nowIso: string): Promise<CloudAgentSessionRecord[]>;
  revokeSession(
    tenantId: string,
    sessionId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<boolean>;
  revokeAllSessionsByUser(
    tenantId: string,
    userId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<number>;
}

export interface AccessTokenIssuanceRepository {
  record(record: AccessTokenIssuanceRecord): Promise<void>;
  /** 按已签发访问令牌的哈希查找签发台账（在线校验时判断会话吊销）。 */
  findByTokenHash?(tokenHash: string): Promise<AccessTokenIssuanceRecord | null>;
  listActiveBySession(
    tenantId: string,
    browserSessionId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]>;
  listActiveByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]>;
}

export class EmptyCloudAgentRepository implements CloudAgentRepository {
  async findBinding(): Promise<null> { return null; }
  async findBindingByUserId(): Promise<null> { return null; }
  async createBinding(): Promise<void> { return; }
  async createLoginGrant(): Promise<void> { return; }
  async findLoginGrantByCodeHash(): Promise<null> { return null; }
  async findLoginGrantById(): Promise<null> { return null; }
  async consumeLoginGrant(): Promise<false> { return false; }
  async invalidateUnconsumedLoginGrants(): Promise<number> { return 0; }
  async createSession(): Promise<void> { return; }
  async findSession(): Promise<null> { return null; }
  async listActiveSessionsByUser(): Promise<[]> { return []; }
  async listActiveSessionsByTenant(): Promise<[]> { return []; }
  async revokeSession(): Promise<false> { return false; }
  async revokeAllSessionsByUser(): Promise<0> { return 0; }
}

export class EmptyAccessTokenIssuanceRepository implements AccessTokenIssuanceRepository {
  async record(): Promise<void> { return; }
  async listActiveBySession(): Promise<[]> { return []; }
  async listActiveByUser(): Promise<[]> { return []; }
}