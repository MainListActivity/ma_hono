import type {
  AccessTokenIssuanceRepository,
  CloudAgentRepository
} from "../../../domain/cloud-agent/repository";
import type {
  AccessTokenIssuanceRecord,
  CloudAgentIdentityBinding,
  CloudAgentLoginGrant,
  CloudAgentSessionRecord
} from "../../../domain/cloud-agent/types";

export class MemoryCloudAgentRepository implements CloudAgentRepository {
  private readonly bindings: CloudAgentIdentityBinding[];
  private readonly loginGrants: CloudAgentLoginGrant[];
  private readonly sessions: CloudAgentSessionRecord[];

  constructor({
    bindings = [],
    loginGrants = [],
    sessions = []
  }: {
    bindings?: CloudAgentIdentityBinding[];
    loginGrants?: CloudAgentLoginGrant[];
    sessions?: CloudAgentSessionRecord[];
  } = {}) {
    this.bindings = [...bindings];
    this.loginGrants = [...loginGrants];
    this.sessions = [...sessions];
  }

  async findBinding(tenantId: string, identityKey: string): Promise<CloudAgentIdentityBinding | null> {
    return (
      this.bindings.find(
        (binding) => binding.tenantId === tenantId && binding.identityKey === identityKey
      ) ?? null
    );
  }

  async findBindingByUserId(tenantId: string, userId: string): Promise<CloudAgentIdentityBinding | null> {
    return (
      this.bindings.find(
        (binding) => binding.tenantId === tenantId && binding.userId === userId
      ) ?? null
    );
  }

  async createBinding(binding: CloudAgentIdentityBinding): Promise<void> {
    if (await this.findBinding(binding.tenantId, binding.identityKey)) {
      throw new Error("cloud agent identity already exists");
    }
    if (await this.findBindingByUserId(binding.tenantId, binding.userId)) {
      throw new Error("cloud agent user already bound");
    }
    this.bindings.push({ ...binding });
  }

  async createLoginGrant(grant: CloudAgentLoginGrant): Promise<void> {
    this.loginGrants.push({ ...grant });
  }

  async findLoginGrantByCodeHash(codeHash: string): Promise<CloudAgentLoginGrant | null> {
    const match = this.loginGrants.find((grant) => grant.codeHash === codeHash);
    return match === undefined ? null : { ...match };
  }

  async findLoginGrantById(tenantId: string, id: string): Promise<CloudAgentLoginGrant | null> {
    const match = this.loginGrants.find(
      (grant) => grant.tenantId === tenantId && grant.id === id
    );
    return match === undefined ? null : { ...match };
  }

  async consumeLoginGrant(id: string, consumedAt: string): Promise<boolean> {
    const match = this.loginGrants.find(
      (grant) =>
        grant.id === id &&
        grant.consumedAt === null &&
        Date.parse(grant.expiresAt) > Date.parse(consumedAt)
    );
    if (match === undefined) {
      return false;
    }
    match.consumedAt = consumedAt;
    return true;
  }

  async invalidateUnconsumedLoginGrants(
    tenantId: string,
    userId: string,
    invalidatedAt: string
  ): Promise<number> {
    let count = 0;
    for (const grant of this.loginGrants) {
      if (
        grant.tenantId === tenantId &&
        grant.userId === userId &&
        grant.consumedAt === null
      ) {
        grant.consumedAt = invalidatedAt;
        count += 1;
      }
    }
    return count;
  }

  async createSession(record: CloudAgentSessionRecord): Promise<void> {
    this.sessions.push({ ...record });
  }

  async findSession(tenantId: string, sessionId: string): Promise<CloudAgentSessionRecord | null> {
    const match = this.sessions.find(
      (session) => session.tenantId === tenantId && session.id === sessionId
    );
    return match === undefined ? null : { ...match };
  }

  async listActiveSessionsByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<CloudAgentSessionRecord[]> {
    return this.sessions
      .filter(
        (session) =>
          session.tenantId === tenantId &&
          session.userId === userId &&
          session.revokedAt === null &&
          Date.parse(session.expiresAt) > Date.parse(nowIso)
      )
      .map((session) => ({ ...session }));
  }

  async listActiveSessionsByTenant(
    tenantId: string,
    nowIso: string
  ): Promise<CloudAgentSessionRecord[]> {
    return this.sessions
      .filter(
        (session) =>
          session.tenantId === tenantId &&
          session.revokedAt === null &&
          Date.parse(session.expiresAt) > Date.parse(nowIso)
      )
      .map((session) => ({ ...session }));
  }

  async revokeSession(
    tenantId: string,
    sessionId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<boolean> {
    const match = this.sessions.find(
      (session) => session.tenantId === tenantId && session.id === sessionId
    );
    if (match === undefined) {
      return false;
    }
    if (match.revokedAt === null) {
      match.revokedAt = revokedAt;
      match.revokedBy = revokedBy;
      match.revokedReason = reason;
    }
    return true;
  }

  async revokeAllSessionsByUser(
    tenantId: string,
    userId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<number> {
    let count = 0;
    for (const session of this.sessions) {
      if (
        session.tenantId === tenantId &&
        session.userId === userId &&
        session.revokedAt === null
      ) {
        session.revokedAt = revokedAt;
        session.revokedBy = revokedBy;
        session.revokedReason = reason;
        count += 1;
      }
    }
    return count;
  }

  /** Test helpers. */
  listBindings(): CloudAgentIdentityBinding[] {
    return this.bindings.map((binding) => ({ ...binding }));
  }

  listLoginGrants(): CloudAgentLoginGrant[] {
    return this.loginGrants.map((grant) => ({ ...grant }));
  }

  listSessions(): CloudAgentSessionRecord[] {
    return this.sessions.map((session) => ({ ...session }));
  }
}

export class MemoryAccessTokenIssuanceRepository implements AccessTokenIssuanceRepository {
  private readonly records: AccessTokenIssuanceRecord[];

  constructor(initial: AccessTokenIssuanceRecord[] = []) {
    this.records = [...initial];
  }

  async record(record: AccessTokenIssuanceRecord): Promise<void> {
    this.records.push({ ...record });
  }

  async findByTokenHash(tokenHash: string): Promise<AccessTokenIssuanceRecord | null> {
    const match = this.records.find((record) => record.tokenHash === tokenHash);
    return match === undefined ? null : { ...match };
  }

  async listActiveBySession(
    tenantId: string,
    browserSessionId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]> {
    return this.records
      .filter(
        (record) =>
          record.tenantId === tenantId &&
          record.browserSessionId === browserSessionId &&
          Date.parse(record.expiresAt) > Date.parse(nowIso)
      )
      .map((record) => ({ ...record }));
  }

  async listActiveByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]> {
    return this.records
      .filter(
        (record) =>
          record.tenantId === tenantId &&
          record.userId === userId &&
          Date.parse(record.expiresAt) > Date.parse(nowIso)
      )
      .map((record) => ({ ...record }));
  }

  list(): AccessTokenIssuanceRecord[] {
    return this.records.map((record) => ({ ...record }));
  }
}