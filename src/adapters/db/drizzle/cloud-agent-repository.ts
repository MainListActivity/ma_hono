import { and, eq, gt, isNull } from "drizzle-orm";
import type { drizzle } from "drizzle-orm/d1";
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
import {
  accessTokenIssuances,
  cloudAgentIdentities,
  cloudAgentLoginGrants,
  cloudAgentSessions
} from "./schema";

type Db = ReturnType<typeof drizzle>;

const toBinding = (row: typeof cloudAgentIdentities.$inferSelect): CloudAgentIdentityBinding => ({
  tenantId: row.tenantId,
  identityKey: row.identityKey,
  userId: row.userId,
  createdAt: row.createdAt
});

const toGrant = (row: typeof cloudAgentLoginGrants.$inferSelect): CloudAgentLoginGrant => ({
  id: row.id,
  tenantId: row.tenantId,
  userId: row.userId,
  identityKey: row.identityKey,
  issuerType: row.issuerType,
  issuerId: row.issuerId,
  destination: row.destination,
  codeHash: row.codeHash,
  expiresAt: row.expiresAt,
  consumedAt: row.consumedAt,
  createdAt: row.createdAt
});

const toSession = (row: typeof cloudAgentSessions.$inferSelect): CloudAgentSessionRecord => ({
  id: row.id,
  tenantId: row.tenantId,
  userId: row.userId,
  sessionTokenHash: row.sessionTokenHash,
  destination: row.destination,
  createdAt: row.createdAt,
  expiresAt: row.expiresAt,
  revokedAt: row.revokedAt,
  revokedBy: row.revokedBy,
  revokedReason: row.revokedReason
});

const toIssuance = (
  row: typeof accessTokenIssuances.$inferSelect
): AccessTokenIssuanceRecord => ({
  id: row.id,
  tenantId: row.tenantId,
  clientId: row.clientId,
  userId: row.userId,
  browserSessionId: row.browserSessionId,
  tokenHash: row.tokenHash,
  jti: row.jti,
  expiresAt: row.expiresAt,
  createdAt: row.createdAt
});

export class D1CloudAgentRepository implements CloudAgentRepository {
  constructor(private readonly db: Db) {}

  async findBinding(
    tenantId: string,
    identityKey: string
  ): Promise<CloudAgentIdentityBinding | null> {
    const [row] = await this.db
      .select()
      .from(cloudAgentIdentities)
      .where(
        and(
          eq(cloudAgentIdentities.tenantId, tenantId),
          eq(cloudAgentIdentities.identityKey, identityKey)
        )
      )
      .limit(1);
    return row === undefined ? null : toBinding(row);
  }

  async findBindingByUserId(
    tenantId: string,
    userId: string
  ): Promise<CloudAgentIdentityBinding | null> {
    const [row] = await this.db
      .select()
      .from(cloudAgentIdentities)
      .where(
        and(
          eq(cloudAgentIdentities.tenantId, tenantId),
          eq(cloudAgentIdentities.userId, userId)
        )
      )
      .limit(1);
    return row === undefined ? null : toBinding(row);
  }

  async createBinding(binding: CloudAgentIdentityBinding): Promise<void> {
    await this.db.insert(cloudAgentIdentities).values({
      tenantId: binding.tenantId,
      identityKey: binding.identityKey,
      userId: binding.userId,
      createdAt: binding.createdAt
    });
  }

  async createLoginGrant(grant: CloudAgentLoginGrant): Promise<void> {
    await this.db.insert(cloudAgentLoginGrants).values({
      id: grant.id,
      tenantId: grant.tenantId,
      userId: grant.userId,
      identityKey: grant.identityKey,
      issuerType: grant.issuerType,
      issuerId: grant.issuerId,
      destination: grant.destination,
      codeHash: grant.codeHash,
      expiresAt: grant.expiresAt,
      consumedAt: grant.consumedAt,
      createdAt: grant.createdAt
    });
  }

  async findLoginGrantByCodeHash(codeHash: string): Promise<CloudAgentLoginGrant | null> {
    const [row] = await this.db
      .select()
      .from(cloudAgentLoginGrants)
      .where(eq(cloudAgentLoginGrants.codeHash, codeHash))
      .limit(1);
    return row === undefined ? null : toGrant(row);
  }

  async findLoginGrantById(tenantId: string, id: string): Promise<CloudAgentLoginGrant | null> {
    const [row] = await this.db
      .select()
      .from(cloudAgentLoginGrants)
      .where(
        and(eq(cloudAgentLoginGrants.tenantId, tenantId), eq(cloudAgentLoginGrants.id, id))
      )
      .limit(1);
    return row === undefined ? null : toGrant(row);
  }

  async consumeLoginGrant(id: string, consumedAt: string): Promise<boolean> {
    const [row] = await this.db
      .update(cloudAgentLoginGrants)
      .set({ consumedAt })
      .where(
        and(
          eq(cloudAgentLoginGrants.id, id),
          isNull(cloudAgentLoginGrants.consumedAt),
          gt(cloudAgentLoginGrants.expiresAt, consumedAt)
        )
      )
      .returning({ id: cloudAgentLoginGrants.id });
    return row !== undefined;
  }

  async invalidateUnconsumedLoginGrants(
    tenantId: string,
    userId: string,
    invalidatedAt: string
  ): Promise<number> {
    const rows = await this.db
      .update(cloudAgentLoginGrants)
      .set({ consumedAt: invalidatedAt })
      .where(
        and(
          eq(cloudAgentLoginGrants.tenantId, tenantId),
          eq(cloudAgentLoginGrants.userId, userId),
          isNull(cloudAgentLoginGrants.consumedAt)
        )
      )
      .returning({ id: cloudAgentLoginGrants.id });
    return rows.length;
  }

  async createSession(record: CloudAgentSessionRecord): Promise<void> {
    await this.db.insert(cloudAgentSessions).values({
      id: record.id,
      tenantId: record.tenantId,
      userId: record.userId,
      sessionTokenHash: record.sessionTokenHash,
      destination: record.destination,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      revokedAt: record.revokedAt,
      revokedBy: record.revokedBy,
      revokedReason: record.revokedReason
    });
  }

  async findSession(tenantId: string, sessionId: string): Promise<CloudAgentSessionRecord | null> {
    const [row] = await this.db
      .select()
      .from(cloudAgentSessions)
      .where(
        and(eq(cloudAgentSessions.tenantId, tenantId), eq(cloudAgentSessions.id, sessionId))
      )
      .limit(1);
    return row === undefined ? null : toSession(row);
  }

  async listActiveSessionsByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<CloudAgentSessionRecord[]> {
    const rows = await this.db
      .select()
      .from(cloudAgentSessions)
      .where(
        and(
          eq(cloudAgentSessions.tenantId, tenantId),
          eq(cloudAgentSessions.userId, userId),
          isNull(cloudAgentSessions.revokedAt),
          gt(cloudAgentSessions.expiresAt, nowIso)
        )
      );
    return rows.map(toSession);
  }

  async listActiveSessionsByTenant(
    tenantId: string,
    nowIso: string
  ): Promise<CloudAgentSessionRecord[]> {
    const rows = await this.db
      .select()
      .from(cloudAgentSessions)
      .where(
        and(
          eq(cloudAgentSessions.tenantId, tenantId),
          isNull(cloudAgentSessions.revokedAt),
          gt(cloudAgentSessions.expiresAt, nowIso)
        )
      );
    return rows.map(toSession);
  }

  async revokeSession(
    tenantId: string,
    sessionId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<boolean> {
    const [row] = await this.db
      .update(cloudAgentSessions)
      .set({ revokedAt, revokedBy, revokedReason: reason })
      .where(
        and(
          eq(cloudAgentSessions.tenantId, tenantId),
          eq(cloudAgentSessions.id, sessionId),
          isNull(cloudAgentSessions.revokedAt)
        )
      )
      .returning({ id: cloudAgentSessions.id });
    if (row !== undefined) {
      return true;
    }
    const existing = await this.findSession(tenantId, sessionId);
    return existing !== null;
  }

  async revokeAllSessionsByUser(
    tenantId: string,
    userId: string,
    revokedAt: string,
    revokedBy: string,
    reason: string
  ): Promise<number> {
    const rows = await this.db
      .update(cloudAgentSessions)
      .set({ revokedAt, revokedBy, revokedReason: reason })
      .where(
        and(
          eq(cloudAgentSessions.tenantId, tenantId),
          eq(cloudAgentSessions.userId, userId),
          isNull(cloudAgentSessions.revokedAt)
        )
      )
      .returning({ id: cloudAgentSessions.id });
    return rows.length;
  }
}

export class D1AccessTokenIssuanceRepository implements AccessTokenIssuanceRepository {
  constructor(private readonly db: Db) {}

  async record(record: AccessTokenIssuanceRecord): Promise<void> {
    await this.db
      .insert(accessTokenIssuances)
      .values({
        id: record.id,
        tenantId: record.tenantId,
        clientId: record.clientId,
        userId: record.userId,
        browserSessionId: record.browserSessionId,
        tokenHash: record.tokenHash,
        jti: record.jti,
        expiresAt: record.expiresAt,
        createdAt: record.createdAt
      })
      .onConflictDoNothing({ target: accessTokenIssuances.tokenHash });
  }

  async findByTokenHash(tokenHash: string): Promise<AccessTokenIssuanceRecord | null> {
    const [row] = await this.db
      .select()
      .from(accessTokenIssuances)
      .where(eq(accessTokenIssuances.tokenHash, tokenHash))
      .limit(1);
    return row === undefined ? null : toIssuance(row);
  }

  async listActiveBySession(
    tenantId: string,
    browserSessionId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]> {
    const rows = await this.db
      .select()
      .from(accessTokenIssuances)
      .where(
        and(
          eq(accessTokenIssuances.tenantId, tenantId),
          eq(accessTokenIssuances.browserSessionId, browserSessionId),
          gt(accessTokenIssuances.expiresAt, nowIso)
        )
      );
    return rows.map(toIssuance);
  }

  async listActiveByUser(
    tenantId: string,
    userId: string,
    nowIso: string
  ): Promise<AccessTokenIssuanceRecord[]> {
    const rows = await this.db
      .select()
      .from(accessTokenIssuances)
      .where(
        and(
          eq(accessTokenIssuances.tenantId, tenantId),
          eq(accessTokenIssuances.userId, userId),
          gt(accessTokenIssuances.expiresAt, nowIso)
        )
      );
    return rows.map(toIssuance);
  }
}