import type {
  RefreshTokenRecord,
  RefreshTokenRepository
} from "../../../domain/tokens/refresh-token-repository";

export class MemoryRefreshTokenRepository implements RefreshTokenRepository {
  private readonly records: RefreshTokenRecord[];

  constructor(initialRecords: RefreshTokenRecord[] = []) {
    this.records = [...initialRecords];
  }

  async create(record: RefreshTokenRecord): Promise<void> {
    this.records.push({ ...record });
  }

  async findActiveByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const match = this.records.find(
      (record) => record.tokenHash === tokenHash && record.consumedAt === null
    );

    return match === undefined ? null : { ...match };
  }

  async findAnyByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const match = this.records.find((record) => record.tokenHash === tokenHash);
    return match === undefined ? null : { ...match };
  }

  async findById(id: string): Promise<RefreshTokenRecord | null> {
    const match = this.records.find((record) => record.id === id);
    return match === undefined ? null : { ...match };
  }

  async consume(
    id: string,
    consumedAt: string,
    replacedByTokenId: string | null = null,
    rotatedResponseSealed: string | null = null
  ): Promise<boolean> {
    const match = this.records.find(
      (record) => record.id === id && record.consumedAt === null
    );

    if (match === undefined) {
      return false;
    }

    match.consumedAt = consumedAt;
    match.replacedByTokenId = replacedByTokenId;
    match.rotatedResponseSealed = rotatedResponseSealed;
    return true;
  }

  async consumeActiveByBrowserSessionId(
    tenantId: string,
    browserSessionId: string,
    consumedAt: string
  ): Promise<number> {
    let count = 0;
    for (const record of this.records) {
      if (
        record.tenantId === tenantId &&
        record.browserSessionId === browserSessionId &&
        record.consumedAt === null
      ) {
        record.consumedAt = consumedAt;
        record.rotatedResponseSealed = null;
        count += 1;
      }
    }
    return count;
  }

  async consumeActiveByUserId(
    tenantId: string,
    userId: string,
    consumedAt: string
  ): Promise<number> {
    let count = 0;
    for (const record of this.records) {
      if (
        record.tenantId === tenantId &&
        record.userId === userId &&
        record.consumedAt === null
      ) {
        record.consumedAt = consumedAt;
        record.rotatedResponseSealed = null;
        count += 1;
      }
    }
    return count;
  }

  listRefreshTokens(): RefreshTokenRecord[] {
    return [...this.records];
  }
}
