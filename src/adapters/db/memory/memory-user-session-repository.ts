import { BrowserSessionUnavailable, type BrowserSessionRepository } from "../../../domain/authentication/repository";
import type { BrowserSession } from "../../../domain/authentication/types";

export class MemoryUserSessionRepository implements BrowserSessionRepository {
  private readonly sessions: BrowserSession[];
  private readonly ended = new Map<string, string>();

  constructor(initialSessions: BrowserSession[] = []) {
    this.sessions = [...initialSessions];
  }

  async endCurrent(tokenHash: string, tenantId: string, mode: "replace" | "logout"): Promise<"ended" | "alreadyEnded" | "foreign"> {
    const priorTenant = this.ended.get(tokenHash);
    if (priorTenant !== undefined) {
      if (priorTenant !== tenantId) return "foreign";
      return mode === "replace" ? "alreadyEnded" : "ended";
    }
    const index = this.sessions.findIndex(session => session.tokenHash === tokenHash);
    if (index < 0) throw new BrowserSessionUnavailable();
    if (this.sessions[index].tenantId !== tenantId) return "foreign";
    this.ended.set(tokenHash, tenantId);
    this.sessions.splice(index, 1);
    return "ended";
  }

  async create(session: BrowserSession): Promise<void> {
    this.sessions.push(session);
  }

  async findByTokenHash(tokenHash: string): Promise<BrowserSession | null> {
    return this.sessions.find((session) => session.tokenHash === tokenHash) ?? null;
  }

  listSessions(): BrowserSession[] {
    return [...this.sessions];
  }
}
