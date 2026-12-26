import type { BrowserSession } from "./types";

export interface BrowserSessionRepository {
  deleteByTokenHash(tokenHash: string): Promise<void>;
  create(session: BrowserSession): Promise<void>;
  findByTokenHash(tokenHash: string): Promise<BrowserSession | null>;
}
