import type { BrowserSession } from "./types";

export class BrowserSessionUnavailable extends Error {
  constructor() { super("Browser session state could not be confirmed"); }
}

export interface BrowserSessionRepository {
  endCurrent(tokenHash: string, tenantId: string, mode: "replace" | "logout"): Promise<"ended" | "alreadyEnded" | "foreign">;
  create(session: BrowserSession): Promise<void>;
  findByTokenHash(tokenHash: string): Promise<BrowserSession | null>;
}
