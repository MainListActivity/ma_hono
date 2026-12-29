import type { BrowserSession } from "../authentication/types";
import type { User } from "../users/types";
import type { CloudAgentRepository } from "./repository";

/**
 * Session provenance: production cloud-agent session rows are registered only
 * after consuming an owner-issued single-use login link. Match the enrolled
 * identity and current active row, never the untrusted OAuth client claims.
 * When resolving a real browser cookie, also bind the exact authenticated
 * cookie digest and the browser session's creation/expiry to that row.
 */
export async function activeCloudAgentEnrollment({
  repository, user, tenantId, userId, sessionId, now,
  browser, cookieDigest
}: {
  repository: CloudAgentRepository;
  user: User | null;
  tenantId: string;
  userId: string;
  sessionId: string;
  now: Date;
  browser?: BrowserSession;
  cookieDigest?: string;
}): Promise<boolean> {
  const activeAt = (value: string) => {
    const expires = Date.parse(value);
    return Number.isFinite(expires) && expires > now.getTime();
  };
  if (!sessionId || user === null || user.kind !== "agent" || user.status !== "active" ||
      user.id !== userId || user.tenantId !== tenantId ||
      (user.expiresAt != null && !activeAt(user.expiresAt))) return false;
  if (browser !== undefined && (cookieDigest === undefined || browser.id !== sessionId ||
      browser.tenantId !== tenantId || browser.userId !== userId ||
      browser.tokenHash !== cookieDigest || !activeAt(browser.expiresAt))) return false;
  try {
    const [binding, session] = await Promise.all([
      repository.findBindingByUserId(tenantId, userId),
      repository.findSession(tenantId, sessionId)
    ]);
    return binding !== null && binding.tenantId === tenantId && binding.userId === userId &&
      session !== null && session.id === sessionId && session.tenantId === tenantId &&
      session.userId === userId && session.revokedAt === null && activeAt(session.expiresAt) &&
      (browser === undefined || (session.sessionTokenHash === cookieDigest &&
        session.createdAt === browser.createdAt && session.expiresAt === browser.expiresAt));
  } catch {
    // Read failure cannot establish owner enrollment or a current session.
    return false;
  }
}
