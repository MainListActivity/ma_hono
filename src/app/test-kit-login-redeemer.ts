export type TestKitLoginRedeemer = (
  proof: Readonly<{ token: string; loginChallenge: string }>
) => Promise<{ subject: string; expiresAt: string } | null>;

/**
 * Fixed first-party CK authority through a dedicated private HTTP service binding. No
 * W5 credentials or administrative scopes; the paired one-use bearer proof
 * is all this narrowly scoped endpoint accepts. Never retry an unknown result.
 */
export function createTestKitLoginRedeemer(
  rootDomain: string,
  send: (request: Request) => Promise<Response>,
): TestKitLoginRedeemer {
  return async ({ token, loginChallenge }) => {
    const target = new URL("/api/test-kit/login/redeem", "https://l." + rootDomain);
    try {
      const result = await send(new Request(target, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
        body: JSON.stringify({ token, login_challenge: loginChallenge }),
        signal: AbortSignal.timeout(2500),
        redirect: "error",
        cache: "no-store"
      }));
      if (!result.ok) return null;
      const answer = await result.json() as { subject?: unknown; expires_at?: unknown } | null;
      if (typeof answer?.subject !== "string" || !/^[0-9a-f-]{36}$/.test(answer.subject)
        || typeof answer.expires_at !== "string") return null;
      const expiration = Date.parse(answer.expires_at);
      if (!Number.isFinite(expiration) || expiration <= Date.now() || expiration > Date.now() + 5 * 60_000) return null;
      return { subject: answer.subject, expiresAt: answer.expires_at };
    } catch {
      return null;
    }
  };
}
