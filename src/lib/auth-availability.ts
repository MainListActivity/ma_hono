/** Fixed-stage service diagnostics only. Never log grants, email, IP, D1 SQL or upstream messages. */
type AuthOperation = "password_login" | "magic_link_request" | "token_exchange" | "verification_resend" | "cimd_authorize";
type Stage = "limit_check" | "limit_record" | "prepare_verification" | "initialize_mail";
type Reason = "rate_limit_schema_missing" | "dependency_timeout" | "dependency_unavailable" | "configuration_unavailable";

const lastLog = new Map<string, number>();
export function warnAuthAvailability(operation: AuthOperation, stage: Stage, error?: unknown) {
  const message = error instanceof Error
    ? error.message + (error.cause instanceof Error ? " " + error.cause.message : "") : "";
  const reason: Reason = stage === "initialize_mail" ? "configuration_unavailable" : /no such table:\s*auth_rate_limit_attempt\b/i.test(message)
    ? "rate_limit_schema_missing" : /\b(?:timeout|timed out|deadline exceeded)\b/i.test(message)
      ? "dependency_timeout" : "dependency_unavailable";
  // Bound diagnostics per isolate even when the public route is spammed.
  const minute = Math.floor(Date.now() / 60_000);
  const key = operation + ":" + stage + ":" + reason;
  if (lastLog.get(key) === minute) return;
  lastLog.set(key, minute);
  console.warn("[idp-auth-availability]", { operation, stage, reason });
}

export async function checkAuthLimit(operation: AuthOperation, check: () => Promise<boolean>) {
  try {
    return await check() ? "allowed" : "limited";
  } catch (error) {
    warnAuthAvailability(operation, "limit_check", error);
    return "unavailable";
  }
}

export async function recordAuthLimit(operation: AuthOperation, record: () => Promise<void>) {
  try {
    await record();
    return true;
  } catch (error) {
    warnAuthAvailability(operation, "limit_record", error);
    return false;
  }
}
