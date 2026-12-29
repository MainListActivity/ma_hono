import { drainMailAlerts, readMailAlertConfig } from "../domain/transactional-email/company-alert";
import { createTransactionalMailTransport } from "../domain/transactional-email/transport";
import type { TransactionalEmailOptions } from "./transactional-email";

function parseLiveMailTenants(raw: unknown): ReadonlySet<string> | undefined {
  // Only an absent binding defaults to ck. Empty or malformed lists fail closed.
  if (raw !== undefined && typeof raw !== "string") return;
  const tenants = new Set<string>();
  for (const entry of (raw ?? "ck").split(",")) {
    const slug = entry.trim();
    if (!/^[a-z0-9][a-z0-9-]*$/u.test(slug)) return;
    tenants.add(slug);
  }
  return tenants;
}

function verifyOnlyTenants(raw: unknown): ReadonlySet<string> | undefined {
  return parseLiveMailTenants(raw)?.has("ck") ? new Set(["ck"]) : undefined;
}

/** Only the explicitly enabled tenant can see a setup failure. This never authorizes a send. */
export function unavailableMailSetupTenants(env: Record<string, unknown>): ReadonlySet<string> | undefined {
  if (env.EMAIL_MODE === "qa") return new Set(["ck"]);
  if (env.EMAIL_MODE === "live") return parseLiveMailTenants(env.EMAIL_LIVE_TENANTS);
  if (env.EMAIL_MODE === "verify_only") return verifyOnlyTenants(env.EMAIL_LIVE_TENANTS);
  return undefined;
}

// Resolve on every request. Neither an API key nor the QA rollout may turn on
// global passwordless registration. A missing/invalid policy has no mail routes.
export function resolveMailOptions(
  env: Record<string, unknown>, db: D1Database, rootDomain: string, ctx?: ExecutionContext,
  fetcher: typeof fetch = fetch, now: () => number = Date.now
): TransactionalEmailOptions | undefined {
  const invitePilot = env.EMAIL_MODE === "invite_qa";
  const mode = invitePilot ? "invite_only" : env.EMAIL_MODE;
  if (mode === "off" && typeof env.EMAIL_LIVE_STOPPED_AT === "string") {
    // Explicit, bounded shutdown only. No rate-limit, enrollment or send capability.
    const stop = Date.parse(env.EMAIL_LIVE_STOPPED_AT);
    const elapsed = now() - stop;
    if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/u.test(env.EMAIL_LIVE_STOPPED_AT)
      && elapsed >= 0 && elapsed < 30 * 60_000) return { mode, db };
  }
  if (mode !== "qa" && mode !== "invite_only" && mode !== "live" && mode !== "verify_only") return;
  const tenants = mode === "verify_only" ? verifyOnlyTenants(env.EMAIL_LIVE_TENANTS)
    : mode === "live" || mode === "invite_only" ? parseLiveMailTenants(env.EMAIL_LIVE_TENANTS) : new Set<string>();
  if (!tenants) return;
  if (env.EMAIL_WEBHOOK_ENABLED !== undefined && typeof env.EMAIL_WEBHOOK_ENABLED !== "string") return;
  const alerts = readMailAlertConfig(env);
  if (!alerts) return;

  let pilot: { email: string; userId: string; proofKey: string; verifyPrefix: string } | undefined;
  const qaOnly = env.EMAIL_VERIFY_ONLY_QA_ONLY;
  if (mode === "verify_only" && qaOnly !== undefined && qaOnly !== "false" && qaOnly !== "true") return;
  if (mode === "qa" || (mode === "verify_only" && qaOnly === "true")) {
    const { EMAIL_QA_RECIPIENT: email, EMAIL_QA_USER_ID: userId, EMAIL_QA_PROOF_KEY: proofKey } = env;
    const exactD63 = email === `d63-verify@qa.${rootDomain}`;
    const testKit = mode === "verify_only" && typeof email === "string"
      && email.split("@").length === 2 && email.split("@")[1] === `qa.${rootDomain}`
      && /^qa-[a-z0-9-]{1,40}$/u.test(email.split("@")[0]!);
    if (typeof email !== "string" || (!exactD63 && !testKit)
      || typeof userId !== "string" || !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/u.test(userId)
      || typeof proofKey !== "string" || !/^[0-9a-f]{64}$/u.test(proofKey)) return;
    pilot = { email, userId, proofKey, verifyPrefix: `https://auth.${rootDomain}/api/t/ck/email/action/verify#token=` };
  }
  const str = (key: string) => typeof env[key] === "string" ? env[key] as string : undefined;
  let inviteProof;
  if (invitePilot) {
    const email = env.EMAIL_QA_RECIPIENT, proofKey = env.EMAIL_QA_PROOF_KEY;
    if (tenants.size !== 1 || !tenants.has("ck") || typeof email !== "string" ||
        !/^(?:d63-verify|qa-[a-z0-9-]{1,40})$/.test(email.split("@")[0]!) ||
        email !== email.split("@")[0] + "@qa." + rootDomain ||
        typeof proofKey !== "string" || !/^[0-9a-f]{64}$/.test(proofKey)) return;
    inviteProof = { email, proofKey, origin: "https://auth." + rootDomain };
  }
  const sender = createTransactionalMailTransport({
    inviteProof,
    EMAIL_WEBHOOK_ENABLED: str("EMAIL_WEBHOOK_ENABLED"),
    EMAIL_SUPPRESSION_KEY: str("EMAIL_SUPPRESSION_KEY"),
    RESEND_WEBHOOK_SECRET: str("RESEND_WEBHOOK_SECRET"),
    DB: db, RESEND_API_KEY: str("RESEND_API_KEY"),
    EMAIL_FROM_DOMAIN: str("EMAIL_FROM_DOMAIN"), EMAIL_FROM: str("EMAIL_FROM"), pilot
  }, fetcher, now);
  if (!sender) return;

  const transport: typeof sender = {
    ...sender,
    async send(mail) {
      const result = await sender.send(mail);
      // The existing cron also drains pending alerts after traffic stops.
      ctx?.waitUntil?.(drainMailAlerts(db, alerts, fetcher));
      return result;
    }
  };
  const recipient = pilot && { email: pilot.email, userId: pilot.userId };
  if (mode === "invite_only") return { mode, db, transport, tenants, privateRecipient: inviteProof?.email };
  if (mode === "verify_only") return { mode, db, transport, tenants, recipient };
  return recipient ? { mode: "qa", db, transport, recipient } : { mode: "live", db, transport, tenants };
}
