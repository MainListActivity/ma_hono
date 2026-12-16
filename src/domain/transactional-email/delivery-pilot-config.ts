// Auth worker only. The link is not accepted by any account email action.
export const deliveryPilotUrl = new URL("https://auth.maplayer.top/api/d63-delivery-pilot#purpose=verification-delivery");
export const deliveryPilotCron = "*/2 * * * *";
export const deliveryPilotWindowMs = 10 * 60_000;
const providers = ["qq", "outlook", "gmail"] as const;
type Provider = (typeof providers)[number];

export function readDeliveryPilot(env: Record<string, unknown>, now: number) {
  // Proceed only after the independent, limited K rollout has been turned off.
  if (env.EMAIL_MODE !== "off" || env.EMAIL_LIVE_STOPPED_AT !== undefined) return;
  const raw = env.EMAIL_DELIVERY_PILOT;
  if (typeof raw !== "string" || raw.length > 1024) return;
  let cfg: unknown;
  try { cfg = JSON.parse(raw); } catch { return; }
  if (typeof cfg !== "object" || cfg === null || Array.isArray(cfg)) return;
  const { mode, start, nonce, recipients } = cfg as Record<string, unknown>;
  if (Object.keys(cfg).length !== 4 || mode !== "send-three"
    || typeof start !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(start)
    || typeof nonce !== "string" || !/^[a-f0-9]{32}$/u.test(nonce)
    || !Array.isArray(recipients) || recipients.length !== providers.length) return;
  const startMs = Date.parse(start), endMs = startMs + deliveryPilotWindowMs;
  if (!Number.isFinite(startMs) || !(startMs <= now && now < endMs)
    || new Date(startMs).toISOString() !== start.slice(0, -1) + ".000Z"
    || new Date(endMs - 1).toISOString().slice(0, 10) !== start.slice(0, 10)) return;
  const addresses: { provider: Provider; email: string }[] = [];
  for (const [index, provider] of providers.entries()) {
    const email: unknown = recipients[index];
    if (typeof email !== "string") return;
    const [local, domain, extra] = email.split("@");
    if (!local || !/^[a-z0-9][a-z0-9._-]{0,63}$/u.test(local) || local.includes("..")
      || local.endsWith(".") || domain !== provider + ".com" || extra !== undefined) return;
    addresses.push({ provider, email });
  }
  return { start, endMs, day: start.slice(0, 10), nonce, addresses };
}
