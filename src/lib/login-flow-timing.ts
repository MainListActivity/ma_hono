import type { RequestTiming } from "./request-timing";

export const loginFlowTimingEvent = "auth_login_timing_v1";

type Route = "issuer_authorize" | "browser_authorize" | "challenge_info";

export function classifyLoginFlowTiming(method: string, path: string): Route | null {
  if (method !== "GET") return null;
  if (/^\/api\/(?:t\/[^/]+\/)?authorize$/u.test(path)) return "browser_authorize";
  if (/^\/(?:t\/[^/]+\/)?authorize$/u.test(path)) return "issuer_authorize";
  if (/^\/(?:api\/)?login\/(?:[^/]+\/)?challenge-info$/u.test(path)) return "challenge_info";
  return null;
}

// Do not emit the generic repository segments. The only emitted names are these
// fixed groups, and the only values are finite, rounded durations and counts.
const phaseNames = {
  platform_wait: ["cfg.platform"],
  platform_d1: ["cfg.platform-d1"],
  policy_wait: [
    "wait.tenant-meta.findById",
    "wait.tenant-meta.findBySlug",
    "wait.tenant-meta.findByCustomDomain",
    "wait.client-meta.findByClientId",
    "wait.client-policy-meta.findByClientId"
  ],
  policy_d1: [
    "r.tenantRepository.findById",
    "r.tenantRepository.findBySlug",
    "r.tenantRepository.findByCustomDomain",
    "r.clientRepository.findByClientId",
    "r.clientAuthMethodPolicyRepository.findByClientId"
  ],
  session_kv_read: ["io.session.kv.read"],
  session_kv_write: ["io.session.kv.write"],
  session_d1_read: ["io.session.d1.check", "r.userRepository.findUserById"],
  challenge_d1_read: ["r.authenticationLoginChallengeRepository.findByTokenHash"],
  challenge_d1_write: ["r.loginChallengeRepository.create"],
  other_d1_write: [
    "r.auditRepository.record",
    "r.authorizationCodeRepository.create",
    "r.consentChallengeRepository.create"
  ]
} as const;

type Phase = keyof typeof phaseNames;

const elapsedMs = (ms: number): number => Number.isFinite(ms) ? Math.round(Math.max(0, ms)) : 0;

function outcome(status: number | null) {
  if (status === null) return "exception";
  if (status === 429) return "throttled";
  if (status >= 500) return "server_error";
  if (status >= 400) return "rejected";
  if (status >= 300) return "redirect";
  if (status >= 200) return "ok";
  return "other";
}

type Base = { event: typeof loginFlowTimingEvent; route: Route; first_fetch: boolean };
type Metrics = Record<Phase, { ms: number; calls: number }>;
type Entry = Base & (
  { phase: "received" } |
  { phase: "finished"; result: ReturnType<typeof outcome>; handler_ms: number; stages: Metrics }
);

export async function observeLoginFlow(
  route: Route,
  firstFetch: boolean,
  timing: RequestTiming,
  respond: () => Promise<Response>,
  {
    now = () => performance.now(),
    emit = (entry: Entry) => console.info(entry)
  }: { now?: () => number; emit?: (entry: Entry) => void } = {}
): Promise<Response> {
  const started = now();
  const base: Base = { event: loginFlowTimingEvent, route, first_fetch: firstFetch };
  const log = (entry: Entry) => {
    try {
      emit(entry);
    } catch {
      // An observability sink is never in charge of authentication.
    }
  };
  log({ ...base, phase: "received" });
  let status: number | null = null;
  try {
    const response = await respond();
    status = response.status;
    return response;
  } finally {
    // Auth output/Location and any thrown error are deliberately not read here.
    const handlerMs = elapsedMs(now() - started);
    const stages = Object.fromEntries(
      Object.entries(phaseNames).map(([phase, names]) => {
        const measured = timing.totalFor(names);
        return [phase, { ms: elapsedMs(measured.ms), calls: measured.calls }];
      })
    ) as Metrics;
    log({ ...base, phase: "finished", result: outcome(status), handler_ms: handlerMs, stages });
  }
}
