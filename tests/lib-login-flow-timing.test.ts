import { describe, expect, it, vi } from "vitest";
import { classifyLoginFlowTiming, loginFlowTimingEvent, observeLoginFlow } from "../src/lib/login-flow-timing";
import { RequestTiming } from "../src/lib/request-timing";

describe("private login phase logging", () => {
  it.each([
    ["GET", "/t/fixture/authorize", "issuer_authorize"],
    ["GET", "/authorize", "issuer_authorize"],
    ["GET", "/api/t/fixture/authorize", "browser_authorize"],
    ["GET", "/api/authorize", "browser_authorize"],
    ["GET", "/api/login/fixture/challenge-info", "challenge_info"],
    ["GET", "/login/challenge-info", "challenge_info"],
    ["GET", "/t/fixture/token", null],
    ["GET", "/api/login/fixture/password", null],
    ["POST", "/api/t/fixture/authorize", null],
    ["OPTIONS", "/api/login/fixture/challenge-info", null],
    ["GET", "/api/login/fixture/challenge-info/more", null]
  ] as const)("maps %s %s to a bounded route enum", (method, path, expected) => {
    expect(classifyLoginFlowTiming(method, path)).toBe(expected);
  });

  it("separately measures cached/coalesced policy wait, D1, and KV with no raw names or values", async () => {
    const secret = "private-subject@fixture.example";
    const timing = new RequestTiming();
    timing.record("cfg.platform", 120.4);
    timing.record("cfg.platform-d1", 118.4);
    timing.record("wait.client-meta.findByClientId", 10);
    timing.record("wait.client-meta.findByClientId", 7);
    timing.record("r.clientRepository.findByClientId", 9.6);
    timing.record("io.session.kv.read", 18);
    timing.record("r.authenticationLoginChallengeRepository.findByTokenHash", 54.6);
    timing.record("arbitrary:" + secret, 1111);
    const response = new Response(secret, {
      status: 302,
      headers: {
        "Cache-Control": "no-store",
        "Set-Cookie": "fixture_session=" + secret,
        Location: "https://fixture.example/?token=" + secret
      }
    });
    const emit = vi.fn();
    const now = vi.fn().mockReturnValueOnce(5).mockReturnValueOnce(250.6);
    expect(await observeLoginFlow("browser_authorize", true, timing, async () => response, { now, emit })).toBe(response);
    expect(response.headers.get("server-timing")).toBeNull();
    expect(emit.mock.calls.map(args => args[0])).toEqual([
      { event: loginFlowTimingEvent, route: "browser_authorize", first_fetch: true, phase: "received" },
      {
        event: loginFlowTimingEvent, route: "browser_authorize", first_fetch: true, phase: "finished",
        result: "redirect", handler_ms: 246,
        stages: {
          platform_wait: { ms: 120, calls: 1 },
          platform_d1: { ms: 118, calls: 1 },
          policy_wait: { ms: 17, calls: 2 },
          policy_d1: { ms: 10, calls: 1 },
          session_kv_read: { ms: 18, calls: 1 },
          session_kv_write: { ms: 0, calls: 0 },
          session_d1_read: { ms: 0, calls: 0 },
          challenge_d1_read: { ms: 55, calls: 1 },
          challenge_d1_write: { ms: 0, calls: 0 },
          other_d1_write: { ms: 0, calls: 0 }
        }
      }
    ]);
    expect(JSON.stringify(emit.mock.calls)).not.toContain(secret);
  });

  it.each([[200, "ok"], [400, "rejected"], [429, "throttled"], [503, "server_error"]] as const)(
    "passes status %s through unchanged and records only its category",
    async (status, result) => {
      const emit = vi.fn();
      const response = new Response(null, { status, headers: { "Cache-Control": "no-store" } });
      expect(await observeLoginFlow("challenge_info", false, new RequestTiming(), async () => response, { emit })).toBe(response);
      expect(emit).toHaveBeenLastCalledWith(expect.objectContaining({ first_fetch: false, phase: "finished", result }));
    }
  );

  it("never swallows or records a raw failure, even if the logging sink throws", async () => {
    const error = new Error("synthetic storage error with private fixture value");
    const emit = vi.fn(() => { throw new Error("sink unavailable"); });
    await expect(observeLoginFlow("browser_authorize", false, new RequestTiming(), async () => {
      throw error;
    }, { emit })).rejects.toBe(error);
    expect(emit).toHaveBeenCalledTimes(2);
    expect(emit).toHaveBeenLastCalledWith(expect.objectContaining({ result: "exception", phase: "finished" }));
    expect(JSON.stringify(emit.mock.calls)).not.toContain(error.message);
  });
});
