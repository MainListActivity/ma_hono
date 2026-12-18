import { describe, expect, it, vi } from "vitest";
import {
  dispatchIdentitySchedule, IDENTITY_DAILY_CRON, WORKSPACE_RECEIPT_SWEEP_CRON,
} from "../../src/app/identity-schedule";

function tasks() {
  const seen: unknown[] = [];
  return {
    seen,
    emailDrill: vi.fn(async () => { seen.push("email-drill"); }),
    workspaceReceipts: vi.fn(async (time: number | null) => { seen.push(["receipts", time]); }),
    daily: vi.fn(async (beforeUserPurge: () => Promise<void>) => {
      seen.push("daily-start");
      await beforeUserPurge();
      seen.push("daily-end");
    }),
  };
}

describe("ma-auth single Cron slot", () => {
  const scheduledTime = Date.parse("2026-12-18T19:17:00.000Z");

  it("preserves the live legacy daily trigger in its original order", async () => {
    const hooks = tasks();
    await dispatchIdentitySchedule({ cron: IDENTITY_DAILY_CRON, scheduledTime }, hooks);
    expect(hooks.seen).toEqual(["daily-start", ["receipts", scheduledTime], "daily-end"]);
  });

  it("only the 19:17 UTC occurrence of the replacement runs daily work, once", async () => {
    const hooks = tasks();
    const fakeLate = vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-12-18T19:24:00Z"));
    try {
      await dispatchIdentitySchedule({ cron: WORKSPACE_RECEIPT_SWEEP_CRON, scheduledTime }, hooks);
      expect(hooks.seen).toEqual([["receipts", scheduledTime], "daily-start", "daily-end"]);
      expect(hooks.workspaceReceipts).toHaveBeenCalledTimes(1);
      expect(hooks.daily).toHaveBeenCalledTimes(1);
    } finally { fakeLate.mockRestore(); }
  });

  it("two successive five-minute occurrences do not touch the daily identity jobs", async () => {
    const hooks = tasks();
    for (const time of ["2026-12-18T19:22:00Z", "2026-12-18T19:27:00Z"]) {
      await dispatchIdentitySchedule({ cron: WORKSPACE_RECEIPT_SWEEP_CRON, scheduledTime: Date.parse(time) }, hooks);
    }
    expect(hooks.workspaceReceipts).toHaveBeenCalledTimes(2);
    expect(hooks.emailDrill).not.toHaveBeenCalled();
    expect(hooks.daily).not.toHaveBeenCalled();
  });

  it("replays all 288 UTC slots for one day: each sweeps once, only 19:17 runs daily jobs, none dispatch a drill", async () => {
    const hooks = tasks();
    const start = Date.parse("2026-12-18T00:02:00.000Z");
    for (let n = 0; n < 288; n++) {
      await dispatchIdentitySchedule({
        cron: WORKSPACE_RECEIPT_SWEEP_CRON, scheduledTime: start + n * 300_000,
      }, hooks);
    }
    expect(hooks.workspaceReceipts).toHaveBeenCalledTimes(288);
    expect(hooks.daily).toHaveBeenCalledTimes(1);
    expect(hooks.emailDrill).not.toHaveBeenCalled();
    const daily = hooks.seen.indexOf("daily-start");
    expect(hooks.seen.slice(daily - 1, daily + 3)).toEqual([
      ["receipts", scheduledTime], "daily-start", "daily-end", ["receipts", scheduledTime + 300_000],
    ]);
  });

  it("a known five-minute email drill is unaffected; unknown, missing and off-minute events do nothing", async () => {
    const hooks = tasks();
    await dispatchIdentitySchedule({ cron: "*/5 * * * *", scheduledTime }, hooks);
    await dispatchIdentitySchedule({ cron: "4 * * * *", scheduledTime }, hooks);
    await dispatchIdentitySchedule({ cron: WORKSPACE_RECEIPT_SWEEP_CRON }, hooks);
    await dispatchIdentitySchedule({ cron: WORKSPACE_RECEIPT_SWEEP_CRON, scheduledTime: scheduledTime + 60_000 }, hooks);
    await dispatchIdentitySchedule(null, hooks);
    expect(hooks.seen).toEqual(["email-drill"]);
  });
});
