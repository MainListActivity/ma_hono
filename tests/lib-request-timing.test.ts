import { describe, expect, it } from "vitest";
import { RequestTiming, wrapWithTiming } from "../src/lib/request-timing";

describe("RequestTiming", () => {
  it("measure 记录分段耗时并生成 Server-Timing 头", async () => {
    const timing = new RequestTiming();
    const result = await timing.measure("seg.one", async () => {
      await new Promise((resolve) => setTimeout(resolve, 5));
      return 42;
    });

    expect(result).toBe(42);
    const header = timing.headerValue();
    expect(header).toMatch(/^seg\.one;dur=\d+(\.\d)?$/);
    const dur = Number(header.match(/dur=([\d.]+)/)?.[1]);
    expect(dur).toBeGreaterThan(0);
  });

  it("measure 在抛错时仍记录分段", async () => {
    const timing = new RequestTiming();
    await expect(
      timing.measure("seg.fail", async () => {
        throw new Error("boom");
      })
    ).rejects.toThrow("boom");
    expect(timing.headerValue()).toContain("seg.fail;dur=");
  });

  it("不把私有计时写进旧 Server-Timing 调试头", async () => {
    const timing = new RequestTiming();
    timing.record("public", 30);
    timing.record("private.raw", 40, "private");
    await timing.measure("private.measure", () => 3, "private");
    const repo = wrapWithTiming({ async run() { return true; } }, "private.repo", timing, "private");
    await repo.run();
    expect(timing.headerValue()).toBe("public;dur=30.0");
    expect(timing.totalFor(["private.raw", "private.measure", "private.repo.run"])).toEqual(
      { ms: expect.any(Number), calls: 3 }
    );
  });

  it("空计时返回空头", () => {
    expect(new RequestTiming().headerValue()).toBe("");
  });
});

describe("wrapWithTiming", () => {
  it("包装异步方法并记录计时", async () => {
    const timing = new RequestTiming();
    const repo = wrapWithTiming(
      {
        async findById(id: string) {
          return { id };
        },
        syncValue: 7
      },
      "r.test",
      timing
    );

    const row = await repo.findById("abc");
    expect(row).toEqual({ id: "abc" });
    expect(repo.syncValue).toBe(7);
    expect(timing.headerValue()).toContain("r.test.findById;dur=");
  });

  it("同步方法与抛错也计时", async () => {
    const timing = new RequestTiming();
    const repo = wrapWithTiming(
      {
        compute() {
          return 1;
        },
        async fail() {
          throw new Error("nope");
        }
      },
      "r.t",
      timing
    );

    expect(repo.compute()).toBe(1);
    await expect(repo.fail()).rejects.toThrow("nope");
    const header = timing.headerValue();
    expect(header).toContain("r.t.compute;dur=");
    expect(header).toContain("r.t.fail;dur=");
  });
});
