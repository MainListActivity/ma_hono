import { describe, expect, it, vi } from "vitest";
import worker from "../../src/index";
import { createW5ReadinessObserver } from "../../src/app/workspace-receipt-readiness-log";

const url = "https://o.maplayer.top/t/ck/scope-receipt/status";
const marker = "private-fixture-marker-not-for-logs";
const event = "workspace_scope_receipt_readiness_v1";

describe("observing only the prepared W5 status handler privately", () => {
  it("samples at most two coherent traces per isolate window, and only for the exact route", () => {
    let clock = 50_000;
    const sink = vi.fn((_line: string) => {});
    const begin = createW5ReadinessObserver(sink, () => clock);
    const request = new Request(`${url}?unused=${marker}`, { headers: { Authorization: `Bearer ${marker}` } });
    expect(begin(request, "off")).toBeUndefined();
    expect(begin(request, "enabled")).toBeUndefined();
    expect(begin(new Request(url, { method: "POST" }), "prepared")).toBeUndefined();
    expect(begin(new Request(url.replace("o.maplayer.top", "another.example.test")), "prepared")).toBeUndefined();
    expect(begin(new Request(url.replace("/status", "")), "prepared")).toBeUndefined();
    expect(sink).not.toHaveBeenCalled();

    const a = begin(request, "prepared")!;
    a.dispatched();
    a.dispatched();
    a.finish("probe_upstream_error");
    a.finish("worker_returned_without_result");
    const b = begin(request, "prepared")!;
    b.finish("probe_upstream_error", "cached");
    expect(begin(request, "prepared")).toBeUndefined();
    expect(sink.mock.calls.map(([line]) => JSON.parse(line))).toEqual([
      { event, stage: "received", category: "worker_entered", probe: "not_dispatched" },
      { event, stage: "dispatch", category: "transport_invoked", probe: "fresh" },
      { event, stage: "result", category: "probe_upstream_error", probe: "fresh" },
      { event, stage: "received", category: "worker_entered", probe: "not_dispatched" },
      { event, stage: "result", category: "probe_upstream_error", probe: "cached" },
    ]);
    expect(JSON.stringify(sink.mock.calls)).not.toContain(marker);
    clock += 15_000;
    expect(begin(request, "prepared")).toBeDefined();
  });

  it("does not expose or suppress an existing pre-handler error", async () => {
    const sink = vi.spyOn(console, "info").mockImplementation(() => {});
    try {
      const input = new Request(url);
      // No production dependencies: a boot read failure comes from this fixture.
      const env = { WORKSPACE_SCOPE_RECEIPT_MODE: "prepared", WORKSPACE_SCOPE_RECEIPT_KEK: marker };
      await expect(worker.fetch(input, env, {} as ExecutionContext)).rejects.toThrow();
      expect(sink.mock.calls).toHaveLength(2);
      expect(sink.mock.calls.map(([line]) => JSON.parse(String(line)))).toEqual([
        { event, stage: "received", category: "worker_entered", probe: "not_dispatched" },
        { event, stage: "result", category: "worker_failed_before_result", probe: "not_dispatched" },
      ]);
      expect(JSON.stringify(sink.mock.calls)).not.toContain(marker);
    } finally { sink.mockRestore(); }
  });

  it("cannot change the request when the log sink is unavailable", () => {
    const begin = createW5ReadinessObserver(() => { throw new Error(marker); });
    expect(() => begin(new Request(url), "prepared")!.finish("tenant_unresolved")).not.toThrow();
  });
});
