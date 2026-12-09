import { describe, expect, it, vi } from "vitest";
import {
  cachedMetadataRead,
  invalidateCacheNamespace,
  wrapWithMetadataCache
} from "../src/lib/metadata-cache";

describe("cachedMetadataRead", () => {
  it("命中时不重复加载", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    const loader = vi.fn(async () => ({ v: 1 }));
    const a = await cachedMetadataRead(ns, "k", loader);
    const b = await cachedMetadataRead(ns, "k", loader);
    expect(a).toEqual({ v: 1 });
    expect(b).toEqual({ v: 1 });
    expect(loader).toHaveBeenCalledTimes(1);
  });

  it("失败不缓存，下次重新加载", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    let calls = 0;
    const loader = vi.fn(async () => {
      calls += 1;
      if (calls === 1) throw new Error("boom");
      return "ok";
    });
    await expect(cachedMetadataRead(ns, "k", loader)).rejects.toThrow("boom");
    await expect(cachedMetadataRead(ns, "k", loader)).resolves.toBe("ok");
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it("命名空间失效后立即重新加载", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    const loader = vi.fn(async () => crypto.randomUUID());
    const first = await cachedMetadataRead(ns, "k", loader);
    invalidateCacheNamespace(ns);
    const second = await cachedMetadataRead(ns, "k", loader);
    expect(first).not.toBe(second);
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it("并发冷请求共享同一 Promise（去重）", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    let resolveIt: (v: string) => void = () => undefined;
    const loader = vi.fn(
      () =>
        new Promise<string>((resolve) => {
          resolveIt = resolve;
        })
    );
    const p1 = cachedMetadataRead(ns, "k", loader);
    const p2 = cachedMetadataRead(ns, "k", loader);
    resolveIt("shared");
    expect(await p1).toBe("shared");
    expect(await p2).toBe("shared");
    expect(loader).toHaveBeenCalledTimes(1);
  });
});

describe("wrapWithMetadataCache", () => {
  it("读方法缓存，写方法成功后失效", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    let readCount = 0;
    const repo = wrapWithMetadataCache(
      {
        async findBySlug(slug: string) {
          readCount += 1;
          return { slug, n: readCount };
        },
        async update() {
          return undefined;
        }
      },
      ns,
      ["findBySlug"]
    );

    const first = await repo.findBySlug("acme");
    const second = await repo.findBySlug("acme");
    expect(first).toEqual(second);
    expect(readCount).toBe(1);

    await repo.update();
    const third = await repo.findBySlug("acme");
    expect(readCount).toBe(2);
    expect(third.n).toBe(2);
  });

  it("不同参数各自缓存", async () => {
    const ns = `test-${crypto.randomUUID()}`;
    const repo = wrapWithMetadataCache(
      {
        async find(id: string) {
          return { id };
        },
        async write() {
          return undefined;
        }
      },
      ns,
      ["find"]
    );

    const a = await repo.find("a");
    const b = await repo.find("b");
    expect(a).not.toEqual(b);
  });
});
