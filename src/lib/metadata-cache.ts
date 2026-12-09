/**
 * 公开非用户元数据的 isolate 级内存缓存（护栏：仅租户/客户端/平台配置等公开元数据；
 * 绝不缓存用户、会话、授权码相关数据）。
 *
 * 语义：
 * - 短 TTL（30s）兜底跨 isolate 一致性；
 * - isolate 内写操作立即失效（由 caching-proxy 在任何写方法成功后清空命名空间）；
 * - 缓存 Promise 而非值：并发冷请求去重，且拒绝缓存失败（reject 时自清）。
 */

const TTL_MS = 30_000;

interface CacheEntry {
  expiresAt: number;
  value: Promise<unknown>;
}

const DEFAULT_SCOPE = { scope: "default" } as const;

// 按 scope（通常为 D1 绑定对象）隔离缓存：生产一个 worker 一个绑定；
// 测试为每个 mock env 创建新绑定对象，天然隔离、互不污染。
const scopedNamespaces = new WeakMap<object, Map<string, Map<string, CacheEntry>>>();

const namespacesFor = (scope: object) => {
  let namespaces = scopedNamespaces.get(scope);
  if (namespaces === undefined) {
    namespaces = new Map();
    scopedNamespaces.set(scope, namespaces);
  }
  return namespaces;
};

const storeFor = (ns: string, scope: object) => {
  const namespaces = namespacesFor(scope);
  let store = namespaces.get(ns);
  if (store === undefined) {
    store = new Map();
    namespaces.set(ns, store);
  }
  return store;
};

export const invalidateCacheNamespace = (ns: string, scope: object = DEFAULT_SCOPE): void => {
  namespacesFor(scope).get(ns)?.clear();
};

export const cachedMetadataRead = <T>(
  ns: string,
  key: string,
  loader: () => Promise<T>,
  scope: object = DEFAULT_SCOPE
): Promise<T> => {
  const store = storeFor(ns, scope);
  const now = Date.now();
  const hit = store.get(key);

  if (hit !== undefined && hit.expiresAt > now) {
    return hit.value as Promise<T>;
  }

  // 缓存与返回同一个 guard 化 Promise：失败时自清（仅当没被更新的条目替换），
  // 且不存在无人 await 的派生 rejection。
  const guarded = loader().catch((error: unknown) => {
    if (store.get(key)?.value === guarded) {
      store.delete(key);
    }
    throw error;
  }) as Promise<T>;
  store.set(key, { expiresAt: now + TTL_MS, value: guarded });
  return guarded;
};

/**
 * 把仓储对象包成缓存代理：
 * - readMethods 列出的只读方法按 `方法名:JSON(args)` 缓存；
 * - 其余任何方法（写操作）成功后清空整个命名空间——保守失效，宁可多清不可错留。
 */
export const wrapWithMetadataCache = <T extends object>(
  target: T,
  ns: string,
  readMethods: readonly string[],
  scope: object = DEFAULT_SCOPE
): T =>
  new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver) as unknown;
      if (typeof value !== "function" || typeof prop !== "string") {
        return value;
      }
      const isRead = readMethods.includes(prop);
      return function cachedMethod(this: unknown, ...args: unknown[]) {
        const invoke = () => (value as (...a: unknown[]) => unknown).apply(obj, args) as Promise<unknown>;
        if (isRead) {
          return cachedMetadataRead(ns, `${prop}:${JSON.stringify(args)}`, invoke, scope);
        }
        return invoke().then((result) => {
          invalidateCacheNamespace(ns, scope);
          return result;
        });
      };
    }
  });
