/**
 * 请求级分段计时：测量用，不改变任何行为。
 * 既可记录内部日志的分段，也保留原先仅在排障开关开启时使用的 Server-Timing。
 */

const MAX_SEGMENTS = 60;
type Visibility = "detail" | "private";

export class RequestTiming {
  private readonly segments: { name: string; dur: number; visibility: Visibility }[] = [];

  record(name: string, dur: number, visibility: Visibility = "detail"): void {
    if (this.segments.length < MAX_SEGMENTS) {
      this.segments.push({ name, dur, visibility });
    }
  }

  async measure<T>(name: string, fn: () => Promise<T> | T, visibility: Visibility = "detail"): Promise<T> {
    const start = performance.now();
    try {
      return await fn();
    } finally {
      this.record(name, performance.now() - start, visibility);
    }
  }

  totalFor(names: readonly string[]): { ms: number; calls: number } {
    let ms = 0, calls = 0;
    for (const segment of this.segments) {
      if (names.includes(segment.name)) {
        ms += segment.dur;
        calls++;
      }
    }
    return { ms, calls };
  }

  headerValue(): string {
    return this.segments.filter((s) => s.visibility === "detail").map((s) => `${s.name};dur=${s.dur.toFixed(1)}`).join(", ");
  }
}

/**
 * 把对象上所有函数属性包成计时版本（方法名即分段名）。
 * 非函数属性原样透传；同步方法与异步方法都能正确计时。
 */
export const wrapWithTiming = <T extends object>(
  target: T,
  prefix: string,
  timing: RequestTiming,
  visibility: Visibility = "detail"
): T =>
  new Proxy(target, {
    get(obj, prop, receiver) {
      const value = Reflect.get(obj, prop, receiver) as unknown;
      if (typeof value !== "function" || typeof prop !== "string") {
        return value;
      }
      const name = `${prefix}.${prop}`;
      return function timedMethod(this: unknown, ...args: unknown[]) {
        const start = performance.now();
        const finish = () => timing.record(name, performance.now() - start, visibility);
        try {
          const result = (value as (...a: unknown[]) => unknown).apply(obj, args);
          if (result instanceof Promise) {
            return result.finally(finish);
          }
          finish();
          return result;
        } catch (error) {
          finish();
          throw error;
        }
      };
    }
  });
