/**
 * 请求级分段计时：测量用，不改变任何行为。
 * 以 Server-Timing 响应头暴露各分段耗时（仅时间值，不含任何数据）。
 */

const MAX_SEGMENTS = 60;

export class RequestTiming {
  private readonly segments: { name: string; dur: number }[] = [];

  record(name: string, dur: number): void {
    if (this.segments.length < MAX_SEGMENTS) {
      this.segments.push({ name, dur });
    }
  }

  async measure<T>(name: string, fn: () => Promise<T> | T): Promise<T> {
    const start = performance.now();
    try {
      return await fn();
    } finally {
      this.record(name, performance.now() - start);
    }
  }

  headerValue(): string {
    return this.segments.map((s) => `${s.name};dur=${s.dur.toFixed(1)}`).join(", ");
  }
}

/**
 * 把对象上所有函数属性包成计时版本（方法名即分段名）。
 * 非函数属性原样透传；同步方法与异步方法都能正确计时。
 */
export const wrapWithTiming = <T extends object>(
  target: T,
  prefix: string,
  timing: RequestTiming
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
        const finish = () => timing.record(name, performance.now() - start);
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
