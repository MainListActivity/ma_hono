// 入站请求分钟级聚合：只存 Hono 路由模板、方法、状态档，不存 query/body/用户/租户值/IP。
// 用于拆分 ma-auth Worker 空闲基线（discovery/JWKS/introspect/token/scope 等）；
// 写入与流量解耦，每 isolate 每 minute×route×method 至多一行 upsert。
export interface RequestMetricSample {
  route: string;
  method: string;
  status: number;
}

export interface RequestMetricsRecorder {
  record(sample: RequestMetricSample, executionContext?: { waitUntil(promise: Promise<unknown>): void }): void;
}

interface MinuteAgg {
  minuteTs: number;
  route: string;
  method: string;
  count: number;
  err4xx: number;
  err5xx: number;
}

const METRIC_BUFFER_FLUSH_KEYS = 40;

function statusClass(status: number): "err4xx" | "err5xx" | null {
  if (status >= 400 && status < 500) return "err4xx";
  if (status >= 500 && status < 600) return "err5xx";
  return null;
}

async function flushRows(db: D1Database, rows: MinuteAgg[]): Promise<void> {
  if (rows.length === 0) return;
  await db.batch(rows.map((row) => db.prepare(
    `INSERT INTO request_metrics_minute (minute_ts, route, method, count, err4xx, err5xx)
     VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT (minute_ts, route, method) DO UPDATE SET
       count = count + excluded.count,
       err4xx = err4xx + excluded.err4xx,
       err5xx = err5xx + excluded.err5xx`
  ).bind(row.minuteTs, row.route, row.method, row.count, row.err4xx, row.err5xx)));
}

export function createRequestMetricsRecorder(db: D1Database, now: () => number = Date.now): RequestMetricsRecorder {
  const metricBuffer = new Map<string, MinuteAgg>();
  return {
    record(sample, executionContext) {
      if (!executionContext) return;
      const nowMinute = Math.floor(now() / 60000) * 60000;
      const route = sample.route.slice(0, 180) || "(unmatched)";
      const method = sample.method.toUpperCase().slice(0, 16) || "UNKNOWN";
      const key = `${nowMinute}|${route}|${method}`;
      let agg = metricBuffer.get(key);
      if (!agg) {
        agg = { minuteTs: nowMinute, route, method, count: 0, err4xx: 0, err5xx: 0 };
        metricBuffer.set(key, agg);
      }
      agg.count += 1;
      const errorClass = statusClass(sample.status);
      if (errorClass !== null) agg[errorClass] += 1;

      const completed = [...metricBuffer.entries()].filter(([, row]) => row.minuteTs < nowMinute);
      const overPressure = metricBuffer.size > METRIC_BUFFER_FLUSH_KEYS ? [...metricBuffer.entries()] : [];
      const toFlush = new Map([...completed, ...overPressure]);
      if (toFlush.size === 0) return;
      const rows: MinuteAgg[] = [];
      for (const [flushKey, row] of toFlush) {
        metricBuffer.delete(flushKey);
        rows.push({ ...row });
      }
      // 指标不是账单/安全审计：D1 短暂失败允许丢尾分钟，绝不能反噬认证请求。
      executionContext.waitUntil(flushRows(db, rows).catch(() => undefined));
    }
  };
}
