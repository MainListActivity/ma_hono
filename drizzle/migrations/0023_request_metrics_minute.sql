-- 入站请求分钟级聚合（空闲基线归因）。只存路由模板/方法/状态档，不存 query、body、用户、IP。
CREATE TABLE request_metrics_minute (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  minute_ts INTEGER NOT NULL,
  route TEXT NOT NULL,
  method TEXT NOT NULL,
  count INTEGER NOT NULL,
  err4xx INTEGER NOT NULL,
  err5xx INTEGER NOT NULL,
  UNIQUE (minute_ts, route, method)
);
CREATE INDEX request_metrics_minute_ts ON request_metrics_minute(minute_ts);
