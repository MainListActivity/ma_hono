-- 登录/注册/换票滥用滚动小时限流。subject 只是带服务端 pepper 的指纹，不存明文 IP、邮箱、用户名或 client_id。
CREATE TABLE auth_rate_limit_attempt (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  subject TEXT NOT NULL,
  ts INTEGER NOT NULL
);
CREATE INDEX auth_rate_limit_attempt_scan ON auth_rate_limit_attempt(action, subject, ts);
CREATE INDEX auth_rate_limit_attempt_ts ON auth_rate_limit_attempt(ts);
