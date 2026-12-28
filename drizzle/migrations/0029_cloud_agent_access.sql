-- 无密码云 Agent 入职与会话治理。
-- 1) 稳定身份绑定：tenant + identity_key -> user_id（仅合成 agent，不按邮箱/显示名匹配）。
-- 2) 10 分钟单次登录授权（只存 code_hash，不存明文）。
-- 3) 合成 agent 浏览器会话登记（可枚举/吊销）。
-- 4) 会话级凭据关联：authorization_codes/refresh_tokens 记录 browser_session_id；
--    访问令牌签发台账用于立即吊销（introspect 在线校验拒绝）。

CREATE TABLE IF NOT EXISTS cloud_agent_identities (
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  identity_key TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, identity_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_agent_identities_tenant_user_unique
  ON cloud_agent_identities (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS cloud_agent_login_grants (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  identity_key TEXT NOT NULL,
  issuer_type TEXT NOT NULL,
  issuer_id TEXT NOT NULL,
  destination TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_agent_login_grants_code_hash_unique
  ON cloud_agent_login_grants (code_hash);

CREATE INDEX IF NOT EXISTS cloud_agent_login_grants_tenant_user_idx
  ON cloud_agent_login_grants (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS cloud_agent_sessions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  session_token_hash TEXT NOT NULL,
  destination TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  revoked_by TEXT,
  revoked_reason TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS cloud_agent_sessions_token_hash_unique
  ON cloud_agent_sessions (session_token_hash);

CREATE INDEX IF NOT EXISTS cloud_agent_sessions_tenant_user_idx
  ON cloud_agent_sessions (tenant_id, user_id);

CREATE TABLE IF NOT EXISTS access_token_issuances (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  browser_session_id TEXT,
  token_hash TEXT NOT NULL,
  jti TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS access_token_issuances_token_hash_unique
  ON access_token_issuances (token_hash);

CREATE INDEX IF NOT EXISTS access_token_issuances_tenant_session_idx
  ON access_token_issuances (tenant_id, browser_session_id);

CREATE INDEX IF NOT EXISTS access_token_issuances_tenant_user_idx
  ON access_token_issuances (tenant_id, user_id);

CREATE INDEX IF NOT EXISTS access_token_issuances_expires_idx
  ON access_token_issuances (expires_at);

ALTER TABLE authorization_codes ADD COLUMN browser_session_id TEXT;
ALTER TABLE refresh_tokens ADD COLUMN browser_session_id TEXT;

CREATE INDEX IF NOT EXISTS authorization_codes_browser_session_idx
  ON authorization_codes (browser_session_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_browser_session_idx
  ON refresh_tokens (browser_session_id);
