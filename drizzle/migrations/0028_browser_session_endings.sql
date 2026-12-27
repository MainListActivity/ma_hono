-- Additive lifecycle metadata for an individually ended browser session.
-- No credential material or existing identity records are migrated.
CREATE TABLE browser_session_endings (
  session_digest TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  ended_at INTEGER NOT NULL,
  retain_until INTEGER NOT NULL CHECK (retain_until >= ended_at),
  cache_cleared_at INTEGER CHECK (cache_cleared_at IS NULL OR cache_cleared_at >= ended_at)
) STRICT;
CREATE INDEX browser_session_endings_expiry_idx
  ON browser_session_endings(retain_until);
