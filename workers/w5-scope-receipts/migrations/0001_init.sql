-- Only apply to ma-auth-w5-receipts, not the identity DB or its backup copy.
CREATE TABLE IF NOT EXISTS workspace_scope_receipt (
  receipt_key TEXT PRIMARY KEY NOT NULL CHECK (length(receipt_key) = 43),
  binding TEXT NOT NULL CHECK (length(binding) = 43),
  expires_at_ms INTEGER NOT NULL,
  capsule TEXT CHECK (capsule IS NULL OR length(capsule) <= 22000)
);
CREATE INDEX IF NOT EXISTS workspace_scope_receipt_expiry ON workspace_scope_receipt (expires_at_ms, receipt_key);
CREATE TABLE IF NOT EXISTS workspace_scope_receipt_clock (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  floor_ms INTEGER NOT NULL CHECK (floor_ms >= 0),
  schema_version INTEGER NOT NULL CHECK (schema_version = 1),
  sweep_after_ms INTEGER NOT NULL DEFAULT 0,
  sweep_nonce TEXT
);
INSERT INTO workspace_scope_receipt_clock (id, floor_ms, schema_version) VALUES (1, 0, 1)
  ON CONFLICT (id) DO NOTHING;
