-- Isolated D1 fixture, deliberately not registered as a production migration.
CREATE TABLE workspace_scope_receipt (
  receipt_key TEXT PRIMARY KEY NOT NULL,
  binding TEXT NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  capsule TEXT
);
CREATE INDEX workspace_scope_receipt_expiry ON workspace_scope_receipt (expires_at_ms, receipt_key);
CREATE TABLE workspace_scope_receipt_clock (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  floor_ms INTEGER NOT NULL CHECK (floor_ms >= 0)
);
INSERT INTO workspace_scope_receipt_clock (id, floor_ms) VALUES (1, 0);
