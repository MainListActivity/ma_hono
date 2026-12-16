-- Only apply to a new, empty, dedicated pilot D1. Do not add to Auth DB migrations.
CREATE TABLE email_delivery_pilot_run (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  start TEXT NOT NULL,
  manifest_digest TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'ready' CHECK (state IN ('ready','claimed','completed','stopped')),
  claimed_at TEXT,
  finished_at TEXT
);
CREATE TABLE email_delivery_pilot_receipt (
  provider TEXT PRIMARY KEY CHECK (provider IN ('qq','outlook','gmail')),
  state TEXT NOT NULL CHECK (state IN ('attempting','provider_accepted','blocked_or_throttled','failed_or_unknown')),
  attempted_at TEXT NOT NULL,
  finished_at TEXT
);
