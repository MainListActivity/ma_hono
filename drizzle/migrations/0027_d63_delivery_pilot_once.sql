-- Permanent one-shot receipt for the D63 three-recipient exercise. Never reset or remove it on rollback.
-- Separate from users, sessions, credentials and entitlements. No recipient, provider body or key.
CREATE TABLE d63_delivery_pilot_once (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  claimed_at TEXT NOT NULL
) STRICT;
