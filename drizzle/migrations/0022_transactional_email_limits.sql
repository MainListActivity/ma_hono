-- One serialized admission decision per delivery attempt, including ambiguous failures.
CREATE TABLE transactional_email_budget (
  id INTEGER PRIMARY KEY CHECK(id=1),
  day TEXT NOT NULL DEFAULT '', month TEXT NOT NULL DEFAULT '',
  daily INTEGER NOT NULL DEFAULT 0, monthly INTEGER NOT NULL DEFAULT 0,
  blocked_until INTEGER NOT NULL DEFAULT 0
);
INSERT INTO transactional_email_budget(id) VALUES(1);

CREATE TABLE transactional_email_alert (
  category TEXT NOT NULL CHECK(category IN ('day_limit','month_limit','provider_throttle')),
  bucket TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(category,bucket)
);
-- Reaching the cap creates the alert in the *same transaction*, even if there is no next request.
CREATE TRIGGER transactional_email_budget_alert AFTER UPDATE OF daily,monthly ON transactional_email_budget BEGIN
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket)
    SELECT 'day_limit',NEW.day WHERE NEW.daily=90;
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket)
    SELECT 'month_limit',NEW.month WHERE NEW.monthly=2700;
END;

CREATE TABLE transactional_email_attempt (
  ts INTEGER NOT NULL, recipient TEXT NOT NULL, origin TEXT NOT NULL
);
CREATE INDEX transactional_email_attempt_ts ON transactional_email_attempt(ts);
CREATE INDEX transactional_email_attempt_recipient ON transactional_email_attempt(recipient,ts);
CREATE INDEX transactional_email_attempt_origin ON transactional_email_attempt(origin,ts);
