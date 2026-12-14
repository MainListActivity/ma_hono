-- Preserve pending/delivered alerts and the original quota trigger.
DROP TRIGGER transactional_email_budget_alert;
ALTER TABLE transactional_email_alert RENAME TO transactional_email_alert_previous;
CREATE TABLE transactional_email_alert (
  category TEXT NOT NULL CHECK(category IN ('day_limit','month_limit','provider_throttle','provider_auth')),
  bucket TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY(category,bucket)
);
INSERT INTO transactional_email_alert(category,bucket,delivered,next_attempt_at)
  SELECT category,bucket,delivered,next_attempt_at FROM transactional_email_alert_previous;
DROP TABLE transactional_email_alert_previous;
CREATE TRIGGER transactional_email_budget_alert AFTER UPDATE OF daily,monthly ON transactional_email_budget BEGIN
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket)
    SELECT 'day_limit',NEW.day WHERE NEW.daily=90;
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket)
    SELECT 'month_limit',NEW.month WHERE NEW.monthly=2700;
END;

CREATE TABLE transactional_email_outcome (
  day TEXT NOT NULL CHECK(length(day)=10 AND date(day,'+0 days') IS day),
  outcome TEXT NOT NULL CHECK(
    outcome IN ('accepted_2xx','timeout','network_error','unexpected_http')
    OR outcome GLOB 'http_[345][0-9][0-9]'
  ),
  count INTEGER NOT NULL CHECK(count > 0),
  PRIMARY KEY(day,outcome)
) STRICT;

-- First 401 or 403 per UTC day raises the same company incident; no provider data.
CREATE TRIGGER transactional_email_provider_auth_alert AFTER INSERT ON transactional_email_outcome
  WHEN NEW.outcome IN ('http_401','http_403') BEGIN
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket) VALUES('provider_auth',NEW.day);
END;
