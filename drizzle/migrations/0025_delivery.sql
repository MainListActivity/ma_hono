-- Preserve pending/delivered alerts and the original quota trigger.
DROP TRIGGER transactional_email_budget_alert;
ALTER TABLE transactional_email_alert RENAME TO transactional_email_alert_previous;
CREATE TABLE transactional_email_alert (
  category TEXT NOT NULL CHECK(category IN ('day_limit','month_limit','provider_throttle','provider_auth','bounce_rate','complaint_rate')),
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

DROP TRIGGER transactional_email_provider_auth_alert;
ALTER TABLE transactional_email_outcome RENAME TO previous_outcome;
CREATE TABLE transactional_email_outcome (
  day TEXT NOT NULL CHECK(length(day)=10 AND date(day,'+0 days') IS day),
  outcome TEXT NOT NULL CHECK(
    outcome IN ('accepted_2xx','timeout','network_error','unexpected_http','delivered','delayed','hard_bounce','other_bounce','complained','provider_suppressed','suppressed')
    OR outcome GLOB 'http_[345][0-9][0-9]'
  ),
  count INTEGER NOT NULL CHECK(count > 0),
  PRIMARY KEY(day,outcome)
) STRICT;

INSERT INTO transactional_email_outcome SELECT * FROM previous_outcome;
DROP TABLE previous_outcome;

-- First 401 or 403 per UTC day raises the same company incident; no provider data.
CREATE TRIGGER transactional_email_provider_auth_alert AFTER INSERT ON transactional_email_outcome
  WHEN NEW.outcome IN ('http_401','http_403') BEGIN
  INSERT OR IGNORE INTO transactional_email_alert(category,bucket) VALUES('provider_auth',NEW.day);
END;

CREATE TABLE mail_guard(id INTEGER PRIMARY KEY CHECK(id=1), fingerprint TEXT NOT NULL);
CREATE TABLE mail_suppression(recipient TEXT PRIMARY KEY, day TEXT NOT NULL, reason TEXT NOT NULL, skips INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE mail_delivery(
  event TEXT PRIMARY KEY, message TEXT NOT NULL, kind TEXT NOT NULL, day TEXT NOT NULL,
  outcome TEXT NOT NULL, recipient TEXT NOT NULL, UNIQUE(message,outcome)
) STRICT;
CREATE INDEX mail_delivery_day ON mail_delivery(day);

-- The insert and all downstream effects either commit together or are retried together.
CREATE TRIGGER mail_delivery_apply AFTER INSERT ON mail_delivery BEGIN
  INSERT INTO mail_suppression(recipient,day,reason)
    SELECT NEW.recipient,NEW.day,NEW.outcome
      WHERE NEW.outcome IN ('hard_bounce','complained','provider_suppressed')
    ON CONFLICT(recipient) DO NOTHING;
  INSERT INTO transactional_email_outcome(day,outcome,count) VALUES(NEW.day,NEW.outcome,1)
    ON CONFLICT(day,outcome) DO UPDATE SET count=count+1;
  INSERT INTO transactional_email_alert(category,bucket)
    SELECT 'complaint_rate',NEW.day WHERE NEW.outcome='complained'
    ON CONFLICT(category,bucket) DO NOTHING;
  INSERT INTO transactional_email_alert(category,bucket)
    SELECT 'bounce_rate',NEW.day FROM mail_delivery
      WHERE day=NEW.day AND outcome IN ('delivered','hard_bounce','other_bounce')
        AND NEW.outcome IN ('hard_bounce','other_bounce')
      GROUP BY day
      HAVING count(DISTINCT CASE WHEN outcome!='delivered' THEN message END)*100 >= 2*count(DISTINCT message)
    ON CONFLICT(category,bucket) DO NOTHING;
END;
