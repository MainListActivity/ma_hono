# Transactional mail feedback

1. Keep EMAIL_MODE=off. Apply D1 0025 and deploy; preserve the six EMAIL_ALERT_* settings
   (write-only company incident intake) and EMAIL_FROM. Confirm the active Worker version,
   primary D1, daily maintenance Cron and POST /api/webhooks/resend = 404 before enabling.
   No new Cron or DNS records. Keep Workers Builds and Actions from racing manual changes.
2. Resend dashboard → Webhooks → Add endpoint → https://auth.<root-domain>/api/webhooks/resend.
   Select email.bounced, email.complained, email.delivered, email.delivery_delayed.
   Put the endpoint signing secret (whsec_…, not the API key) into RESEND_WEBHOOK_SECRET.
   Generate an independent, stable random 32-byte EMAIL_SUPPRESSION_KEY (64 lowercase hex).
   Use protected Worker secret input, no shell arguments/logs. Securely back up this key;
   never casually rotate it. Set EMAIL_WEBHOOK_ENABLED to the literal string true **last**,
   preferably as a Worker secret binding so ordinary redeploys do not drop it. No live change.
3. Check active version after each change. Missing/invalid key or company configuration
   while enabled: POST 503, mail policy unavailable. Unsigned POST 401. Signed unrelated
   untagged events 200 ignored; a dashboard sample alone does not prove suppression.
   During an approved QA send confirm delivery counter, actual signed callback status 200
   and idempotent replay. Do not intentionally bounce real addresses or solicit complaints.
   Test synthetic adverse events locally. Confirm incident routing in company records,
   not from a local queue bit alone. Live requires separate approval (ck only).
4. For rollback turn EMAIL_MODE off first. Keep feedback on for pending events if safe;
   disable only ingestion with EMAIL_WEBHOOK_ENABLED=false (POST 404, provider may retry).
   Do not drop D1 tables, change the sender identity or suppression key. Existing suppressions
   remain enforced on future sends even with intake disabled. The first keyed admission pins
   a fingerprint; losing or replacing that key blocks subsequent admissions. Restore the original
   key, never reset the marker. Old code predating 0025 must not send.

## Semantics

Svix signs the exact bytes (±300s, 64 KiB limit). Only new tagged single-recipient mail from
the configured sender participates; old untagged messages are not backfilled. A keyed per-request
reference and MAC bind the normalized mailbox and UTC send day, including callbacks racing the HTTP
response. Only hashes, controlled categories/dates and counts are retained. Do not enable payload
logging. Separate suppression uses trim/lowercase; no provider-specific plus/dot folding.
A committed hard bounce (Permanent), provider suppression or complaint blocks future admissions
across verification, reset and invitation. A send already admitted cannot be recalled. No automatic
unsuppress, including on later delivery. Preserve suppression records; manual review required.
Signed receipts deduplicate on both Svix ID and send reference + normalized outcome. A later hard
bounce overrides a prior ambiguous event for suppression. Events beyond 90 days from UTC send
midnight are ignored; old event keys are pruned opportunistically on accepted webhooks.

Use SELECT day,outcome,count FROM transactional_email_outcome ORDER BY day,outcome.
accepted_2xx means accepted, not delivered. delayed, delivered, complained, hard_bounce,
other_bounce and provider_suppressed are separate signals for the original send day; do not sum
them as sends. suppressed counts local skips by attempt day, no provider call or budget increment.
Company-only warnings once per send day and category: first complaint (one in a daily cap of 90
already exceeds 0.08%); >=2% distinct final bounced / distinct delivered-or-bounced references
seen so far excluding provider suppression. Early low-volume alerts are intentional, not provider
dashboard rates. No recipient, SMTP text, URL, keys or subject in the alert. Monitor pending rows
in transactional_email_alert and webhook failures in Resend; signing or DB failures may prevent
the very alert that would otherwise signal trouble.
