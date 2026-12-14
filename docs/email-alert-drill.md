# Optional auth alert drill (disabled by default)
Keep both mail Workers off. Verify incident routing and source, no owner paging,
no existing drill for this UTC day. Use the existing alert bindings unchanged.
Choose a one-hour window entirely within one UTC day. No concurrent deployment.
1. Create a fresh disposable D1, check its ID differs from DB, bind as EMAIL_SMOKE_DB
   **in addition to** DB. Apply migrations 0022,0023,0024 in order only on that new
   empty DB. Never create this marker on the normal DB. Replace START with the exact
   UTC start timestamp (YYYY-MM-DDThh:mm:ssZ):
   ```sql
   CREATE TABLE mail_drill(id INTEGER PRIMARY KEY CHECK(id=1),start TEXT NOT NULL,step INTEGER NOT NULL);
   INSERT INTO mail_drill VALUES(1,'START',0);
   ```
2. Set EMAIL_SMOKE_START to that same timestamp, EMAIL_SMOKE_PHASE=first.
   Add temporary cron `*/5 * * * *` alongside the existing daily cron, never replace it.
   Check active version and bindings. First tick claims 0→1 and records synthetic 401.
   Expect exactly one delivered provider_auth row AND one company receipt plus linked
   incident for transactional-email:smoke:provider_auth:YYYY-MM-DD. Do not proceed
   on unknown delivery or a missing receipt. Never reset a claim or retry a lost ACK.
3. Only after that external confirmation set EMAIL_SMOKE_PHASE=repeat, same DB/start.
   One tick claims 1→2, records synthetic 403 then 401, drains again. Check
   transactional_email_outcome totals http_401=2 and http_403=1, one delivered row,
   unchanged budget and zero provider traffic. After 300s and a successful scheduler
   pass verify one aggregate (count=1), no pending deliveries, one incident and creation
   audit. Close through normal operations. These synthetic results do not test Resend.
4. On failure or completion unset phase immediately, retain off, remove only the
   temporary trigger, start and drill binding; verify daily cron remains, keep evidence.
   Do not roll code back while the extra cron is active. Never point DB at the drill DB.
