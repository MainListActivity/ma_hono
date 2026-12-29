# Isolated QA verification inbox

This is not a general mailbox. The Worker has no public route, workers.dev or
preview URL, request logs, traces or forwarding. Provision its own D1, never the
identity database. The shipped configuration is off, including when secrets
exist. No routing rules, DNS records or real mailbox identifiers are in this tree.

## Deployment

From the repository root with a frozen install:

```sh
pnpm typecheck
pnpm exec vitest run tests/messaging/qa-inbox.test.ts
pnpm exec wrangler deploy --dry-run --config workers/d63-qa-inbox/wrangler.json
```

The release process must resolve/create exactly one D1 named
`d63-qa-inbox`, then generate a private copy of `wrangler.json` in the **same**
directory, adding one entry in `d1_databases`: `binding: INBOX_DB`,
`database_name: d63-qa-inbox`, the resolved `database_id`, and
`migrations_dir: migrations`. Never commit generated config or deployment output.
For that copy only, run `pnpm exec wrangler d1 migrations apply INBOX_DB --remote --config "$config"`
before `pnpm exec wrangler deploy --config "$config"`. Check the deployed
version, isolated binding, disabled public URLs/logs, five-minute cleanup trigger
and `INBOX_MODE=off`. This is the end of the initial release; there is no need to
enable Email Routing or contact a mail provider to deploy the closed Worker.

## Later, approved QA window only

- Configure **one** exact lowercase envelope recipient in `INBOX_RECIPIENT`,
  with no plus alias. Set `INBOX_AUTH_ORIGIN` to the exact HTTPS IdP origin
  without path, port or trailing slash. Keep these values in restricted
  deployment bindings. Route only the literal recipient to this Worker; no
  catch-all. Do not change the parent domain's MX records.
- Use fresh, independent random values for this trial. The **only** shared
  proof key with the IdP is `EMAIL_QA_PROOF_KEY` (32 random bytes encoded as
  64 lowercase hex characters, used as UTF-8). Keep provider click/open tracking
  off. Text mail, or multipart/alternative whose text and HTML parts carry the
  same single direct verification or invitation URL, is accepted with the QA transport's
  authenticated `X-QA-Proof`. Attachments, mismatched or multiple links are
  rejected. The proof covers send time, recipient and URL; the From address and
  mail headers alone are not trusted.
- The private test client keeps an ephemeral RSA-3072 private key; provision
  **only** the base64 DER SPKI public key in `INBOX_PUBLIC_SPKI`. Use a separate
  random 64-character lowercase hex bearer token, provisioning only its lowercase
  hex SHA-256 over the UTF-8 string in `INBOX_READ_SHA256`. Keep keys, raw
  tokens, body, URL and decrypted link out of output, screenshots, traces,
  process arguments, analytics and public CI.
- Only once all controls are ready set `INBOX_MODE=qa`. The private QA runner
  must use a service binding and send `GET /v1/latest` with a bearer header, no
  query string. No listing or write API. Absence/expiry/denial returns 404.
  A 200 contains only `sent`, `received`, `expires` (Unix seconds) and
  `ciphertext` (base64, RSA-OAEP/SHA-256). Compare with a baseline read before
  triggering the single resend. Require a strictly newer signed send time,
  no earlier than the request second; run one attempt at a time and in a
  different second from the previous attempt. Reject expired results. Decrypt
  only inside the test client; revalidate exact HTTPS origin, tenant, verification
  path and fragment. The inbox never follows links or consumes tokens.
- Reads expire at the earlier of 30 minutes after signing and 30 minutes after
  receipt. Duplicate delivery cannot renew expiry. Scheduled cleanup removes
  expired rows even in off mode. Cleanup is not erasure of database backup
  history. Retire the trial decryption key after testing, disable the route and
  restore `INBOX_MODE=off` with cleanup still scheduled. Remove the temporary
  reader binding. Restoring an earlier deployment must not restore a QA-enabled
  configuration.
