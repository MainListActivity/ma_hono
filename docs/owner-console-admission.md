# Owner-console token admission
Provision the protected Worker **secret binding** `COMPANY_OWNER_POLICY` using the deployment secret manager, not public variables, Git, logs or command-line arguments. Supply its JSON value via protected input. Synthetic shape only:
```json
{"tenant":"tenant_fixture","client":"console_fixture","subjects":["owner_fixture"]}
```
Use the canonical tenant record ID, OAuth client ID (not a display name), and at most 64 exact, distinct user IDs; never grant by email, user role label, or wildcard. A protected owner token is only issued for an active human subject in this set via that client's authorization-code or ordinary refresh flow, with the configured audience. The reserved database grant requires the canonical owner claims. Invalid configuration cannot enable signing. Old codes and refresh tokens are rechecked.

Stage with an empty subject array and confirm issuance is denied before adding authorized subjects. An absent binding cannot identify the protected console during the authorization screen; even if an opaque code is created, it cannot be exchanged for a reserved token. Roll back access by setting subjects to an empty array, keeping the binding and guard in place. Never revert to an unguarded signer while the client can request this grant. This controls **new issuance**, not previously signed tokens or active database sessions.
