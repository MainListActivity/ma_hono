-- Public action secrets are 256-bit random values. Store only the digest.
CREATE TABLE account_email_actions (
  token_hash TEXT PRIMARY KEY NOT NULL,
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  address_digest TEXT NOT NULL,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify','reset')),
  expires_at_ms INTEGER NOT NULL,
  credential_updated_at TEXT,
  claim_id TEXT,
  FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX account_email_actions_subject ON account_email_actions(tenant_id,user_id,purpose);
CREATE INDEX account_email_actions_expiry ON account_email_actions(expires_at_ms);

-- Invalidate KV sessions without writing to, or enumerating, KV.
CREATE TABLE account_email_session_cutoffs (
  tenant_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  cutoff_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id,user_id),
  FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id) ON DELETE CASCADE
);

-- Only passwordless, email-first self-enrollments are eligible while provisioned.
-- Never infer an enrollment from an address or adopt an admin-created invitation.
CREATE TABLE account_email_enrollments (
  tenant_id TEXT NOT NULL, user_id TEXT NOT NULL,
  PRIMARY KEY(tenant_id,user_id),
  FOREIGN KEY (tenant_id,user_id) REFERENCES users(tenant_id,id) ON DELETE CASCADE
);
