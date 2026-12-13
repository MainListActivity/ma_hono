-- Separate database. Never apply to the identity database.
CREATE TABLE qa_verification (
  scope TEXT PRIMARY KEY NOT NULL,
  sent INTEGER NOT NULL,
  received INTEGER NOT NULL,
  expires INTEGER NOT NULL CHECK (expires <= sent + 1800 AND expires <= received + 1800),
  ciphertext TEXT NOT NULL CHECK (length(ciphertext) = 512)
) STRICT;
