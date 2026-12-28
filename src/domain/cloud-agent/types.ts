export interface CloudAgentIdentityBinding {
  tenantId: string;
  identityKey: string;
  userId: string;
  createdAt: string;
}

export interface CloudAgentLoginGrant {
  id: string;
  tenantId: string;
  userId: string;
  identityKey: string;
  issuerType: string;
  issuerId: string;
  destination: string;
  codeHash: string;
  expiresAt: string;
  consumedAt: string | null;
  createdAt: string;
}

export interface CloudAgentSessionRecord {
  id: string;
  tenantId: string;
  userId: string;
  sessionTokenHash: string;
  destination: string;
  createdAt: string;
  expiresAt: string;
  revokedAt: string | null;
  revokedBy: string | null;
  revokedReason: string | null;
}

export interface AccessTokenIssuanceRecord {
  id: string;
  tenantId: string;
  clientId: string;
  userId: string;
  browserSessionId: string | null;
  tokenHash: string;
  jti: string;
  expiresAt: string;
  createdAt: string;
}