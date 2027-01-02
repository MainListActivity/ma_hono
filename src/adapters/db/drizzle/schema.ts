import { sql } from "drizzle-orm";
import {
  foreignKey,
  index,
  integer,
  primaryKey,
  sqliteTable,
  text,
  uniqueIndex
} from "drizzle-orm/sqlite-core";

export const tenants = sqliteTable(
  "tenants",
  {
    id: text("id").primaryKey(),
    slug: text("slug").notNull(),
    displayName: text("display_name").notNull(),
    status: text("status").notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    slugUnique: uniqueIndex("tenants_slug_unique").on(table.slug),
    statusIdx: index("tenants_status_idx").on(table.status)
  })
);

export const tenantIssuers = sqliteTable(
  "tenant_issuers",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    issuerType: text("issuer_type").notNull(),
    issuerUrl: text("issuer_url").notNull(),
    domain: text("domain"),
    isPrimary: integer("is_primary", { mode: "boolean" }).notNull(),
    verificationStatus: text("verification_status").notNull(),
    verifiedAt: text("verified_at"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("tenant_issuers_tenant_id_idx").on(table.tenantId),
    issuerUrlUnique: uniqueIndex("tenant_issuers_issuer_url_unique").on(table.issuerUrl),
    domainUnique: uniqueIndex("tenant_issuers_domain_unique").on(table.domain)
  })
);

export const oidcClients = sqliteTable(
  "oidc_clients",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    clientId: text("client_id").notNull(),
    clientSecretHash: text("client_secret_hash"),
    clientName: text("client_name").notNull(),
    applicationType: text("application_type").notNull(),
    trustLevel: text("trust_level").notNull().default("first_party_trusted"),
    consentPolicy: text("consent_policy").notNull().default("skip"),
    clientProfile: text("client_profile").notNull().default("web"),
    accessTokenAudience: text("access_token_audience"),
    allowedScopes: text("allowed_scopes", { mode: "json" }).$type<string[] | null>(),
    initiateLoginUri: text("initiate_login_uri"),
    claimHookUrl: text("claim_hook_url"),
    claimHookAuthHeaderName: text("claim_hook_auth_header_name"),
    claimHookAuthHeaderValue: text("claim_hook_auth_header_value"),
    tokenEndpointAuthMethod: text("token_endpoint_auth_method").notNull(),
    redirectUris: text("redirect_uris", { mode: "json" }).$type<string[]>().notNull(),
    grantTypes: text("grant_types", { mode: "json" }).$type<string[]>().notNull(),
    responseTypes: text("response_types", { mode: "json" }).$type<string[]>().notNull(),
    machineTokenTtlSeconds: integer("machine_token_ttl_seconds"),
    agentTokenExchangeEnabled: integer("agent_token_exchange_enabled", { mode: "boolean" })
      .notNull()
      .default(false),
    agentClaimSourceClientId: text("agent_claim_source_client_id"),
    createdBy: text("created_by"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("oidc_clients_tenant_id_idx").on(table.tenantId),
    clientIdUnique: uniqueIndex("oidc_clients_client_id_unique").on(table.clientId),
    tenantClientUnique: uniqueIndex("oidc_clients_tenant_id_client_id_unique").on(
      table.tenantId,
      table.clientId
    ),
    tenantDbClientUnique: uniqueIndex("oidc_clients_tenant_db_client_unique")
      .on(table.tenantId)
      .where(sql`${table.clientProfile} = 'db'`)
  })
);

export const clientAccessTokenClaims = sqliteTable(
  "client_access_token_claims",
  {
    id: text("id").primaryKey(),
    clientId: text("client_id")
      .notNull()
      .references(() => oidcClients.id, { onDelete: "cascade" }),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    claimName: text("claim_name").notNull(),
    sourceType: text("source_type").notNull(),
    fixedValue: text("fixed_value"),
    valueType: text("value_type").notNull().default("string"),
    userField: text("user_field"),
    hookField: text("hook_field"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("client_access_token_claims_tenant_id_idx").on(table.tenantId),
    clientIdIdx: index("client_access_token_claims_client_id_idx").on(table.clientId),
    clientClaimUnique: uniqueIndex(
      "client_access_token_claims_client_claim_unique"
    ).on(table.clientId, table.claimName)
  })
);

export const signingKeys = sqliteTable(
  "signing_keys",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id").references(() => tenants.id, { onDelete: "cascade" }),
    kid: text("kid").notNull(),
    alg: text("alg").notNull(),
    kty: text("kty").notNull(),
    publicJwk: text("public_jwk", { mode: "json" }).$type<Record<string, unknown>>().notNull(),
    privateKeyRef: text("private_key_ref"),
    status: text("status").notNull(),
    activatedAt: text("activated_at"),
    retireAt: text("retire_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("signing_keys_tenant_id_idx").on(table.tenantId),
    kidUnique: uniqueIndex("signing_keys_kid_unique").on(table.kid)
  })
);

export const adminUsers = sqliteTable(
  "admin_users",
  {
    id: text("id").primaryKey(),
    email: text("email").notNull(),
    status: text("status").notNull(),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    emailUnique: uniqueIndex("admin_users_email_unique").on(table.email)
  })
);

export const adminServicePrincipals = sqliteTable(
  "admin_service_principals",
  {
    id: text("id").primaryKey(),
    label: text("label").notNull(),
    tokenHash: text("token_hash").notNull(),
    scopes: text("scopes", { mode: "json" }).$type<string[]>().notNull(),
    status: text("status").notNull(),
    createdAt: text("created_at").notNull(),
    revokedAt: text("revoked_at"),
    createdBy: text("created_by").notNull()
  },
  (table) => ({
    tokenHashUnique: uniqueIndex("admin_service_principals_token_hash_unique").on(table.tokenHash),
    statusIdx: index("admin_service_principals_status_idx").on(table.status)
  })
);

export const auditEvents = sqliteTable(
  "audit_events",
  {
    id: text("id").primaryKey(),
    actorType: text("actor_type").notNull(),
    actorId: text("actor_id"),
    tenantId: text("tenant_id").references(() => tenants.id, { onDelete: "set null" }),
    eventType: text("event_type").notNull(),
    targetType: text("target_type"),
    targetId: text("target_id"),
    payload: text("payload", { mode: "json" }).$type<Record<string, unknown> | null>(),
    occurredAt: text("occurred_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("audit_events_tenant_id_idx").on(table.tenantId),
    eventTypeIdx: index("audit_events_event_type_idx").on(table.eventType)
  })
);

export const users = sqliteTable(
  "users",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    email: text("email").notNull(),
    emailVerified: integer("email_verified", { mode: "boolean" }).notNull(),
    username: text("username"),
    displayName: text("display_name").notNull(),
    status: text("status").notNull(),
    expiresAt: text("expires_at"),
    testOrigin: text("test_origin"),
    createdByPrincipal: text("created_by_principal"),
    kind: text("kind").notNull().default("human"),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("users_tenant_id_idx").on(table.tenantId),
    tenantIdIdUnique: uniqueIndex("users_tenant_id_id_unique").on(table.tenantId, table.id),
    tenantEmailUnique: uniqueIndex("users_tenant_id_email_unique").on(table.tenantId, table.email),
    tenantUsernameUnique: uniqueIndex("users_tenant_id_username_unique").on(table.tenantId, table.username)
  })
);

export const userPasswordCredentials = sqliteTable(
  "user_password_credentials",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    passwordHash: text("password_hash").notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("user_password_credentials_tenant_id_idx").on(table.tenantId),
    userIdUnique: uniqueIndex("user_password_credentials_user_id_unique").on(table.userId)
  })
);

export const webauthnCredentials = sqliteTable(
  "webauthn_credentials",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    credentialId: text("credential_id").notNull(),
    publicKey: text("public_key").notNull(),
    counter: integer("counter").notNull(),
    transports: text("transports", { mode: "json" }).$type<string[] | null>(),
    deviceType: text("device_type").notNull(),
    backedUp: integer("backed_up", { mode: "boolean" }).notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("webauthn_credentials_tenant_id_idx").on(table.tenantId),
    userIdIdx: index("webauthn_credentials_user_id_idx").on(table.userId),
    credentialIdUnique: uniqueIndex("webauthn_credentials_credential_id_unique").on(table.credentialId)
  })
);

// Server-side WebAuthn challenges. Each row is single-use (consumed_at) and expires.
export const passkeyCeremonies = sqliteTable(
  "passkey_ceremonies",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    challenge: text("challenge").notNull(),
    userId: text("user_id"),
    loginChallengeId: text("login_challenge_id").references(() => loginChallenges.id, {
      onDelete: "cascade"
    }),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("passkey_ceremonies_tenant_id_idx").on(table.tenantId),
    expiresAtIdx: index("passkey_ceremonies_expires_at_idx").on(table.expiresAt)
  })
);

export const tenantAuthMethodPolicies = sqliteTable(
  "tenant_auth_method_policies",
  {
    tenantId: text("tenant_id")
      .primaryKey()
      .references(() => tenants.id, { onDelete: "cascade" }),
    passwordEnabled: integer("password_enabled", { mode: "boolean" }).notNull(),
    emailMagicLinkEnabled: integer("email_magic_link_enabled", { mode: "boolean" }).notNull(),
    passkeyEnabled: integer("passkey_enabled", { mode: "boolean" }).notNull(),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    passwordEnabledIdx: index("tenant_auth_method_policies_password_enabled_idx").on(
      table.passwordEnabled
    )
  })
);

export const clientAuthMethodPolicies = sqliteTable(
  "client_auth_method_policies",
  {
    clientId: text("client_id")
      .primaryKey()
      .references(() => oidcClients.id, { onDelete: "cascade" }),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    passwordEnabled: integer("password_enabled", { mode: "boolean" }).notNull().default(false),
    passwordAllowRegistration: integer("password_allow_registration", { mode: "boolean" }).notNull().default(false),
    passwordTokenTtlSeconds: integer("password_token_ttl_seconds").notNull().default(3600),
    magicLinkEnabled: integer("magic_link_enabled", { mode: "boolean" }).notNull().default(false),
    magicLinkAllowRegistration: integer("magic_link_allow_registration", { mode: "boolean" }).notNull().default(false),
    magicLinkTokenTtlSeconds: integer("magic_link_token_ttl_seconds").notNull().default(3600),
    passkeyEnabled: integer("passkey_enabled", { mode: "boolean" }).notNull().default(false),
    passkeyAllowRegistration: integer("passkey_allow_registration", { mode: "boolean" }).notNull().default(false),
    passkeyTokenTtlSeconds: integer("passkey_token_ttl_seconds").notNull().default(3600),
    googleEnabled: integer("google_enabled", { mode: "boolean" }).notNull().default(false),
    googleTokenTtlSeconds: integer("google_token_ttl_seconds").notNull().default(3600),
    appleEnabled: integer("apple_enabled", { mode: "boolean" }).notNull().default(false),
    appleTokenTtlSeconds: integer("apple_token_ttl_seconds").notNull().default(3600),
    facebookEnabled: integer("facebook_enabled", { mode: "boolean" }).notNull().default(false),
    facebookTokenTtlSeconds: integer("facebook_token_ttl_seconds").notNull().default(3600),
    wechatEnabled: integer("wechat_enabled", { mode: "boolean" }).notNull().default(false),
    wechatTokenTtlSeconds: integer("wechat_token_ttl_seconds").notNull().default(3600),
    mfaRequired: integer("mfa_required", { mode: "boolean" }).notNull().default(false),
    createdAt: text("created_at").notNull(),
    updatedAt: text("updated_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("client_auth_method_policies_tenant_id_idx").on(table.tenantId)
  })
);

export const userProvisionProofs = sqliteTable(
  "user_provision_proofs",
  {
    tenantId: text("tenant_id").notNull().references(() => tenants.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull()
  },
  (table) => [primaryKey({ columns: [table.tenantId, table.tokenHash] })]
);

export const userInvitations = sqliteTable(
  "user_invitations",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    tokenHash: text("token_hash").notNull(),
    purpose: text("purpose").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("user_invitations_tenant_id_idx").on(table.tenantId),
    userIdIdx: index("user_invitations_user_id_idx").on(table.userId),
    tokenHashActiveUnique: uniqueIndex("user_invitations_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const loginChallenges = sqliteTable(
  "login_challenges",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    issuer: text("issuer").notNull(),
    clientId: text("client_id").notNull(),
    authMethod: text("auth_method"),
    redirectUri: text("redirect_uri").notNull(),
    scope: text("scope").notNull(),
    resource: text("resource"),
    state: text("state").notNull(),
    codeChallenge: text("code_challenge").notNull(),
    codeChallengeMethod: text("code_challenge_method").notNull(),
    nonce: text("nonce"),
    tokenHash: text("token_hash").notNull(),
    authenticatedUserId: text("authenticated_user_id"),
    mfaState: text("mfa_state").notNull().default("none"),
    mfaAttemptCount: integer("mfa_attempt_count").notNull().default(0),
    enrollmentAttemptCount: integer("enrollment_attempt_count").notNull().default(0),
    totpEnrollmentSecretEncrypted: text("totp_enrollment_secret_encrypted"),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantClientFk: foreignKey({
      columns: [table.tenantId, table.clientId],
      foreignColumns: [oidcClients.tenantId, oidcClients.clientId]
    }).onDelete("cascade"),
    tenantIdIdx: index("login_challenges_tenant_id_idx").on(table.tenantId),
    tokenHashActiveUnique: uniqueIndex("login_challenges_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const authorizationCodes = sqliteTable(
  "authorization_codes",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    issuer: text("issuer").notNull(),
    clientId: text("client_id").notNull(),
    authMethod: text("auth_method"),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    redirectUri: text("redirect_uri").notNull(),
    scope: text("scope").notNull(),
    resource: text("resource"),
    nonce: text("nonce"),
    codeChallenge: text("code_challenge").notNull(),
    codeChallengeMethod: text("code_challenge_method").notNull(),
    tokenHash: text("token_hash").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    browserSessionId: text("browser_session_id"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantClientFk: foreignKey({
      columns: [table.tenantId, table.clientId],
      foreignColumns: [oidcClients.tenantId, oidcClients.clientId]
    }).onDelete("cascade"),
    tenantIdIdx: index("authorization_codes_tenant_id_idx").on(table.tenantId),
    userIdIdx: index("authorization_codes_user_id_idx").on(table.userId),
    browserSessionIdx: index("authorization_codes_browser_session_idx").on(table.browserSessionId),
    tokenHashActiveUnique: uniqueIndex("authorization_codes_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const consentChallenges = sqliteTable(
  "consent_challenges",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    issuer: text("issuer").notNull(),
    clientId: text("client_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    redirectUri: text("redirect_uri").notNull(),
    scope: text("scope").notNull(),
    resource: text("resource"),
    state: text("state"),
    nonce: text("nonce"),
    codeChallenge: text("code_challenge").notNull(),
    codeChallengeMethod: text("code_challenge_method").notNull(),
    tokenHash: text("token_hash").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantClientFk: foreignKey({
      columns: [table.tenantId, table.clientId],
      foreignColumns: [oidcClients.tenantId, oidcClients.clientId]
    }).onDelete("cascade"),
    tenantIdIdx: index("consent_challenges_tenant_id_idx").on(table.tenantId),
    tokenHashActiveUnique: uniqueIndex("consent_challenges_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const refreshTokens = sqliteTable(
  "refresh_tokens",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    issuer: text("issuer").notNull(),
    clientId: text("client_id").notNull(),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    scope: text("scope").notNull(),
    resource: text("resource"),
    authMethod: text("auth_method"),
    tokenHash: text("token_hash").notNull(),
    absoluteExpiresAt: text("absolute_expires_at").notNull(),
    remoteGrantId: text("remote_grant_id"),
    consumedAt: text("consumed_at"),
    parentTokenId: text("parent_token_id"),
    replacedByTokenId: text("replaced_by_token_id"),
    rotatedResponseSealed: text("rotated_response_sealed"),
    browserSessionId: text("browser_session_id"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantClientFk: foreignKey({
      columns: [table.tenantId, table.clientId],
      foreignColumns: [oidcClients.tenantId, oidcClients.clientId]
    }).onDelete("cascade"),
    tenantIdIdx: index("refresh_tokens_tenant_id_idx").on(table.tenantId),
    clientIdIdx: index("refresh_tokens_client_id_idx").on(table.clientId),
    userIdIdx: index("refresh_tokens_user_id_idx").on(table.userId),
    browserSessionIdx: index("refresh_tokens_browser_session_idx").on(table.browserSessionId),
    tokenHashActiveUnique: uniqueIndex("refresh_tokens_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const accessTokenRevocations = sqliteTable(
  "access_token_revocations",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    clientId: text("client_id").notNull(),
    tokenHash: text("token_hash").notNull(),
    expiresAt: text("expires_at").notNull(),
    revokedAt: text("revoked_at").notNull()
  },
  (table) => ({
    tenantClientFk: foreignKey({
      columns: [table.tenantId, table.clientId],
      foreignColumns: [oidcClients.tenantId, oidcClients.clientId]
    }).onDelete("cascade"),
    tokenHashUnique: uniqueIndex("access_token_revocations_token_hash_unique").on(
      table.tokenHash
    ),
    expiresAtIdx: index("access_token_revocations_expires_at_idx").on(table.expiresAt)
  })
);

export const emailLoginTokens = sqliteTable(
  "email_login_tokens",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    issuer: text("issuer").notNull(),
    tokenHash: text("token_hash").notNull(),
    redirectAfterLogin: text("redirect_after_login").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("email_login_tokens_tenant_id_idx").on(table.tenantId),
    userIdIdx: index("email_login_tokens_user_id_idx").on(table.userId),
    tokenHashActiveUnique: uniqueIndex("email_login_tokens_token_hash_active_unique")
      .on(table.tokenHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const platformConfig = sqliteTable("platform_config", {
  key: text("key").primaryKey(),
  value: text("value").notNull(),
  updatedAt: text("updated_at").notNull()
});

export const totpCredentials = sqliteTable(
  "totp_credentials",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id")
      .notNull()
      .references(() => users.id, { onDelete: "cascade" }),
    secretEncrypted: text("secret_encrypted").notNull(),
    algorithm: text("algorithm").notNull(),
    digits: integer("digits").notNull(),
    period: integer("period").notNull(),
    lastUsedWindow: integer("last_used_window").notNull().default(0),
    enrolledAt: text("enrolled_at").notNull(),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    tenantIdIdx: index("totp_credentials_tenant_id_idx").on(table.tenantId),
    tenantUserUnique: uniqueIndex("totp_credentials_tenant_user_unique").on(
      table.tenantId,
      table.userId
    )
  })
);

export const mfaPasskeyChallenges = sqliteTable(
  "mfa_passkey_challenges",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    loginChallengeId: text("login_challenge_id")
      .notNull()
      .references(() => loginChallenges.id, { onDelete: "cascade" }),
    challengeHash: text("challenge_hash").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tenantIdIdx: index("mfa_passkey_challenges_tenant_id_idx").on(table.tenantId),
    challengeHashActiveUnique: uniqueIndex("mfa_passkey_challenges_challenge_hash_active_unique")
      .on(table.challengeHash)
      .where(sql`${table.consumedAt} IS NULL`)
  })
);

export const remoteGrants = sqliteTable(
  "remote_grants",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id").notNull(),
    clientId: text("client_id").notNull(),
    codeHash: text("code_hash").notNull(),
    codeExpiresAt: text("code_expires_at").notNull(),
    codeConsumedAt: text("code_consumed_at"),
    resourcesJson: text("resources_json").notNull(),
    taskRef: text("task_ref"),
    expiresAt: text("expires_at").notNull(),
    status: text("status").notNull(),
    createdAt: text("created_at").notNull(),
    revokedAt: text("revoked_at")
  },
  (table) => ({
    tenantUserFk: foreignKey({
      columns: [table.tenantId, table.userId],
      foreignColumns: [users.tenantId, users.id]
    }).onDelete("cascade"),
    codeHashUnique: uniqueIndex("remote_grants_code_hash_unique").on(table.codeHash),
    tenantUserIdx: index("remote_grants_tenant_user_idx").on(table.tenantId, table.userId)
  })
);

export const cloudAgentIdentities = sqliteTable(
  "cloud_agent_identities",
  {
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    identityKey: text("identity_key").notNull(),
    userId: text("user_id").notNull(),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    primaryKey: primaryKey({ columns: [table.tenantId, table.identityKey] }),
    tenantUserUnique: uniqueIndex("cloud_agent_identities_tenant_user_unique").on(
      table.tenantId,
      table.userId
    )
  })
);

export const cloudAgentLoginGrants = sqliteTable(
  "cloud_agent_login_grants",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id").notNull(),
    identityKey: text("identity_key").notNull(),
    issuerType: text("issuer_type").notNull(),
    issuerId: text("issuer_id").notNull(),
    destination: text("destination").notNull(),
    codeHash: text("code_hash").notNull(),
    expiresAt: text("expires_at").notNull(),
    consumedAt: text("consumed_at"),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    codeHashUnique: uniqueIndex("cloud_agent_login_grants_code_hash_unique").on(table.codeHash),
    tenantUserIdx: index("cloud_agent_login_grants_tenant_user_idx").on(
      table.tenantId,
      table.userId
    )
  })
);

export const cloudAgentSessions = sqliteTable(
  "cloud_agent_sessions",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    userId: text("user_id").notNull(),
    sessionTokenHash: text("session_token_hash").notNull(),
    destination: text("destination").notNull(),
    createdAt: text("created_at").notNull(),
    expiresAt: text("expires_at").notNull(),
    revokedAt: text("revoked_at"),
    revokedBy: text("revoked_by"),
    revokedReason: text("revoked_reason")
  },
  (table) => ({
    tokenHashUnique: uniqueIndex("cloud_agent_sessions_token_hash_unique").on(
      table.sessionTokenHash
    ),
    tenantUserIdx: index("cloud_agent_sessions_tenant_user_idx").on(
      table.tenantId,
      table.userId
    )
  })
);

export const accessTokenIssuances = sqliteTable(
  "access_token_issuances",
  {
    id: text("id").primaryKey(),
    tenantId: text("tenant_id")
      .notNull()
      .references(() => tenants.id, { onDelete: "cascade" }),
    clientId: text("client_id").notNull(),
    userId: text("user_id").notNull(),
    browserSessionId: text("browser_session_id"),
    tokenHash: text("token_hash").notNull(),
    jti: text("jti").notNull(),
    expiresAt: text("expires_at").notNull(),
    createdAt: text("created_at").notNull()
  },
  (table) => ({
    tokenHashUnique: uniqueIndex("access_token_issuances_token_hash_unique").on(table.tokenHash),
    tenantSessionIdx: index("access_token_issuances_tenant_session_idx").on(
      table.tenantId,
      table.browserSessionId
    ),
    tenantUserIdx: index("access_token_issuances_tenant_user_idx").on(
      table.tenantId,
      table.userId
    ),
    expiresIdx: index("access_token_issuances_expires_idx").on(table.expiresAt)
  })
);
