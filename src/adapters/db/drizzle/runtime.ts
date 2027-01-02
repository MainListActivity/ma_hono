import { and, desc, eq, inArray, isNull, ne, sql } from "drizzle-orm";
import { drizzle } from "drizzle-orm/d1";
import { D1KeyRotationStore } from "./key-rotation-store";
import { createKeyRotation } from "../../../domain/keys/rotation";

import type { AuditRepository } from "../../../domain/audit/repository";
import type { AuditEvent } from "../../../domain/audit/types";
import type { AdminRepository } from "../../../domain/admin-auth/repository";
import type { AdminSession, AdminUser } from "../../../domain/admin-auth/types";
import type {
  RegistrationAccessTokenRecord,
  RegistrationAccessTokenRepository
} from "../../../domain/clients/registration-access-token-repository";
import type { AccessTokenClaimsRepository } from "../../../domain/clients/access-token-claims-repository";
import type { AccessTokenCustomClaim } from "../../../domain/clients/access-token-claims-types";
import type {
  ClientAuthMethodPolicyRepository,
  ClientRepository
} from "../../../domain/clients/repository";
import type {
  Client,
  ClientAuthMethodPolicy
} from "../../../domain/clients/types";
import type {
  AuthorizationCodeRepository,
  LoginChallengeRepository
} from "../../../domain/authorization/repository";
import type {
  ConsentChallenge,
  ConsentChallengeRepository
} from "../../../domain/authorization/consent-repository";
import type { AuthenticationLoginChallengeRepository } from "../../../domain/authentication/login-challenge-repository";
import type {
  AuthorizationCode,
  LoginChallenge
} from "../../../domain/authorization/types";
import type {
  RefreshTokenRecord,
  RefreshTokenRepository
} from "../../../domain/tokens/refresh-token-repository";
import type {
  AccessTokenRevocationRecord,
  AccessTokenRevocationRepository
} from "../../../domain/tokens/access-token-revocation-repository";
import type {
  PasskeyCeremony,
  PasskeyCeremonyKind,
  PasskeyCredential,
  PasskeyRepository
} from "../../../domain/authentication/passkey-repository";
import type { KeyMaterialStore } from "../../../domain/keys/key-material-store";
import type { KeyRepository } from "../../../domain/keys/repository";
import { createSigningKeySigner, type SigningKeySigner } from "../../../domain/keys/signer";
import type { SigningKey, SigningKeyMaterial } from "../../../domain/keys/types";
import type { RuntimeConfig } from "../../../config/env";
import type { TotpCredential, TotpRepository } from "../../../domain/mfa/totp-repository";
import type {
  MfaPasskeyChallenge,
  MfaPasskeyChallengeRepository
} from "../../../domain/mfa/mfa-passkey-challenge-repository";
import type { TenantRepository, TenantUpdateInput } from "../../../domain/tenants/repository";
import type { Tenant, TenantIssuer } from "../../../domain/tenants/types";
import type {
  ActivateUserByInvitationTokenInput,
  ActivateUserByInvitationTokenResult,
  CreateAgentUserInput,
  CreateProvisionedUserWithInvitationInput,
  ReissueActivationInvitationInput,
  ReissueActivationInvitationResult,
  UserRepository
} from "../../../domain/users/repository";
import type {
  PasswordCredential,
  TenantAuthMethodPolicy,
  User,
  UserInvitation
} from "../../../domain/users/types";
import { R2KeyMaterialStore } from "../../r2/r2-key-material-store";
import type { RemoteGrantRecord, RemoteGrantRepository } from "../../../domain/tokens/remote-grant-repository";
import type { ExpiredUserPurger } from "../../../domain/users/expired-user-purge";
import {
  accessTokenRevocations,
  adminServicePrincipals,
  adminUsers,
  auditEvents,
  authorizationCodes,
  consentChallenges,
  clientAccessTokenClaims,
  clientAuthMethodPolicies,
  emailLoginTokens,
  loginChallenges,
  oidcClients,
  refreshTokens,
  signingKeys,
  tenantAuthMethodPolicies,
  tenantIssuers,
  tenants,
  userInvitations,
  userProvisionProofs,
  remoteGrants,
  userPasswordCredentials,
  users,
  webauthnCredentials,
  passkeyCeremonies,
  totpCredentials,
  mfaPasskeyChallenges,
  accessTokenIssuances,
  cloudAgentIdentities,
  cloudAgentLoginGrants,
  cloudAgentSessions
} from "./schema";
import {
  D1AccessTokenIssuanceRepository,
  D1CloudAgentRepository
} from "./cloud-agent-repository";
import type { AdminServicePrincipal } from "../../../domain/admin-auth/types";

const adminSessionPrefix = "admin_session:";
const registrationTokenPrefix = "registration_access_token:";
const wait = async (milliseconds: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, milliseconds);
  });

export class D1SigningKeyBootstrapper {
  constructor(
    private readonly db: ReturnType<typeof drizzle>,
    private readonly keyMaterialStore: KeyMaterialStore
  ) {}

  async bootstrapSigningKey(input: {
    alg: string;
    kid: string;
    kty: string;
    privateKeyRef: string;
    publicJwk: SigningKey["publicJwk"];
    privateJwk: SigningKey["publicJwk"];
    tenantId: string | null;
  }): Promise<SigningKeyMaterial> {
    const now = new Date().toISOString();
    const key: SigningKey = {
      id: crypto.randomUUID(),
      tenantId: input.tenantId,
      kid: input.kid,
      alg: input.alg,
      kty: input.kty,
      privateKeyRef: input.privateKeyRef,
      status: "active",
      publicJwk: input.publicJwk
    };

    try {
      const inserted = await this.db.all<{ kid: string }>(sql`
        INSERT INTO signing_keys (id, tenant_id, kid, alg, kty, public_jwk, private_key_ref,
                                  status, activated_at, created_at)
        SELECT ${key.id}, ${key.tenantId}, ${key.kid}, ${key.alg}, ${key.kty},
               ${JSON.stringify(key.publicJwk)}, ${key.privateKeyRef}, 'active', ${now}, ${now}
        WHERE NOT EXISTS (
          SELECT 1 FROM signing_keys WHERE tenant_id IS ${key.tenantId}
            AND status IN ('active', 'prepublished', 'overlap', 'revoked')
        ) RETURNING kid`);
      if (inserted.length !== 1) throw new Error("Signing key bootstrap blocked");
    } catch (error) {
      const [existingRow] = await this.db
        .select()
        .from(signingKeys)
        .where(eq(signingKeys.kid, input.kid))
        .limit(1);

      if (existingRow === undefined || existingRow.status !== "active" ||
          existingRow.tenantId !== input.tenantId) {
        throw error;
      }

      const privateJwk = await this.loadPrivateJwk(existingRow.privateKeyRef ?? input.privateKeyRef);

      if (privateJwk === null) {
        throw error;
      }

      return {
        key: {
          id: existingRow.id,
          tenantId: existingRow.tenantId,
          kid: existingRow.kid,
          alg: existingRow.alg,
          kty: existingRow.kty,
          privateKeyRef: existingRow.privateKeyRef,
          status: existingRow.status as SigningKey["status"],
          publicJwk: existingRow.publicJwk as SigningKey["publicJwk"]
        },
        privateJwk
      };
    }

    try {
      await this.keyMaterialStore.put(input.privateKeyRef, JSON.stringify(input.privateJwk));
    } catch (error) {
      await this.db.delete(signingKeys).where(and(eq(signingKeys.kid, input.kid), eq(signingKeys.status, "active")));
      throw error;
    }

    return {
      key,
      privateJwk: input.privateJwk
    };
  }

  private async loadPrivateJwk(privateKeyRef: string): Promise<SigningKey["publicJwk"] | null> {
    for (let attempt = 0; attempt < 3; attempt++) {
      const privateJwkJson = await this.keyMaterialStore.get(privateKeyRef);

      if (privateJwkJson !== null) {
        return JSON.parse(privateJwkJson) as SigningKey["publicJwk"];
      }

      if (attempt < 2) {
        await wait((attempt + 1) * 10);
      }
    }

    return null;
  }
}

const toTenant = (
  tenantRow: typeof tenants.$inferSelect,
  issuerRows: Array<typeof tenantIssuers.$inferSelect>
): Tenant => ({
  id: tenantRow.id,
  slug: tenantRow.slug,
  displayName: tenantRow.displayName,
  status: tenantRow.status as Tenant["status"],
  issuers: issuerRows.map(
    (issuerRow): TenantIssuer => ({
      id: issuerRow.id,
      issuerType: issuerRow.issuerType as TenantIssuer["issuerType"],
      issuerUrl: issuerRow.issuerUrl,
      domain: issuerRow.domain,
      isPrimary: issuerRow.isPrimary,
      verificationStatus: issuerRow.verificationStatus as TenantIssuer["verificationStatus"]
    })
  )
});

class D1TenantRepository implements TenantRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(tenant: Tenant): Promise<void> {
    const now = new Date().toISOString();

    const insertTenant = this.db.insert(tenants).values({
      id: tenant.id,
      slug: tenant.slug,
      displayName: tenant.displayName,
      status: tenant.status,
      createdAt: now,
      updatedAt: now
    });

    if (tenant.issuers.length > 0) {
      const insertIssuers = this.db.insert(tenantIssuers).values(
        tenant.issuers.map((issuer) => ({
          id: issuer.id,
          tenantId: tenant.id,
          issuerType: issuer.issuerType,
          issuerUrl: issuer.issuerUrl,
          domain: issuer.domain,
          isPrimary: issuer.isPrimary,
          verificationStatus: issuer.verificationStatus,
          verifiedAt: issuer.verificationStatus === "verified" ? now : null,
          createdAt: now,
          updatedAt: now
        }))
      );
      await this.db.batch([insertTenant, insertIssuers]);
    } else {
      await insertTenant;
    }
  }

  async findById(id: string): Promise<Tenant | null> {
    const [tenantRow] = await this.db.select().from(tenants).where(eq(tenants.id, id)).limit(1);

    if (tenantRow === undefined) {
      return null;
    }

    const issuerRows = await this.db
      .select()
      .from(tenantIssuers)
      .where(eq(tenantIssuers.tenantId, tenantRow.id));

    return toTenant(tenantRow, issuerRows);
  }

  async findBySlug(slug: string): Promise<Tenant | null> {
    // Resolve the same unique slug in both SELECTs, in one read-only D1 batch.
    // The second SELECT cannot return issuers from another tenant or an
    // absent slug. Keep the issuer list, caching and caller-side
    // status/issuer/client/authorization checks as before.
    const match = eq(tenants.slug, slug);
    const tenantId = this.db.select({ id: tenants.id }).from(tenants).where(match).limit(1);
    const [[tenantRow], issuerRows] = await this.db.batch([
      this.db.select().from(tenants).where(match).limit(1),
      this.db.select().from(tenantIssuers).where(eq(tenantIssuers.tenantId, sql`(${tenantId})`))
    ]);

    return tenantRow === undefined ? null : toTenant(tenantRow, issuerRows);
  }

  async findByCustomDomain(domain: string): Promise<Tenant | null> {
    const [issuerRow] = await this.db
      .select()
      .from(tenantIssuers)
      .where(and(eq(tenantIssuers.domain, domain), eq(tenantIssuers.verificationStatus, "verified")))
      .limit(1);

    if (issuerRow === undefined) {
      return null;
    }

    const [tenantRow] = await this.db
      .select()
      .from(tenants)
      .where(eq(tenants.id, issuerRow.tenantId))
      .limit(1);

    if (tenantRow === undefined) {
      return null;
    }

    const issuerRows = await this.db
      .select()
      .from(tenantIssuers)
      .where(eq(tenantIssuers.tenantId, tenantRow.id));

    return toTenant(tenantRow, issuerRows);
  }

  async list(): Promise<Tenant[]> {
    const tenantRows = await this.db.select().from(tenants);
    if (tenantRows.length === 0) return [];

    const issuerRows = await this.db.select().from(tenantIssuers);

    return tenantRows.map((tenantRow) =>
      toTenant(
        tenantRow,
        issuerRows.filter((r) => r.tenantId === tenantRow.id)
      )
    );
  }

  async update(id: string, input: TenantUpdateInput): Promise<void> {
    const now = new Date().toISOString();

    if (input.displayName !== undefined || input.status !== undefined) {
      await this.db
        .update(tenants)
        .set({
          ...(input.displayName !== undefined ? { displayName: input.displayName } : {}),
          ...(input.status !== undefined ? { status: input.status } : {}),
          updatedAt: now
        })
        .where(eq(tenants.id, id));
    }

    if (input.primaryIssuerUrl !== undefined) {
      await this.db
        .update(tenantIssuers)
        .set({ issuerUrl: input.primaryIssuerUrl, updatedAt: now })
        .where(and(eq(tenantIssuers.tenantId, id), eq(tenantIssuers.isPrimary, true)));
    }
  }

  async delete(id: string): Promise<void> {
    await this.db.delete(tenants).where(eq(tenants.id, id));
  }
}

export class D1KeyRepository implements KeyRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async listActiveKeysForTenant(tenantId: string): Promise<SigningKey[]> {
    const rows = await this.db
      .select()
      .from(signingKeys)
      .where(and(eq(signingKeys.status, "active"), eq(signingKeys.tenantId, tenantId)))
      .orderBy(desc(signingKeys.activatedAt), desc(signingKeys.createdAt));

    return rows.map((row) => ({
      id: row.id,
      tenantId: row.tenantId,
      kid: row.kid,
      alg: row.alg,
      kty: row.kty,
      status: row.status as SigningKey["status"],
      privateKeyRef: row.privateKeyRef,
      publicJwk: row.publicJwk as SigningKey["publicJwk"]
    }));
  }

  async canBootstrap(tenantId: string): Promise<boolean> {
    const blocked = await this.db.all<{ present: number }>(sql`
      SELECT 1 AS present FROM signing_keys WHERE tenant_id = ${tenantId}
        AND status IN ('prepublished', 'overlap', 'revoked') LIMIT 1`);
    return blocked.length === 0;
  }

  async listVerificationKeysForTenant(tenantId: string): Promise<SigningKey[]> {
    const now = new Date().toISOString();
    const rows = await this.db.select().from(signingKeys).where(sql`
      ${signingKeys.tenantId} = ${tenantId} AND (
        ${signingKeys.status} IN ('active', 'prepublished') OR
        (${signingKeys.status} = 'overlap' AND ${signingKeys.retireAt} > ${now})
      )`).orderBy(desc(signingKeys.createdAt), desc(signingKeys.kid));
    return rows.map((row) => ({
      id: row.id, tenantId: row.tenantId, kid: row.kid, alg: row.alg, kty: row.kty,
      status: row.status as SigningKey["status"], publicJwk: row.publicJwk as SigningKey["publicJwk"]
    }));
  }
}

export const ensureTenantSigningKeys = async ({
  signer,
  tenantRepository
}: {
  signer: SigningKeySigner;
  tenantRepository: TenantRepository;
}) => {
  const allTenants = await tenantRepository.list();

  for (const tenant of allTenants) {
    const existingMaterial = await signer.loadActiveSigningKeyMaterial(tenant.id);

    if (existingMaterial === null && await (signer.canBootstrap?.(tenant.id) ?? true)) {
      await signer.ensureActiveSigningKeyMaterial(tenant.id);
    }
  }
};

class D1ClientRepository implements ClientRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  private rowToClient(row: typeof oidcClients.$inferSelect): Client {
    return {
      id: row.id,
      tenantId: row.tenantId,
      clientId: row.clientId,
      clientSecretHash: row.clientSecretHash,
      clientName: row.clientName,
      applicationType: row.applicationType as Client["applicationType"],
      grantTypes: row.grantTypes as Client["grantTypes"],
      redirectUris: row.redirectUris as Client["redirectUris"],
      responseTypes: row.responseTypes as Client["responseTypes"],
      tokenEndpointAuthMethod: row.tokenEndpointAuthMethod as Client["tokenEndpointAuthMethod"],
      trustLevel: row.trustLevel as Client["trustLevel"],
      consentPolicy: row.consentPolicy as Client["consentPolicy"],
      clientProfile: row.clientProfile as Client["clientProfile"],
      accessTokenAudience: row.accessTokenAudience,
      allowedScopes: row.allowedScopes ?? undefined,
      initiateLoginUri: row.initiateLoginUri,
      claimHookUrl: row.claimHookUrl,
      claimHookAuthHeaderName: row.claimHookAuthHeaderName,
      claimHookAuthHeaderValue: row.claimHookAuthHeaderValue,
      machineTokenTtlSeconds: row.machineTokenTtlSeconds,
      agentTokenExchangeEnabled: row.agentTokenExchangeEnabled,
      agentClaimSourceClientId: row.agentClaimSourceClientId
    };
  }

  async create(client: Client): Promise<void> {
    const now = new Date().toISOString();

    await this.db.insert(oidcClients).values({
      id: client.id,
      tenantId: client.tenantId,
      clientId: client.clientId,
      clientSecretHash: client.clientSecretHash,
      clientName: client.clientName,
      applicationType: client.applicationType,
      trustLevel: client.trustLevel,
      consentPolicy: client.consentPolicy,
      clientProfile: client.clientProfile,
      accessTokenAudience: client.accessTokenAudience,
      allowedScopes: client.allowedScopes ?? null,
      initiateLoginUri: client.initiateLoginUri ?? null,
      claimHookUrl: client.claimHookUrl ?? null,
      claimHookAuthHeaderName: client.claimHookAuthHeaderName ?? null,
      claimHookAuthHeaderValue: client.claimHookAuthHeaderValue ?? null,
      machineTokenTtlSeconds: client.machineTokenTtlSeconds ?? null,
      agentTokenExchangeEnabled: client.agentTokenExchangeEnabled ?? false,
      agentClaimSourceClientId: client.agentClaimSourceClientId ?? null,
      tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
      redirectUris: client.redirectUris,
      grantTypes: client.grantTypes,
      responseTypes: client.responseTypes,
      createdBy: "dynamic_registration",
      createdAt: now,
      updatedAt: now
    });
  }

  async update(client: Client): Promise<void> {
    const now = new Date().toISOString();
    await this.db
      .update(oidcClients)
      .set({
        clientName: client.clientName,
        applicationType: client.applicationType,
        clientProfile: client.clientProfile,
        tokenEndpointAuthMethod: client.tokenEndpointAuthMethod,
        clientSecretHash: client.clientSecretHash,
        redirectUris: client.redirectUris,
        grantTypes: client.grantTypes,
        responseTypes: client.responseTypes,
        accessTokenAudience: client.accessTokenAudience,
        allowedScopes: client.allowedScopes ?? null,
        initiateLoginUri: client.initiateLoginUri ?? null,
        claimHookUrl: client.claimHookUrl ?? null,
        claimHookAuthHeaderName: client.claimHookAuthHeaderName ?? null,
        claimHookAuthHeaderValue: client.claimHookAuthHeaderValue ?? null,
        machineTokenTtlSeconds: client.machineTokenTtlSeconds,
        agentTokenExchangeEnabled: client.agentTokenExchangeEnabled,
        agentClaimSourceClientId: client.agentClaimSourceClientId,
        updatedAt: now
      })
      .where(eq(oidcClients.clientId, client.clientId));
  }

  async deleteByClientId(clientId: string): Promise<void> {
    await this.db.delete(oidcClients).where(eq(oidcClients.clientId, clientId));
  }

  async findByClientId(clientId: string): Promise<Client | null> {
    const [row] = await this.db
      .select()
      .from(oidcClients)
      .where(eq(oidcClients.clientId, clientId))
      .limit(1);

    return row === undefined ? null : this.rowToClient(row);
  }

  async hasOtherAccessTokenAudience(audience: string, clientId: string): Promise<boolean> {
    const [row] = await this.db.select({ id: oidcClients.id }).from(oidcClients)
      .where(and(eq(oidcClients.accessTokenAudience, audience), ne(oidcClients.clientId, clientId))).limit(1);
    return row !== undefined;
  }

  async findDbClientByTenantId(tenantId: string): Promise<Client | null> {
    const [row] = await this.db
      .select()
      .from(oidcClients)
      .where(
        and(
          eq(oidcClients.tenantId, tenantId),
          eq(oidcClients.clientProfile, "db")
        )
      )
      .limit(1);

    return row === undefined ? null : this.rowToClient(row);
  }

  async listByTenantId(tenantId: string): Promise<Client[]> {
    const rows = await this.db
      .select()
      .from(oidcClients)
      .where(eq(oidcClients.tenantId, tenantId));

    return rows.map((row) => this.rowToClient(row));
  }
}

class D1AccessTokenClaimsRepository implements AccessTokenClaimsRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async createMany(claims: AccessTokenCustomClaim[]): Promise<void> {
    if (claims.length === 0) {
      return;
    }

    await this.db.insert(clientAccessTokenClaims).values(
      claims.map((claim) => ({
        id: claim.id,
        clientId: claim.clientId,
        tenantId: claim.tenantId,
        claimName: claim.claimName,
        sourceType: claim.sourceType,
        fixedValue: claim.fixedValue,
        valueType: claim.valueType ?? "string",
        userField: claim.userField,
        hookField: claim.hookField,
        createdAt: claim.createdAt,
        updatedAt: claim.updatedAt
      }))
    );
  }

  async replaceAllForClient(
    clientId: string,
    claims: AccessTokenCustomClaim[]
  ): Promise<void> {
    const deleteOp = this.db
      .delete(clientAccessTokenClaims)
      .where(eq(clientAccessTokenClaims.clientId, clientId));

    if (claims.length === 0) {
      await deleteOp;
      return;
    }

    const insertOp = this.db.insert(clientAccessTokenClaims).values(
      claims.map((claim) => ({
        id: claim.id,
        clientId: claim.clientId,
        tenantId: claim.tenantId,
        claimName: claim.claimName,
        sourceType: claim.sourceType,
        fixedValue: claim.fixedValue,
        valueType: claim.valueType ?? "string",
        userField: claim.userField,
        hookField: claim.hookField,
        createdAt: claim.createdAt,
        updatedAt: claim.updatedAt
      }))
    );

    await this.db.batch([deleteOp, insertOp]);
  }

  async listByClientId(clientId: string): Promise<AccessTokenCustomClaim[]> {
    const rows = await this.db
      .select()
      .from(clientAccessTokenClaims)
      .where(eq(clientAccessTokenClaims.clientId, clientId));

    return rows.map((row) => ({
      id: row.id,
      clientId: row.clientId,
      tenantId: row.tenantId,
      claimName: row.claimName,
      sourceType: row.sourceType as AccessTokenCustomClaim["sourceType"],
      fixedValue: row.fixedValue,
      valueType: row.valueType as AccessTokenCustomClaim["valueType"],
      userField: row.userField as AccessTokenCustomClaim["userField"],
      hookField: row.hookField,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt
    }));
  }

  async listByClientIdAndTenantId(
    clientId: string,
    tenantId: string
  ): Promise<AccessTokenCustomClaim[]> {
    const rows = await this.db
      .select()
      .from(clientAccessTokenClaims)
      .where(
        and(
          eq(clientAccessTokenClaims.clientId, clientId),
          eq(clientAccessTokenClaims.tenantId, tenantId)
        )
      );

    return rows.map((row) => ({
      id: row.id,
      clientId: row.clientId,
      tenantId: row.tenantId,
      claimName: row.claimName,
      sourceType: row.sourceType as AccessTokenCustomClaim["sourceType"],
      fixedValue: row.fixedValue,
      valueType: row.valueType as AccessTokenCustomClaim["valueType"],
      userField: row.userField as AccessTokenCustomClaim["userField"],
      hookField: row.hookField,
      createdAt: row.createdAt,
      updatedAt: row.updatedAt
    }));
  }
}

class D1LoginChallengeRepository
  implements LoginChallengeRepository, AuthenticationLoginChallengeRepository
{
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(challenge: LoginChallenge): Promise<void> {
    await this.db.insert(loginChallenges).values({
      id: challenge.id,
      tenantId: challenge.tenantId,
      issuer: challenge.issuer,
      clientId: challenge.clientId,
      authMethod: challenge.authMethod ?? null,
      redirectUri: challenge.redirectUri,
      scope: challenge.scope,
      resource: challenge.resource ?? null,
      state: challenge.state,
      codeChallenge: challenge.codeChallenge,
      codeChallengeMethod: challenge.codeChallengeMethod,
      nonce: challenge.nonce,
      tokenHash: challenge.tokenHash,
      expiresAt: challenge.expiresAt,
      consumedAt: challenge.consumedAt,
      createdAt: challenge.createdAt
    });
  }

  async consume(challengeId: string, consumedAt: string): Promise<boolean> {
    const [row] = await this.db
      .update(loginChallenges)
      .set({
        consumedAt
      })
      .where(
        and(
          eq(loginChallenges.id, challengeId),
          isNull(loginChallenges.consumedAt),
          sql`${loginChallenges.expiresAt} > ${consumedAt}`
        )
      )
      .returning({
        id: loginChallenges.id
      });

    return row !== undefined;
  }

  async findByTokenHash(tokenHash: string): Promise<LoginChallenge | null> {
    const [row] = await this.db
      .select()
      .from(loginChallenges)
      .where(
        and(
          eq(loginChallenges.tokenHash, tokenHash),
          isNull(loginChallenges.consumedAt)
        )
      )
      .limit(1);

    if (row === undefined) {
      return null;
    }

    return {
      id: row.id,
      tenantId: row.tenantId,
      issuer: row.issuer,
      clientId: row.clientId,
      authMethod: row.authMethod as LoginChallenge["authMethod"],
      redirectUri: row.redirectUri,
      scope: row.scope,
      resource: row.resource,
      state: row.state,
      codeChallenge: row.codeChallenge,
      codeChallengeMethod: row.codeChallengeMethod as LoginChallenge["codeChallengeMethod"],
      nonce: row.nonce,
      tokenHash: row.tokenHash,
      expiresAt: row.expiresAt,
      consumedAt: row.consumedAt,
      authenticatedUserId: row.authenticatedUserId,
      mfaState: row.mfaState as LoginChallenge["mfaState"],
      mfaAttemptCount: row.mfaAttemptCount,
      enrollmentAttemptCount: row.enrollmentAttemptCount,
      totpEnrollmentSecretEncrypted: row.totpEnrollmentSecretEncrypted,
      createdAt: row.createdAt
    };
  }

  async setMfaState(
    challengeId: string,
    authenticatedUserId: string,
    mfaState: LoginChallenge["mfaState"],
    authMethod?: LoginChallenge["authMethod"]
  ): Promise<void> {
    await this.db.update(loginChallenges)
      .set({
        authenticatedUserId,
        mfaState,
        ...(authMethod === undefined ? {} : { authMethod })
      })
      .where(eq(loginChallenges.id, challengeId));
  }

  async incrementMfaAttemptCount(challengeId: string): Promise<number> {
    // Atomic SQL increment — avoids read-then-write race condition under concurrent requests
    await this.db.update(loginChallenges)
      .set({ mfaAttemptCount: sql`${loginChallenges.mfaAttemptCount} + 1` })
      .where(eq(loginChallenges.id, challengeId));
    const [row] = await this.db.select({ count: loginChallenges.mfaAttemptCount })
      .from(loginChallenges).where(eq(loginChallenges.id, challengeId)).limit(1);
    return row?.count ?? 0;
  }

  async incrementEnrollmentAttemptCount(challengeId: string): Promise<number> {
    // Atomic SQL increment — avoids read-then-write race condition under concurrent requests
    await this.db.update(loginChallenges)
      .set({ enrollmentAttemptCount: sql`${loginChallenges.enrollmentAttemptCount} + 1` })
      .where(eq(loginChallenges.id, challengeId));
    const [row] = await this.db.select({ count: loginChallenges.enrollmentAttemptCount })
      .from(loginChallenges).where(eq(loginChallenges.id, challengeId)).limit(1);
    return row?.count ?? 0;
  }

  async satisfyMfa(challengeId: string): Promise<void> {
    await this.db.update(loginChallenges).set({ mfaState: "satisfied" })
      .where(eq(loginChallenges.id, challengeId));
  }

  async setTotpEnrollmentSecret(challengeId: string, secretEncrypted: string): Promise<void> {
    await this.db.update(loginChallenges).set({ totpEnrollmentSecretEncrypted: secretEncrypted })
      .where(eq(loginChallenges.id, challengeId));
  }

  async completeEnrollment(challengeId: string): Promise<void> {
    await this.db.update(loginChallenges)
      .set({ mfaState: "satisfied", totpEnrollmentSecretEncrypted: null })
      .where(eq(loginChallenges.id, challengeId));
  }
}

class D1AuthorizationCodeRepository implements AuthorizationCodeRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(code: AuthorizationCode): Promise<void> {
    await this.db.insert(authorizationCodes).values({
      id: code.id,
      tenantId: code.tenantId,
      issuer: code.issuer,
      clientId: code.clientId,
      authMethod: code.authMethod ?? null,
      userId: code.userId,
      redirectUri: code.redirectUri,
      scope: code.scope,
      resource: code.resource ?? null,
      nonce: code.nonce,
      codeChallenge: code.codeChallenge,
      codeChallengeMethod: code.codeChallengeMethod,
      tokenHash: code.tokenHash,
      expiresAt: code.expiresAt,
      consumedAt: code.consumedAt,
      browserSessionId: code.browserSessionId ?? null,
      createdAt: code.createdAt
    });
  }

  async findByTokenHash(tokenHash: string): Promise<AuthorizationCode | null> {
    const [row] = await this.db
      .select()
      .from(authorizationCodes)
      .where(
        and(
          eq(authorizationCodes.tokenHash, tokenHash),
          isNull(authorizationCodes.consumedAt)
        )
      )
      .limit(1);

    if (row === undefined) {
      return null;
    }

    return {
      id: row.id,
      tenantId: row.tenantId,
      issuer: row.issuer,
      clientId: row.clientId,
      authMethod: row.authMethod as AuthorizationCode["authMethod"],
      userId: row.userId,
      redirectUri: row.redirectUri,
      scope: row.scope,
      resource: row.resource,
      nonce: row.nonce,
      codeChallenge: row.codeChallenge,
      codeChallengeMethod: row.codeChallengeMethod as AuthorizationCode["codeChallengeMethod"],
      tokenHash: row.tokenHash,
      expiresAt: row.expiresAt,
      consumedAt: row.consumedAt,
      browserSessionId: row.browserSessionId,
      createdAt: row.createdAt
    };
  }

  async consumeById(id: string, consumedAt: string): Promise<boolean> {
    const [row] = await this.db
      .update(authorizationCodes)
      .set({
        consumedAt
      })
      .where(
        and(
          eq(authorizationCodes.id, id),
          isNull(authorizationCodes.consumedAt)
        )
      )
      .returning({ id: authorizationCodes.id });

    return row !== undefined;
  }
}

class D1ConsentChallengeRepository implements ConsentChallengeRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(challenge: ConsentChallenge): Promise<void> {
    await this.db.insert(consentChallenges).values({
      id: challenge.id,
      tenantId: challenge.tenantId,
      issuer: challenge.issuer,
      clientId: challenge.clientId,
      userId: challenge.userId,
      redirectUri: challenge.redirectUri,
      scope: challenge.scope,
      resource: challenge.resource,
      state: challenge.state,
      nonce: challenge.nonce,
      codeChallenge: challenge.codeChallenge,
      codeChallengeMethod: challenge.codeChallengeMethod,
      tokenHash: challenge.tokenHash,
      expiresAt: challenge.expiresAt,
      consumedAt: challenge.consumedAt,
      createdAt: challenge.createdAt
    });
  }

  async findActiveByTokenHash(tokenHash: string): Promise<ConsentChallenge | null> {
    const now = new Date().toISOString();
    const [row] = await this.db
      .select()
      .from(consentChallenges)
      .where(
        and(
          eq(consentChallenges.tokenHash, tokenHash),
          isNull(consentChallenges.consumedAt),
          sql`${consentChallenges.expiresAt} > ${now}`
        )
      )
      .limit(1);

    if (row === undefined) {
      return null;
    }

    return {
      id: row.id,
      tenantId: row.tenantId,
      issuer: row.issuer,
      clientId: row.clientId,
      userId: row.userId,
      redirectUri: row.redirectUri,
      scope: row.scope,
      resource: row.resource,
      state: row.state,
      nonce: row.nonce,
      codeChallenge: row.codeChallenge,
      codeChallengeMethod: row.codeChallengeMethod as ConsentChallenge["codeChallengeMethod"],
      tokenHash: row.tokenHash,
      expiresAt: row.expiresAt,
      consumedAt: row.consumedAt,
      createdAt: row.createdAt
    };
  }

  async consumeById(id: string, consumedAt: string): Promise<boolean> {
    const [row] = await this.db
      .update(consentChallenges)
      .set({ consumedAt })
      .where(
        and(
          eq(consentChallenges.id, id),
          isNull(consentChallenges.consumedAt),
          sql`${consentChallenges.expiresAt} > ${consumedAt}`
        )
      )
      .returning({ id: consentChallenges.id });

    return row !== undefined;
  }
}

const mapServicePrincipalRow = (row: {
  id: string;
  label: string;
  tokenHash: string;
  scopes: string[];
  status: string;
  createdAt: string;
  revokedAt: string | null;
  createdBy: string;
}): AdminServicePrincipal => ({
  id: row.id,
  label: row.label,
  tokenHash: row.tokenHash,
  scopes: row.scopes as AdminServicePrincipal["scopes"],
  status: row.status as AdminServicePrincipal["status"],
  createdAt: row.createdAt,
  revokedAt: row.revokedAt,
  createdBy: row.createdBy
});

class D1KvAdminRepository implements AdminRepository {
  constructor(
    private readonly db: ReturnType<typeof drizzle>,
    private readonly sessionsKv: KVNamespace
  ) {}

  async createSession(session: AdminSession): Promise<void> {
    const expirationTtl = Math.max(
      60,
      Math.ceil((new Date(session.expiresAt).getTime() - Date.now()) / 1000)
    );

    await this.sessionsKv.put(`${adminSessionPrefix}${session.sessionTokenHash}`, JSON.stringify(session), {
      expirationTtl
    });
  }

  async findSessionByTokenHash(sessionTokenHash: string): Promise<AdminSession | null> {
    const raw = await this.sessionsKv.get(`${adminSessionPrefix}${sessionTokenHash}`);

    return raw === null ? null : (JSON.parse(raw) as AdminSession);
  }

  async findUserByEmail(email: string): Promise<AdminUser | null> {
    const [row] = await this.db
      .select()
      .from(adminUsers)
      .where(eq(adminUsers.email, email))
      .limit(1);

    return row === undefined
      ? null
      : {
          id: row.id,
          email: row.email,
          status: row.status as AdminUser["status"]
        };
  }

  async createServicePrincipal(principal: AdminServicePrincipal): Promise<void> {
    await this.db.insert(adminServicePrincipals).values({
      id: principal.id,
      label: principal.label,
      tokenHash: principal.tokenHash,
      scopes: principal.scopes,
      status: principal.status,
      createdAt: principal.createdAt,
      revokedAt: principal.revokedAt,
      createdBy: principal.createdBy
    });
  }

  async findServicePrincipalByTokenHash(
    tokenHash: string
  ): Promise<AdminServicePrincipal | null> {
    const [row] = await this.db
      .select()
      .from(adminServicePrincipals)
      .where(eq(adminServicePrincipals.tokenHash, tokenHash))
      .limit(1);

    return row === undefined ? null : mapServicePrincipalRow(row);
  }

  async findServicePrincipalById(id: string): Promise<AdminServicePrincipal | null> {
    const [row] = await this.db
      .select()
      .from(adminServicePrincipals)
      .where(eq(adminServicePrincipals.id, id))
      .limit(1);

    return row === undefined ? null : mapServicePrincipalRow(row);
  }

  async listServicePrincipals(): Promise<AdminServicePrincipal[]> {
    const rows = await this.db.select().from(adminServicePrincipals);
    return rows.map(mapServicePrincipalRow);
  }

  async revokeServicePrincipal(
    id: string,
    revokedAt: string
  ): Promise<AdminServicePrincipal | null> {
    const existing = await this.findServicePrincipalById(id);
    if (existing === null) {
      return null;
    }

    await this.db
      .update(adminServicePrincipals)
      .set({
        status: "revoked",
        revokedAt
      })
      .where(eq(adminServicePrincipals.id, id));

    return {
      ...existing,
      status: "revoked",
      revokedAt
    };
  }
}

class D1AuditRepository implements AuditRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async record(event: AuditEvent): Promise<void> {
    await this.db.insert(auditEvents).values({
      id: event.id,
      actorType: event.actorType,
      actorId: event.actorId,
      tenantId: event.tenantId,
      eventType: event.eventType,
      targetType: event.targetType,
      targetId: event.targetId,
      payload: event.payload,
      occurredAt: event.occurredAt
    });
  }
}

const toUser = (row: typeof users.$inferSelect): User => ({
  id: row.id,
  tenantId: row.tenantId,
  email: row.email,
  emailVerified: row.emailVerified,
  username: row.username,
  displayName: row.displayName,
  status: row.status as User["status"],
  expiresAt: row.expiresAt,
  testOrigin: row.testOrigin,
  createdByPrincipal: row.createdByPrincipal,
  kind: row.kind as User["kind"],
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

const toInvitation = (row: typeof userInvitations.$inferSelect): UserInvitation => ({
  id: row.id,
  tenantId: row.tenantId,
  userId: row.userId,
  tokenHash: row.tokenHash,
  purpose: row.purpose as UserInvitation["purpose"],
  expiresAt: row.expiresAt,
  consumedAt: row.consumedAt,
  createdAt: row.createdAt
});

const toPasswordCredential = (
  row: typeof userPasswordCredentials.$inferSelect
): PasswordCredential => ({
  id: row.id,
  tenantId: row.tenantId,
  userId: row.userId,
  passwordHash: row.passwordHash,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

const toClientAuthMethodPolicy = (
  row: typeof clientAuthMethodPolicies.$inferSelect
): ClientAuthMethodPolicy => ({
  clientId: row.clientId,
  tenantId: row.tenantId,
  password: {
    enabled: row.passwordEnabled,
    allowRegistration: row.passwordAllowRegistration,
    tokenTtlSeconds: row.passwordTokenTtlSeconds
  },
  emailMagicLink: {
    enabled: row.magicLinkEnabled,
    allowRegistration: row.magicLinkAllowRegistration,
    tokenTtlSeconds: row.magicLinkTokenTtlSeconds
  },
  passkey: {
    enabled: row.passkeyEnabled,
    allowRegistration: row.passkeyAllowRegistration,
    tokenTtlSeconds: row.passkeyTokenTtlSeconds
  },
  google: { enabled: row.googleEnabled, tokenTtlSeconds: row.googleTokenTtlSeconds },
  apple: { enabled: row.appleEnabled, tokenTtlSeconds: row.appleTokenTtlSeconds },
  facebook: { enabled: row.facebookEnabled, tokenTtlSeconds: row.facebookTokenTtlSeconds },
  wechat: { enabled: row.wechatEnabled, tokenTtlSeconds: row.wechatTokenTtlSeconds },
  mfaRequired: row.mfaRequired
});

const isConstraintConflictError = (error: unknown) =>
  error instanceof Error &&
  error.message.toLowerCase().includes("constraint failed");

export class D1UserRepository implements UserRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async activateUserByInvitationToken({
    createPasswordHash,
    expectedEmail,
    now,
    tokenHash
  }: ActivateUserByInvitationTokenInput): Promise<ActivateUserByInvitationTokenResult> {
    const [invitationRow] = await this.db
      .select()
      .from(userInvitations)
      .where(and(eq(userInvitations.tokenHash, tokenHash), eq(userInvitations.purpose, "account_activation")))
      .limit(1);

    if (invitationRow === undefined) {
      return { kind: "not_found" };
    }

    if (invitationRow.consumedAt !== null) {
      return { kind: "already_used" };
    }

    if (new Date(invitationRow.expiresAt).getTime() <= now.getTime()) {
      return { kind: "expired" };
    }

    const [[userRow], [credentialRow]] = await this.db.batch([
      this.db
        .select()
        .from(users)
        .where(and(eq(users.tenantId, invitationRow.tenantId), eq(users.id, invitationRow.userId)))
        .limit(1),
      this.db
        .select()
        .from(userPasswordCredentials)
        .where(
          and(
            eq(userPasswordCredentials.tenantId, invitationRow.tenantId),
            eq(userPasswordCredentials.userId, invitationRow.userId)
          )
        )
        .limit(1)
    ]);

    if (userRow === undefined) {
      return { kind: "not_found" };
    }

    if (userRow.email.trim().toLowerCase() !== expectedEmail.trim().toLowerCase()) {
      return { kind: "email_mismatch" };
    }

    if (userRow.status === "disabled") {
      return { kind: "user_disabled" };
    }

    if (userRow.status !== "provisioned" || credentialRow !== undefined) {
      return { kind: "already_initialized" };
    }

    try {
      const updatedAt = now.toISOString();
      const passwordHash = await createPasswordHash();
      const credential: PasswordCredential = {
        id: crypto.randomUUID(),
        tenantId: invitationRow.tenantId,
        userId: invitationRow.userId,
        passwordHash,
        createdAt: updatedAt,
        updatedAt
      };

      await this.db.batch([
        this.db
          .update(userInvitations)
          .set({ consumedAt: updatedAt })
          .where(eq(userInvitations.id, invitationRow.id)),
        this.db
          .update(users)
          .set({
            emailVerified: true,
            status: "active",
            updatedAt
          })
          .where(and(eq(users.tenantId, invitationRow.tenantId), eq(users.id, invitationRow.userId))),
        this.db.insert(userPasswordCredentials).values({
          id: credential.id,
          tenantId: credential.tenantId,
          userId: credential.userId,
          passwordHash: credential.passwordHash,
          createdAt: credential.createdAt,
          updatedAt: credential.updatedAt
        })
      ]);

      return {
        kind: "activated",
        invitation: {
          ...toInvitation(invitationRow),
          consumedAt: updatedAt
        },
        user: {
          ...toUser(userRow),
          emailVerified: true,
          status: "active",
          updatedAt
        },
        credential
      };
    } catch (error) {
      // Re-check state to give a precise error for concurrent activation
      const [[latestInvitationRow], [latestUserRow], [latestCredentialRow]] = await this.db.batch([
        this.db
          .select()
          .from(userInvitations)
          .where(eq(userInvitations.id, invitationRow.id))
          .limit(1),
        this.db
          .select()
          .from(users)
          .where(and(eq(users.tenantId, invitationRow.tenantId), eq(users.id, invitationRow.userId)))
          .limit(1),
        this.db
          .select()
          .from(userPasswordCredentials)
          .where(
            and(
              eq(userPasswordCredentials.tenantId, invitationRow.tenantId),
              eq(userPasswordCredentials.userId, invitationRow.userId)
            )
          )
          .limit(1)
      ]);

      if (latestInvitationRow !== undefined && latestInvitationRow.consumedAt !== null) {
        return { kind: "already_used" };
      }

      if (latestUserRow === undefined) {
        return { kind: "not_found" };
      }

      if (latestUserRow.status === "disabled") {
        return { kind: "user_disabled" };
      }

      if (latestUserRow.status !== "provisioned" || latestCredentialRow !== undefined) {
        return { kind: "already_initialized" };
      }

      if (isConstraintConflictError(error)) {
        return { kind: "already_initialized" };
      }

      throw error;
    }
  }

  async createAgentUser({ user }: CreateAgentUserInput): Promise<void> {
    await this.db.insert(users).values({
      id: user.id,
      tenantId: user.tenantId,
      email: user.email,
      emailVerified: user.emailVerified,
      username: user.username,
      displayName: user.displayName,
      status: user.status,
      testOrigin: user.testOrigin ?? null,
      createdByPrincipal: user.createdByPrincipal ?? null,
      kind: "agent",
      createdAt: user.createdAt,
      updatedAt: user.updatedAt
    });
  }

  async createProvisionedUserWithInvitation({
    cancellation,
    invitation,
    user
  }: CreateProvisionedUserWithInvitationInput): Promise<void> {
    const insertUser = this.db.insert(users).values({
      id: user.id,
      tenantId: user.tenantId,
      email: user.email,
      emailVerified: user.emailVerified,
      username: user.username,
      displayName: user.displayName,
      status: user.status,
      testOrigin: user.testOrigin ?? null,
      createdByPrincipal: user.createdByPrincipal ?? null,
      kind: user.kind ?? "human",
      createdAt: user.createdAt,
      updatedAt: user.updatedAt
    });
    const insertInvitations = this.db.insert(userInvitations).values(cancellation ? [invitation, cancellation] : [invitation]);
    // The proof reserves a single attempt whether provision or cancel reaches D1 first.
    await this.db.batch(cancellation
      ? [this.db.insert(userProvisionProofs).values({ tenantId: user.tenantId, tokenHash: cancellation.tokenHash }),
          insertUser, insertInvitations]
      : [insertUser, insertInvitations]);
  }

  async cancelProvisionedUser(tenantId: string, tokenHash: string) {
    const proof = this.db.select({ userId: userInvitations.userId }).from(userInvitations).where(and(
      eq(userInvitations.tenantId, tenantId),
      eq(userInvitations.tokenHash, tokenHash),
      eq(userInvitations.purpose, "provision_cancellation")
    ));
    const [[reserved], [deleted], [remaining]] = await this.db.batch([
      this.db.insert(userProvisionProofs).values({ tenantId, tokenHash }).onConflictDoNothing()
        .returning({ tenantId: userProvisionProofs.tenantId }),
      this.db.delete(users).where(and(
        eq(users.tenantId, tenantId),
        eq(users.id, proof),
        eq(users.kind, "human"),
        inArray(users.status, ["provisioned", "disabled"]),
        eq(users.emailVerified, false)
      )).returning({ id: users.id }),
      proof.limit(1)
    ]);
    if (deleted) return { userId: deleted.id };
    return remaining ? "not_provisioned" as const : reserved ? "reserved" as const : "absent" as const;
  }

  async cancelProvisionedUserById(tenantId: string, userId: string) {
    const [deleted] = await this.db.delete(users).where(and(
      eq(users.tenantId, tenantId),
      eq(users.id, userId),
      eq(users.kind, "human"),
      inArray(users.status, ["provisioned", "disabled"]),
      eq(users.emailVerified, false)
    )).returning({ id: users.id });
    if (deleted) return { userId: deleted.id };
    const [existing] = await this.db.select({ id: users.id }).from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.id, userId))).limit(1);
    return existing ? "not_provisioned" as const : "absent" as const;
  }

  async hasUnconsumedInvitation(tenantId: string, userId: string) {
    const [row] = await this.db.select({ id: userInvitations.id }).from(userInvitations)
      .where(and(eq(userInvitations.tenantId, tenantId), eq(userInvitations.userId, userId),
        eq(userInvitations.purpose, "account_activation"), isNull(userInvitations.consumedAt))).limit(1);
    return !!row;
  }

  async findActivationInvitation(tenantId: string, userId: string, tokenHash: string) {
    const [invitation] = await this.db
      .select({ expiresAt: userInvitations.expiresAt, consumedAt: userInvitations.consumedAt })
      .from(userInvitations)
      .where(and(
        eq(userInvitations.tenantId, tenantId),
        eq(userInvitations.userId, userId),
        eq(userInvitations.tokenHash, tokenHash),
        eq(userInvitations.purpose, "account_activation")
      ))
      .limit(1);
    return invitation ?? null;
  }

  async findAuthMethodPolicyByTenantId(tenantId: string): Promise<TenantAuthMethodPolicy | null> {
    const [row] = await this.db
      .select()
      .from(tenantAuthMethodPolicies)
      .where(eq(tenantAuthMethodPolicies.tenantId, tenantId))
      .limit(1);

    return row === undefined
      ? null
      : {
          tenantId: row.tenantId,
          password: {
            enabled: row.passwordEnabled
          },
          emailMagicLink: {
            enabled: row.emailMagicLinkEnabled
          },
          passkey: {
            enabled: row.passkeyEnabled
          }
        };
  }

  async findPasswordCredentialByUserId(
    tenantId: string,
    userId: string
  ): Promise<PasswordCredential | null> {
    const [row] = await this.db
      .select()
      .from(userPasswordCredentials)
      .where(and(eq(userPasswordCredentials.tenantId, tenantId), eq(userPasswordCredentials.userId, userId)))
      .limit(1);

    return row === undefined ? null : toPasswordCredential(row);
  }

  async findUserByEmail(tenantId: string, email: string): Promise<User | null> {
    const [row] = await this.db
      .select()
      .from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.email, email)))
      .limit(1);

    return row === undefined ? null : toUser(row);
  }

  async findUserById(tenantId: string, userId: string): Promise<User | null> {
    const [row] = await this.db
      .select()
      .from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.id, userId)))
      .limit(1);

    return row === undefined ? null : toUser(row);
  }

  async findUserByUsername(tenantId: string, username: string): Promise<User | null> {
    const [row] = await this.db
      .select()
      .from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.username, username)))
      .limit(1);

    return row === undefined ? null : toUser(row);
  }

  async listByTenantId(tenantId: string): Promise<User[]> {
    const rows = await this.db
      .select()
      .from(users)
      .where(eq(users.tenantId, tenantId));

    return rows.map((row) => toUser(row));
  }

  async reissueActivationInvitation({
    invitation,
    now,
    tenantId,
    userId
  }: ReissueActivationInvitationInput): Promise<ReissueActivationInvitationResult> {
    const [userRow] = await this.db
      .select()
      .from(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.id, userId)))
      .limit(1);

    if (userRow === undefined) {
      return { kind: "not_found" };
    }

    if (userRow.status !== "provisioned") {
      return { kind: "not_provisioned" };
    }

    const nowIso = now.toISOString();

    await this.db.batch([
      this.db
        .update(userInvitations)
        .set({ expiresAt: nowIso })
        .where(
          and(
            eq(userInvitations.tenantId, tenantId),
            eq(userInvitations.userId, userId),
            eq(userInvitations.purpose, "account_activation"),
            isNull(userInvitations.consumedAt)
          )
        ),
      this.db.insert(userInvitations).values({
        id: invitation.id,
        tenantId: invitation.tenantId,
        userId: invitation.userId,
        tokenHash: invitation.tokenHash,
        purpose: invitation.purpose,
        expiresAt: invitation.expiresAt,
        consumedAt: invitation.consumedAt,
        createdAt: invitation.createdAt
      })
    ]);

    return {
      kind: "reissued",
      user: toUser(userRow)
    };
  }

  async disableMatchingTestKitUser(tenantId: string, id: string, creator: string, email: string): Promise<boolean> {
    const guard = and(eq(users.tenantId, tenantId), eq(users.id, id), eq(users.createdByPrincipal, creator),
      eq(users.testOrigin, "test-kit"), eq(users.kind, "human"), eq(users.email, email));
    const changed = await this.db.update(users).set({ status: "disabled", updatedAt: new Date().toISOString() })
      .where(and(guard, inArray(users.status, ["active", "provisioned"]))).returning({ id: users.id });
    if (changed.length === 1) return true;
    const same = await this.db.select({ id: users.id }).from(users).where(and(guard, eq(users.status, "disabled"))).limit(1);
    return same.length === 1;
  }

  async updateUser(user: User): Promise<void> {
    await this.db
      .update(users)
      .set({
        email: user.email,
        emailVerified: user.emailVerified,
        username: user.username,
        displayName: user.displayName,
        status: user.status,
        kind: user.kind,
        updatedAt: user.updatedAt
      })
      .where(and(eq(users.tenantId, user.tenantId), eq(users.id, user.id)));
  }

  async upsertPasswordCredential(credential: PasswordCredential): Promise<void> {
    await this.db
      .insert(userPasswordCredentials)
      .values({
        id: credential.id,
        tenantId: credential.tenantId,
        userId: credential.userId,
        passwordHash: credential.passwordHash,
        createdAt: credential.createdAt,
        updatedAt: credential.updatedAt
      })
      .onConflictDoUpdate({
        target: userPasswordCredentials.userId,
        set: {
          passwordHash: credential.passwordHash,
          updatedAt: credential.updatedAt
        }
      });
  }
}

class KvRegistrationAccessTokenRepository
  implements RegistrationAccessTokenRepository
{
  constructor(private readonly kv: KVNamespace) {}

  async findByTokenHash(tokenHash: string): Promise<RegistrationAccessTokenRecord | null> {
    const raw = await this.kv.get(`${registrationTokenPrefix}${tokenHash}`);
    if (raw === null) return null;

    try {
      const parsed = JSON.parse(raw) as Partial<RegistrationAccessTokenRecord>;
      if (
        typeof parsed.clientId !== "string" ||
        typeof parsed.expiresAt !== "string" ||
        typeof parsed.issuer !== "string" ||
        typeof parsed.tenantId !== "string" ||
        typeof parsed.tokenHash !== "string" ||
        parsed.tokenHash !== tokenHash
      ) {
        return null;
      }
      if (new Date(parsed.expiresAt).getTime() <= Date.now()) {
        await this.kv.delete(`${registrationTokenPrefix}${tokenHash}`);
        return null;
      }
      return parsed as RegistrationAccessTokenRecord;
    } catch {
      return null;
    }
  }

  async deleteByTokenHash(tokenHash: string): Promise<void> {
    await this.kv.delete(`${registrationTokenPrefix}${tokenHash}`);
  }

  async store(record: {
    clientId: string;
    expiresAt: string;
    issuer: string;
    tenantId: string;
    tokenHash: string;
  }): Promise<void> {
    const expirationTtl = Math.max(
      60,
      Math.ceil((new Date(record.expiresAt).getTime() - Date.now()) / 1000)
    );

    await this.kv.put(`${registrationTokenPrefix}${record.tokenHash}`, JSON.stringify(record), {
      expirationTtl
    });
  }
}

class D1ClientAuthMethodPolicyRepository implements ClientAuthMethodPolicyRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(policy: ClientAuthMethodPolicy): Promise<void> {
    const now = new Date().toISOString();
    await this.db.insert(clientAuthMethodPolicies).values({
      clientId: policy.clientId,
      tenantId: policy.tenantId,
      passwordEnabled: policy.password.enabled,
      passwordAllowRegistration: policy.password.allowRegistration,
      passwordTokenTtlSeconds: policy.password.tokenTtlSeconds ?? 3600,
      magicLinkEnabled: policy.emailMagicLink.enabled,
      magicLinkAllowRegistration: policy.emailMagicLink.allowRegistration,
      magicLinkTokenTtlSeconds: policy.emailMagicLink.tokenTtlSeconds ?? 3600,
      passkeyEnabled: policy.passkey.enabled,
      passkeyAllowRegistration: policy.passkey.allowRegistration,
      passkeyTokenTtlSeconds: policy.passkey.tokenTtlSeconds ?? 3600,
      googleEnabled: policy.google.enabled,
      googleTokenTtlSeconds: policy.google.tokenTtlSeconds ?? 3600,
      appleEnabled: policy.apple.enabled,
      appleTokenTtlSeconds: policy.apple.tokenTtlSeconds ?? 3600,
      facebookEnabled: policy.facebook.enabled,
      facebookTokenTtlSeconds: policy.facebook.tokenTtlSeconds ?? 3600,
      wechatEnabled: policy.wechat.enabled,
      wechatTokenTtlSeconds: policy.wechat.tokenTtlSeconds ?? 3600,
      mfaRequired: policy.mfaRequired,
      createdAt: now,
      updatedAt: now
    });
  }

  async findByClientId(clientId: string): Promise<ClientAuthMethodPolicy | null> {
    const [row] = await this.db
      .select()
      .from(clientAuthMethodPolicies)
      .where(eq(clientAuthMethodPolicies.clientId, clientId))
      .limit(1);
    return row === undefined ? null : toClientAuthMethodPolicy(row);
  }

  async update(policy: ClientAuthMethodPolicy): Promise<void> {
    const now = new Date().toISOString();
    await this.db
      .update(clientAuthMethodPolicies)
      .set({
        passwordEnabled: policy.password.enabled,
        passwordAllowRegistration: policy.password.allowRegistration,
        passwordTokenTtlSeconds: policy.password.tokenTtlSeconds ?? 3600,
        magicLinkEnabled: policy.emailMagicLink.enabled,
        magicLinkAllowRegistration: policy.emailMagicLink.allowRegistration,
        magicLinkTokenTtlSeconds: policy.emailMagicLink.tokenTtlSeconds ?? 3600,
        passkeyEnabled: policy.passkey.enabled,
        passkeyAllowRegistration: policy.passkey.allowRegistration,
        passkeyTokenTtlSeconds: policy.passkey.tokenTtlSeconds ?? 3600,
        googleEnabled: policy.google.enabled,
        googleTokenTtlSeconds: policy.google.tokenTtlSeconds ?? 3600,
        appleEnabled: policy.apple.enabled,
        appleTokenTtlSeconds: policy.apple.tokenTtlSeconds ?? 3600,
        facebookEnabled: policy.facebook.enabled,
        facebookTokenTtlSeconds: policy.facebook.tokenTtlSeconds ?? 3600,
        wechatEnabled: policy.wechat.enabled,
        wechatTokenTtlSeconds: policy.wechat.tokenTtlSeconds ?? 3600,
        mfaRequired: policy.mfaRequired,
        updatedAt: now
      })
      .where(eq(clientAuthMethodPolicies.clientId, policy.clientId));
  }
}

export class D1RefreshTokenRepository implements RefreshTokenRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(record: RefreshTokenRecord): Promise<void> {
    await this.db.insert(refreshTokens).values({
      id: record.id,
      tenantId: record.tenantId,
      issuer: record.issuer,
      clientId: record.clientId,
      userId: record.userId,
      scope: record.scope,
      resource: record.resource ?? null,
      authMethod: record.authMethod,
      tokenHash: record.tokenHash,
      absoluteExpiresAt: record.absoluteExpiresAt,
      consumedAt: record.consumedAt,
      parentTokenId: record.parentTokenId,
      remoteGrantId: record.remoteGrantId ?? null,
      replacedByTokenId: record.replacedByTokenId,
      rotatedResponseSealed: record.rotatedResponseSealed ?? null,
      browserSessionId: record.browserSessionId ?? null,
      createdAt: record.createdAt
    });
  }

  async findActiveByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const [row] = await this.db
      .select()
      .from(refreshTokens)
      .where(
        and(eq(refreshTokens.tokenHash, tokenHash), isNull(refreshTokens.consumedAt))
      )
      .limit(1);

    if (row === undefined) {
      return null;
    }

    return {
      id: row.id,
      tenantId: row.tenantId,
      issuer: row.issuer,
      clientId: row.clientId,
      userId: row.userId,
      scope: row.scope,
      resource: row.resource,
      authMethod: row.authMethod as RefreshTokenRecord["authMethod"],
      tokenHash: row.tokenHash,
      absoluteExpiresAt: row.absoluteExpiresAt,
      remoteGrantId: row.remoteGrantId,
      consumedAt: row.consumedAt,
      parentTokenId: row.parentTokenId,
      replacedByTokenId: row.replacedByTokenId,
      rotatedResponseSealed: row.rotatedResponseSealed,
      browserSessionId: row.browserSessionId,
      createdAt: row.createdAt
    };
  }

  async findAnyByTokenHash(tokenHash: string): Promise<RefreshTokenRecord | null> {
    const [row] = await this.db
      .select()
      .from(refreshTokens)
      .where(eq(refreshTokens.tokenHash, tokenHash))
      .limit(1);
    if (row === undefined) return null;
    return {
      id: row.id, tenantId: row.tenantId, issuer: row.issuer, clientId: row.clientId,
      userId: row.userId, scope: row.scope, resource: row.resource,
      authMethod: row.authMethod as RefreshTokenRecord["authMethod"],
      tokenHash: row.tokenHash, absoluteExpiresAt: row.absoluteExpiresAt,
      remoteGrantId: row.remoteGrantId, consumedAt: row.consumedAt,
      parentTokenId: row.parentTokenId, replacedByTokenId: row.replacedByTokenId,
      rotatedResponseSealed: row.rotatedResponseSealed,
      browserSessionId: row.browserSessionId,
      createdAt: row.createdAt
    };
  }

  async findById(id: string): Promise<RefreshTokenRecord | null> {
    const [row] = await this.db
      .select()
      .from(refreshTokens)
      .where(eq(refreshTokens.id, id))
      .limit(1);
    if (row === undefined) return null;
    return {
      id: row.id, tenantId: row.tenantId, issuer: row.issuer, clientId: row.clientId,
      userId: row.userId, scope: row.scope, resource: row.resource,
      authMethod: row.authMethod as RefreshTokenRecord["authMethod"],
      tokenHash: row.tokenHash, absoluteExpiresAt: row.absoluteExpiresAt,
      remoteGrantId: row.remoteGrantId, consumedAt: row.consumedAt,
      parentTokenId: row.parentTokenId, replacedByTokenId: row.replacedByTokenId,
      rotatedResponseSealed: row.rotatedResponseSealed,
      browserSessionId: row.browserSessionId,
      createdAt: row.createdAt
    };
  }

  async consume(
    id: string,
    consumedAt: string,
    replacedByTokenId: string | null = null,
    rotatedResponseSealed: string | null = null
  ): Promise<boolean> {
    const [row] = await this.db
      .update(refreshTokens)
      .set({
        consumedAt,
        replacedByTokenId,
        rotatedResponseSealed
      })
      .where(and(eq(refreshTokens.id, id), isNull(refreshTokens.consumedAt)))
      .returning({ id: refreshTokens.id });

    return row !== undefined;
  }

  async consumeActiveByBrowserSessionId(
    tenantId: string,
    browserSessionId: string,
    consumedAt: string
  ): Promise<number> {
    const rows = await this.db
      .update(refreshTokens)
      .set({ consumedAt, replacedByTokenId: null, rotatedResponseSealed: null })
      .where(
        and(
          eq(refreshTokens.tenantId, tenantId),
          eq(refreshTokens.browserSessionId, browserSessionId),
          isNull(refreshTokens.consumedAt)
        )
      )
      .returning({ id: refreshTokens.id });
    return rows.length;
  }

  async consumeActiveByUserId(
    tenantId: string,
    userId: string,
    consumedAt: string
  ): Promise<number> {
    const rows = await this.db
      .update(refreshTokens)
      .set({ consumedAt, replacedByTokenId: null, rotatedResponseSealed: null })
      .where(
        and(
          eq(refreshTokens.tenantId, tenantId),
          eq(refreshTokens.userId, userId),
          isNull(refreshTokens.consumedAt)
        )
      )
      .returning({ id: refreshTokens.id });
    return rows.length;
  }
}

class D1AccessTokenRevocationRepository implements AccessTokenRevocationRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async revoke(record: AccessTokenRevocationRecord): Promise<void> {
    await this.db
      .insert(accessTokenRevocations)
      .values({
        id: record.id,
        tenantId: record.tenantId,
        clientId: record.clientId,
        tokenHash: record.tokenHash,
        expiresAt: record.expiresAt,
        revokedAt: record.revokedAt
      })
      .onConflictDoNothing({ target: accessTokenRevocations.tokenHash });
  }

  async isRevoked(tokenHash: string): Promise<boolean> {
    const [row] = await this.db
      .select({ id: accessTokenRevocations.id })
      .from(accessTokenRevocations)
      .where(eq(accessTokenRevocations.tokenHash, tokenHash))
      .limit(1);
    return row !== undefined;
  }
}

export class D1TotpRepository implements TotpRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(credential: TotpCredential): Promise<void> {
    await this.db.insert(totpCredentials).values({
      id: credential.id,
      tenantId: credential.tenantId,
      userId: credential.userId,
      secretEncrypted: credential.secretEncrypted,
      algorithm: credential.algorithm,
      digits: credential.digits,
      period: credential.period,
      lastUsedWindow: credential.lastUsedWindow,
      enrolledAt: credential.enrolledAt,
      createdAt: credential.createdAt
    });
  }

  async findByTenantAndUser(tenantId: string, userId: string): Promise<TotpCredential | null> {
    const [row] = await this.db
      .select()
      .from(totpCredentials)
      .where(
        and(
          eq(totpCredentials.tenantId, tenantId),
          eq(totpCredentials.userId, userId)
        )
      )
      .limit(1);
    if (row === undefined) return null;
    return {
      id: row.id,
      tenantId: row.tenantId,
      userId: row.userId,
      secretEncrypted: row.secretEncrypted,
      algorithm: row.algorithm,
      digits: row.digits,
      period: row.period,
      lastUsedWindow: row.lastUsedWindow,
      enrolledAt: row.enrolledAt,
      createdAt: row.createdAt
    };
  }

  async updateLastUsedWindow(id: string, lastUsedWindow: number): Promise<void> {
    await this.db
      .update(totpCredentials)
      .set({ lastUsedWindow })
      .where(eq(totpCredentials.id, id));
  }
}

export class D1MfaPasskeyChallengeRepository implements MfaPasskeyChallengeRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async create(challenge: MfaPasskeyChallenge): Promise<void> {
    await this.db.insert(mfaPasskeyChallenges).values({
      id: challenge.id,
      tenantId: challenge.tenantId,
      loginChallengeId: challenge.loginChallengeId,
      challengeHash: challenge.challengeHash,
      expiresAt: challenge.expiresAt,
      consumedAt: challenge.consumedAt,
      createdAt: challenge.createdAt
    });
  }

  async consumeByChallengeHash(
    challengeHash: string,
    consumedAt: string,
    now: string
  ): Promise<MfaPasskeyChallenge | null> {
    const result = await this.db
      .update(mfaPasskeyChallenges)
      .set({ consumedAt })
      .where(
        and(
          eq(mfaPasskeyChallenges.challengeHash, challengeHash),
          isNull(mfaPasskeyChallenges.consumedAt),
          sql`${mfaPasskeyChallenges.expiresAt} > ${now}`
        )
      )
      .returning();

    return result[0] === undefined
      ? null
      : {
          id: result[0].id,
          tenantId: result[0].tenantId,
          loginChallengeId: result[0].loginChallengeId,
          challengeHash: result[0].challengeHash,
          expiresAt: result[0].expiresAt,
          consumedAt: result[0].consumedAt,
          createdAt: result[0].createdAt
        };
  }
}

export class D1PasskeyRepository implements PasskeyRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async createCeremony(ceremony: PasskeyCeremony): Promise<void> {
    await this.db.insert(passkeyCeremonies).values({
      id: ceremony.id,
      tenantId: ceremony.tenantId,
      kind: ceremony.kind,
      challenge: ceremony.challenge,
      userId: ceremony.userId,
      loginChallengeId: ceremony.loginChallengeId,
      expiresAt: ceremony.expiresAt,
      consumedAt: ceremony.consumedAt,
      createdAt: ceremony.createdAt
    });
  }

  async consumeCeremony(
    id: string,
    kind: PasskeyCeremonyKind,
    now: string
  ): Promise<PasskeyCeremony | null> {
    const [row] = await this.db
      .update(passkeyCeremonies)
      .set({ consumedAt: now })
      .where(
        and(
          eq(passkeyCeremonies.id, id),
          eq(passkeyCeremonies.kind, kind),
          isNull(passkeyCeremonies.consumedAt),
          sql`${passkeyCeremonies.expiresAt} > ${now}`
        )
      )
      .returning();

    if (row === undefined) return null;
    return {
      id: row.id,
      tenantId: row.tenantId,
      kind: row.kind === "registration" ? "registration" : "authentication",
      challenge: row.challenge,
      userId: row.userId,
      loginChallengeId: row.loginChallengeId,
      expiresAt: row.expiresAt,
      consumedAt: row.consumedAt,
      createdAt: row.createdAt
    };
  }

  async createCredential(credential: PasskeyCredential): Promise<void> {
    await this.db.insert(webauthnCredentials).values({
      id: credential.id,
      tenantId: credential.tenantId,
      userId: credential.userId,
      credentialId: credential.credentialId,
      publicKey: credential.publicKey,
      counter: credential.signCount,
      transports: credential.transports,
      deviceType: credential.deviceType,
      backedUp: credential.backedUp,
      createdAt: credential.createdAt,
      updatedAt: credential.updatedAt
    });
  }

  async findCredentialByCredentialId(tenantId: string, credentialId: string): Promise<PasskeyCredential | null> {
    const [row] = await this.db
      .select()
      .from(webauthnCredentials)
      .where(
        and(
          eq(webauthnCredentials.tenantId, tenantId),
          eq(webauthnCredentials.credentialId, credentialId)
        )
      )
      .limit(1);

    return row === undefined ? null : toPasskeyCredential(row);
  }

  async updateCredentialAfterAssertion(
    id: string,
    update: { signCount: number; backedUp: boolean; updatedAt: string }
  ): Promise<void> {
    await this.db
      .update(webauthnCredentials)
      .set({
        counter: update.signCount,
        backedUp: update.backedUp,
        updatedAt: update.updatedAt
      })
      .where(eq(webauthnCredentials.id, id));
  }

  async listCredentialsByUserId(tenantId: string, userId: string): Promise<PasskeyCredential[]> {
    const rows = await this.db
      .select()
      .from(webauthnCredentials)
      .where(
        and(
          eq(webauthnCredentials.tenantId, tenantId),
          eq(webauthnCredentials.userId, userId)
        )
      );

    return rows.map(toPasskeyCredential);
  }
}

const toPasskeyCredential = (row: typeof webauthnCredentials.$inferSelect): PasskeyCredential => ({
  id: row.id,
  tenantId: row.tenantId,
  userId: row.userId,
  credentialId: row.credentialId,
  publicKey: row.publicKey,
  signCount: row.counter,
  transports: Array.isArray(row.transports) ? row.transports : null,
  deviceType: row.deviceType === "multiDevice" ? "multiDevice" : "singleDevice",
  backedUp: row.backedUp,
  createdAt: row.createdAt,
  updatedAt: row.updatedAt
});

class D1RemoteGrantRepository implements RemoteGrantRepository {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  private toRecord(row: typeof remoteGrants.$inferSelect): RemoteGrantRecord {
    return {
      id: row.id, tenantId: row.tenantId, userId: row.userId, clientId: row.clientId,
      codeHash: row.codeHash, codeExpiresAt: row.codeExpiresAt,
      codeConsumedAt: row.codeConsumedAt,
      resources: JSON.parse(row.resourcesJson) as string[],
      taskRef: row.taskRef, expiresAt: row.expiresAt,
      status: row.status as RemoteGrantRecord["status"],
      createdAt: row.createdAt, revokedAt: row.revokedAt
    };
  }

  async redeemByCodeHash(codeHash: string, nowIso: string): Promise<RemoteGrantRecord | null> {
    const [row] = await this.db
      .update(remoteGrants)
      .set({ codeConsumedAt: nowIso })
      .where(and(
        eq(remoteGrants.codeHash, codeHash),
        isNull(remoteGrants.codeConsumedAt),
        eq(remoteGrants.status, "active"),
        sql`${remoteGrants.codeExpiresAt} > ${nowIso}`,
        sql`${remoteGrants.expiresAt} > ${nowIso}`
      ))
      .returning();
    return row === undefined ? null : this.toRecord(row);
  }

  async findById(tenantId: string, id: string): Promise<RemoteGrantRecord | null> {
    const [row] = await this.db
      .select()
      .from(remoteGrants)
      .where(and(eq(remoteGrants.tenantId, tenantId), eq(remoteGrants.id, id)))
      .limit(1);
    return row === undefined ? null : this.toRecord(row);
  }

  async revoke(tenantId: string, id: string, revokedAt: string): Promise<boolean> {
    const [row] = await this.db
      .update(remoteGrants)
      .set({ status: "revoked", revokedAt })
      .where(and(
        eq(remoteGrants.tenantId, tenantId),
        eq(remoteGrants.id, id),
        sql`${remoteGrants.status} != 'revoked'`
      ))
      .returning({ id: remoteGrants.id });
    return row !== undefined;
  }
}

const EXPIRED_USER_TABLES = [
  { table: userPasswordCredentials, column: userPasswordCredentials.userId },
  { table: webauthnCredentials, column: webauthnCredentials.userId },
  { table: userInvitations, column: userInvitations.userId },
  { table: authorizationCodes, column: authorizationCodes.userId },
  { table: consentChallenges, column: consentChallenges.userId },
  { table: refreshTokens, column: refreshTokens.userId },
  { table: remoteGrants, column: remoteGrants.userId },
  { table: emailLoginTokens, column: emailLoginTokens.userId },
  { table: loginChallenges, column: loginChallenges.authenticatedUserId },
  { table: passkeyCeremonies, column: passkeyCeremonies.userId },
  { table: totpCredentials, column: totpCredentials.userId },
  { table: cloudAgentIdentities, column: cloudAgentIdentities.userId },
  { table: cloudAgentLoginGrants, column: cloudAgentLoginGrants.userId },
  { table: cloudAgentSessions, column: cloudAgentSessions.userId },
  { table: accessTokenIssuances, column: accessTokenIssuances.userId }
];

class D1ExpiredUserPurger implements ExpiredUserPurger {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  async listExpiredUserIds(nowIso: string, limit: number) {
    const rows = await this.db
      .select({ id: users.id, tenantId: users.tenantId, testOrigin: users.testOrigin })
      .from(users)
      .where(and(sql`${users.expiresAt} IS NOT NULL`, sql`${users.expiresAt} <= ${nowIso}`))
      .limit(limit);
    return rows;
  }

  async deleteUserCascade(tenantId: string, userId: string): Promise<void> {
    for (const { table, column } of EXPIRED_USER_TABLES) {
      await this.db
        .delete(table)
        .where(and(eq(column, userId), eq(table.tenantId, tenantId)));
    }
    await this.db
      .delete(users)
      .where(and(eq(users.tenantId, tenantId), eq(users.id, userId)));
  }
}

export const createRuntimeRepositories = async (config: RuntimeConfig) => {
  const db = drizzle(config.db, {
    schema: {
      accessTokenRevocations,
      adminServicePrincipals,
      adminUsers,
      auditEvents,
      authorizationCodes,
      consentChallenges,
      clientAccessTokenClaims,
      clientAuthMethodPolicies,
      emailLoginTokens,
      loginChallenges,
      oidcClients,
      refreshTokens,
      remoteGrants,
      signingKeys,
      tenantAuthMethodPolicies,
      tenantIssuers,
      tenants,
      userInvitations,
      userPasswordCredentials,
      users,
      webauthnCredentials
    }
  });
  const keyMaterialStore = new R2KeyMaterialStore(config.keyMaterialBucket);
  const keyRepository = new D1KeyRepository(db);
  const tenantRepository = new D1TenantRepository(db);
  const signingKeyBootstrapper = new D1SigningKeyBootstrapper(db, keyMaterialStore);
  const signer = createSigningKeySigner({
    bootstrapSigningKey: signingKeyBootstrapper.bootstrapSigningKey.bind(signingKeyBootstrapper),
    keyMaterialStore,
    keyRepository
  });

  const loginChallengeRepository = new D1LoginChallengeRepository(db);

  return {
    accessTokenRevocationRepository: new D1AccessTokenRevocationRepository(db),
    adminRepository: new D1KvAdminRepository(db, config.adminSessionsKv),
    auditRepository: new D1AuditRepository(db),
    authorizationCodeRepository: new D1AuthorizationCodeRepository(db),
    consentChallengeRepository: new D1ConsentChallengeRepository(db),
    accessTokenClaimsRepository: new D1AccessTokenClaimsRepository(db),
    clientAuthMethodPolicyRepository: new D1ClientAuthMethodPolicyRepository(db),
    clientRepository: new D1ClientRepository(db),
    keyMaterialStore,
    keyRepository,
    keyRotation: createKeyRotation(new D1KeyRotationStore(db), keyMaterialStore),
    loginChallengeRepository,
    authenticationLoginChallengeRepository: loginChallengeRepository,
    userRepository: new D1UserRepository(db),
    signer,
    registrationAccessTokenRepository: new KvRegistrationAccessTokenRepository(
      config.registrationTokensKv
    ),
    refreshTokenRepository: new D1RefreshTokenRepository(db),
    remoteGrantRepository: new D1RemoteGrantRepository(db),
    cloudAgentRepository: new D1CloudAgentRepository(db),
    accessTokenIssuanceRepository: new D1AccessTokenIssuanceRepository(db),
    expiredUserPurger: new D1ExpiredUserPurger(db),
    tenantRepository,
    totpRepository: new D1TotpRepository(db),
    mfaPasskeyChallengeRepository: new D1MfaPasskeyChallengeRepository(db),
    passkeyRepository: new D1PasskeyRepository(db),
    close: async () => undefined
  };
};
