import { Hono } from "hono";
import { z } from "zod";
import { auditActorFromAuthorization } from "../domain/admin-auth/service";
import type { AdminAuthorization } from "../domain/admin-auth/types";
import type { AuditEvent } from "../domain/audit/types";
import type { AccessTokenClaimsRepository } from "../domain/clients/access-token-claims-repository";
import type { AccessTokenCustomClaim } from "../domain/clients/access-token-claims-types";
import type { ClientAuthMethodPolicyRepository, ClientRepository } from "../domain/clients/repository";
import type { Client, ClientAuthMethodPolicy } from "../domain/clients/types";
import type { TenantRepository } from "../domain/tenants/repository";
import type { Tenant } from "../domain/tenants/types";
import { provisionUser } from "../domain/users/provision-user";
import type { UserRepository } from "../domain/users/repository";
import { sha256Base64Url } from "../lib/hash";

const installationSlug = /^byoc-i1-[a-f0-9]{48}$/;
const slugSchema = z.string().regex(/^byoc-(?:[a-f0-9]{40}|i1-[a-f0-9]{48})$/);
const audiencePrefix = "urn:surreal-ck:installation:";
const appDomain = z.string().max(253)
  .regex(/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/);
const credential = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const hookClaim = <T extends string>(name: T) => z.strictObject({
  claim_name: z.literal(name), source_type: z.literal("hook"), hook_field: z.literal(name)
});

const clientSchema = z.strictObject({
  app_domain: appDomain,
  installation_audience: z.string().min(1).max(128).optional(),
  client_id: z.string(),
  client_secret: credential,
  claim_hook_auth_header_value: z.string().regex(/^Bearer [A-Za-z0-9_-]{43}$/),
  access_token_custom_claims: z.tuple([
    z.strictObject({ claim_name: z.literal("ns"), source_type: z.literal("fixed"), fixed_value: z.literal("main") }),
    hookClaim("db"),
    hookClaim("ac"),
    hookClaim("can_create_workspace"),
    z.strictObject({
      claim_name: z.literal("RL"), source_type: z.literal("fixed"), fixed_value: z.literal('["Owner"]'), value_type: z.literal("json")
    }),
    z.strictObject({ claim_name: z.literal("email"), source_type: z.literal("user_field"), user_field: z.literal("email") })
  ])
});

const administratorSchema = z.strictObject({
  email: z.string().trim().toLowerCase().max(254).pipe(z.email()),
  display_name: z.string().trim().min(1).max(80),
  client_secret: credential,
  activation_token: z.string().regex(/^[a-f0-9]{64}$/)
});

type Dependencies = {
  authorize(header: string | undefined, readOnly: boolean): Promise<
    | { ok: true; auth: AdminAuthorization }
    | { ok: false; status: 401 | 403; error: "unauthorized" | "forbidden" }
  >;
  oidcHost: string;
  tenantRepository: TenantRepository;
  clientRepository: ClientRepository;
  accessTokenClaimsRepository: AccessTokenClaimsRepository;
  clientAuthMethodPolicyRepository: ClientAuthMethodPolicyRepository;
  userRepository: UserRepository;
  defaultPolicy(clientId: string, tenantId: string): ClientAuthMethodPolicy;
  audit(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void>;
};

async function createOrRead<T>(read: () => Promise<T | null>, create: () => Promise<T>): Promise<T> {
  const existing = await read();
  if (existing !== null) return existing;
  try {
    return await create();
  } catch (error) {
    // D1 uniqueness arbitrates concurrent writes. Equivalence is checked by the caller.
    const winner = await read();
    if (winner === null) throw error;
    return winner;
  }
}

const clientFields = [
  "tenantId", "clientId", "clientName", "applicationType", "grantTypes", "redirectUris", "responseTypes",
  "tokenEndpointAuthMethod", "clientSecretHash", "trustLevel", "consentPolicy", "clientProfile",
  "accessTokenAudience", "initiateLoginUri", "claimHookUrl", "claimHookAuthHeaderName",
  "claimHookAuthHeaderValue", "agentTokenExchangeEnabled", "agentClaimSourceClientId", "allowedScopes"
] as const satisfies readonly (keyof Client)[];

const claimFields = (claim: AccessTokenCustomClaim) => JSON.stringify([
  claim.claimName, claim.sourceType, claim.fixedValue, claim.valueType ?? "string", claim.userField, claim.hookField
]);

function isPasswordOnly(policy: ClientAuthMethodPolicy | null): boolean {
  return policy !== null && policy.password.enabled && !policy.password.allowRegistration
    && !policy.emailMagicLink.enabled && !policy.emailMagicLink.allowRegistration
    && !policy.passkey.enabled && !policy.passkey.allowRegistration
    && !policy.google.enabled && !policy.apple.enabled && !policy.facebook.enabled && !policy.wechat.enabled
    && !policy.mfaRequired;
}

export function createSelfHostDeliveryRoutes({
  authorize, oidcHost, tenantRepository, clientRepository, accessTokenClaimsRepository,
  clientAuthMethodPolicyRepository, userRepository, defaultPolicy, audit
}: Dependencies) {
  const routes = new Hono<{ Variables: { auth: AdminAuthorization } }>();
  const origin = `https://${oidcHost}`;
  const issuer = (slug: string) => `${origin}/t/${slug}`;
  // The general tenant-create route assigns UUIDs and cannot set id to slug.
  const belongsToDelivery = (tenant: Tenant, slug: string) => tenant.id === slug &&
    tenant.issuers.some((entry) => entry.isPrimary && entry.issuerType === "platform_path" &&
      entry.verificationStatus === "verified" && entry.issuerUrl === issuer(slug));

  routes.onError((_error, context) => context.json({ error: "internal_error" }, 500, { "Cache-Control": "no-store" }));
  routes.use("*", async (context, next) => {
    context.header("Cache-Control", "no-store");
    if (new URL(context.req.url).origin !== origin) return context.notFound();
    const gate = await authorize(context.req.header("authorization"), context.req.method === "GET");
    if (!gate.ok) return context.json({ error: gate.error }, gate.status);
    context.set("auth", gate.auth);
    await next();
  });

  routes.get("/:slug", async (context) => {
    const { data: slug } = slugSchema.safeParse(context.req.param("slug"));
    if (!slug) return context.json({ error: "invalid_request" }, 400);
    const tenant = await tenantRepository.findBySlug(slug);
    if (tenant === null) return context.json({ error: "delivery_not_found" }, 404);
    if (!belongsToDelivery(tenant, slug)) return context.json({ error: "conflict" }, 409);
    return context.json({ id: tenant.id, slug, issuer: issuer(slug), status: tenant.status });
  });

  routes.put("/:slug", async (context) => {
    const { data: slug } = slugSchema.safeParse(context.req.param("slug"));
    if (!slug) return context.json({ error: "invalid_request" }, 400);
    const tenant = await createOrRead(() => tenantRepository.findBySlug(slug), async () => {
      const created: Tenant = {
        id: slug,
        slug,
        displayName: slug,
        status: "active",
        issuers: [{
          id: crypto.randomUUID(), issuerType: "platform_path", issuerUrl: issuer(slug),
          domain: null, isPrimary: true, verificationStatus: "verified"
        }]
      };
      await tenantRepository.create(created);
      await audit({
        ...auditActorFromAuthorization(context.get("auth")), tenantId: slug, eventType: "tenant.created",
        targetType: "tenant", targetId: slug, payload: { slug }
      });
      return created;
    });
    if (!belongsToDelivery(tenant, slug) || tenant.status !== "active") {
      return context.json({ error: "conflict" }, 409);
    }
    return context.json({ id: tenant.id, slug, issuer: issuer(slug), status: tenant.status });
  });

  routes.put("/:slug/client", async (context) => {
    const { data: slug } = slugSchema.safeParse(context.req.param("slug"));
    const { data } = clientSchema.safeParse(await context.req.json().catch(() => null));
    if (!slug || !data || data.client_id !== `${slug}-web`) {
      return context.json({ error: "invalid_request" }, 400);
    }
    const tenant = await tenantRepository.findBySlug(slug);
    if (tenant === null) return context.notFound();
    if (!belongsToDelivery(tenant, slug) || tenant.status !== "active") {
      return context.json({ error: "conflict" }, 409);
    }
    const appOrigin = `https://${data.app_domain}`;
    const stableAudience = installationSlug.test(slug) ? audiencePrefix + slug : undefined;
    if (data.installation_audience !== stableAudience) {
      const registered = await clientRepository.findByClientId(data.client_id);
      return registered ? context.json({ error: "conflict" }, 409) : context.json({ error: "invalid_request" }, 400);
    }
    // Only the scoped delivery service can provision this tenant; that service verifies the paid order.
    // Reject a value already in use by a different client, without changing general client administration.
    if (stableAudience && await clientRepository.hasOtherAccessTokenAudience(stableAudience, data.client_id)) {
      return context.json({ error: "conflict" }, 409);
    }
    const expected: Client = {
      id: crypto.randomUUID(),
      tenantId: tenant.id,
      clientId: data.client_id,
      clientName: "Surreal CK",
      applicationType: "web",
      clientProfile: "web",
      trustLevel: "first_party_trusted",
      consentPolicy: "skip",
      tokenEndpointAuthMethod: "client_secret_basic",
      clientSecretHash: await sha256Base64Url(data.client_secret),
      grantTypes: ["authorization_code"],
      responseTypes: ["code"],
      redirectUris: [`${appOrigin}/auth/callback`],
      accessTokenAudience: stableAudience ?? appOrigin,
      initiateLoginUri: null,
      claimHookUrl: `${appOrigin}/api/internal/idp/default-scope`,
      claimHookAuthHeaderName: "authorization",
      claimHookAuthHeaderValue: data.claim_hook_auth_header_value,
      agentTokenExchangeEnabled: false,
      agentClaimSourceClientId: null
    };
    const client = await createOrRead(() => clientRepository.findByClientId(expected.clientId), async () => {
      await clientRepository.create(expected);
      await audit({
        ...auditActorFromAuthorization(context.get("auth")), tenantId: slug, eventType: "oidc.client.registered",
        targetType: "oidc_client", targetId: expected.clientId, payload: { app_domain: data.app_domain }
      });
      return expected;
    });
    if (!clientFields.every((name) => JSON.stringify(client[name]) === JSON.stringify(expected[name]))) {
      return context.json({ error: "conflict" }, 409);
    }

    const now = new Date().toISOString();
    const expectedClaims: AccessTokenCustomClaim[] = data.access_token_custom_claims.map((mapping) => ({
      id: crypto.randomUUID(), clientId: client.id, tenantId: tenant.id, claimName: mapping.claim_name,
      sourceType: mapping.source_type,
      fixedValue: "fixed_value" in mapping ? mapping.fixed_value : null,
      valueType: "value_type" in mapping ? mapping.value_type : "string",
      userField: "user_field" in mapping ? mapping.user_field : null,
      hookField: "hook_field" in mapping ? mapping.hook_field : null,
      createdAt: now, updatedAt: now
    }));
    const readClaims = async () => {
      const claims = await accessTokenClaimsRepository.listByClientIdAndTenantId(client.id, tenant.id);
      return claims.length === 0 ? null : claims;
    };
    const claims = await createOrRead(readClaims, async () => {
      await accessTokenClaimsRepository.createMany(expectedClaims);
      return expectedClaims;
    });
    if (claims.length !== expectedClaims.length ||
        !expectedClaims.every((claim) => claims.some((stored) => claimFields(stored) === claimFields(claim)))) {
      return context.json({ error: "conflict" }, 409);
    }

    const policy = await createOrRead(() => clientAuthMethodPolicyRepository.findByClientId(client.id), async () => {
      const defaults = defaultPolicy(client.id, tenant.id);
      const created = { ...defaults, password: { ...defaults.password, enabled: true } };
      await clientAuthMethodPolicyRepository.create(created);
      return created;
    });
    if (!isPasswordOnly(policy)) return context.json({ error: "conflict" }, 409);
    return context.json({ client_id: client.clientId });
  });

  routes.put("/:slug/administrator", async (context) => {
    const { data: slug } = slugSchema.safeParse(context.req.param("slug"));
    const { data } = administratorSchema.safeParse(await context.req.json().catch(() => null));
    if (!slug || !data) return context.json({ error: "invalid_request" }, 400);
    const tenant = await tenantRepository.findBySlug(slug);
    if (tenant === null) return context.notFound();
    if (!belongsToDelivery(tenant, slug) || tenant.status !== "active") {
      return context.json({ error: "conflict" }, 409);
    }
    const client = await clientRepository.findByClientId(`${slug}-web`);
    if (client === null || client.tenantId !== tenant.id || client.clientSecretHash !== await sha256Base64Url(data.client_secret) ||
        !isPasswordOnly(await clientAuthMethodPolicyRepository.findByClientId(client.id))) {
      return context.json({ error: "conflict" }, 409);
    }

    const userId = `${slug}-admin`;
    const user = await createOrRead(
      async () => await userRepository.findUserById(tenant.id, userId) ?? await userRepository.findUserByEmail(tenant.id, data.email),
      async () => {
        const result = await provisionUser({
          displayName: data.display_name, email: data.email, tenantId: tenant.id, userRepository,
          activation: { userId, token: data.activation_token }
        });
        await audit({
          ...auditActorFromAuthorization(context.get("auth")), tenantId: slug, eventType: "user.provisioned",
          targetType: "user", targetId: userId, payload: { kind: "human" }
        });
        return result.user;
      }
    );
    if (user.id !== userId || user.email !== data.email || user.displayName !== data.display_name || user.kind === "agent") {
      return context.json({ error: "conflict" }, 409);
    }
    const invitation = await userRepository.findActivationInvitation(tenant.id, userId, await sha256Base64Url(data.activation_token));
    if (user.status !== "provisioned" || invitation === null || invitation.consumedAt !== null ||
        Date.parse(invitation.expiresAt) <= Date.now()) {
      return context.json({ error: "activation_unavailable" }, 409);
    }
    const url = new URL("/activate-account", origin);
    url.searchParams.set("token", data.activation_token);
    return context.json({ subject: user.id, activation_url: url.toString(), expires_at: invitation.expiresAt });
  });

  return routes;
}
