import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import type { AdminRepository } from "../domain/admin-auth/repository";
import { auditActorFromAuthorization, resolveAdminAuthorization } from "../domain/admin-auth/service";
import type { AuditRepository } from "../domain/audit/repository";
import {
  OAUTH_INCIDENT_SCOPE, incidentIdentifier, oauthIncidentQuery,
  matchesOAuthIncidentPermit, type OAuthIncidentStore
} from "../domain/audit/oauth-incident";

export function createOAuthIncidentRoute(deps: {
  adminRepository: AdminRepository;
  oidcHost: string;
  auditRepository?: AuditRepository;
  store?: OAuthIncidentStore;
}) {
  const route = new Hono();
  route.use("/admin/tenants/:tenantId/oauth-incident", async (context,next)=>{
    context.header("Cache-Control","no-store");
    context.header("Pragma","no-cache");
    context.header("Referrer-Policy","no-referrer");
    await next();
  });
  route.post("/admin/tenants/:tenantId/oauth-incident",bodyLimit({maxSize:4096,onError:context=>context.json({error:"invalid_request"},400)}),async context=>{
    if (new URL(context.req.url).origin !== `https://${deps.oidcHost}`) return context.notFound();
    try {
      const auth=await resolveAdminAuthorization({
        adminRepository:deps.adminRepository,authorizationHeader:context.req.header("authorization")
      });
      if (!auth.ok) return context.json({error:auth.error},auth.status);
      const machine=auth.auth.kind==="service_principal" ? auth.auth.principal : null;
      // The new scope is intentionally single-purpose, never inherited by an
      // existing broad service principal or combined with other permissions.
      if (machine && (machine.scopes.length!==1 || machine.scopes[0]!==OAUTH_INCIDENT_SCOPE || !machine.tokenHash.startsWith("tmp15:")))
        return context.json({error:"forbidden"},403);
      const tenant=incidentIdentifier.safeParse(context.req.param("tenantId"));
      const query=oauthIncidentQuery.safeParse(await context.req.json().catch(()=>null));
      const now=new Date();
      if (!tenant.success || !query.success || Date.parse(query.data.to)>now.getTime())
        return context.json({error:"invalid_request"},400);
      if (!deps.store || !deps.auditRepository) return context.json({error:"diagnostic_unavailable"},503);
      const isPermitted=async()=>!machine || matchesOAuthIncidentPermit(
        await deps.store!.loadPermit(),machine.id,tenant.data,query.data,new Date());
      if (!(await isPermitted())) return context.json({error:"forbidden"},403);
      if (!(await deps.store.hasCompanyAgent(tenant.data,query.data.subject)))
        return context.json({error:"not_found"},404);
      const result=await deps.store.read(tenant.data,query.data,now);
      // Re-check owner permit immediately before delivering. No cached permit,
      // and no audit result means no diagnostic disclosure.
      if (!(await isPermitted())) return context.json({error:"forbidden"},403);
      const actor=auditActorFromAuthorization(auth.auth);
      await deps.auditRepository.record({
        id:crypto.randomUUID(), actorType:actor.actorType,actorId:actor.actorId,
        tenantId:tenant.data,eventType:"oidc.incident.read",targetType:"oauth_incident",targetId:null,
        payload:{project:query.data.project,events:result.events.length,
          consent_challenges:result.consent_challenges.length,authorization_codes:result.authorization_codes.length,
          client_failure_categories:result.client_level_token_failures.events.length},
        occurredAt:new Date().toISOString()
      });
      return context.json(result);
    } catch {
      return context.json({error:"diagnostic_unavailable"},503);
    }
  });
  return route;
}
