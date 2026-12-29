export type AdminUserStatus = "active" | "disabled";

export interface AdminUser {
  id: string;
  email: string;
  status: AdminUserStatus;
}

export interface AdminSession {
  id: string;
  adminUserId: string;
  sessionTokenHash: string;
  createdAt?: string;
  expiresAt: string;
}

export type ServicePrincipalStatus = "active" | "revoked";

export type ServicePrincipalScope =
  | "tenant.read"
  | "tenant.write"
  | "user.read"
  | "user.provision"
  | "user.write"
  | "client.read"
  | "client.write"
  | "key.rotate"
  | "delivery.identity.provision"
  | "delivery.identity.read"
  | "oauth.incident.read";

export const SERVICE_PRINCIPAL_SCOPES: readonly ServicePrincipalScope[] = [
  "tenant.read",
  "tenant.write",
  "user.read",
  "user.provision",
  "user.write",
  "client.read",
  "client.write",
  "key.rotate",
  "delivery.identity.provision",
  "delivery.identity.read",
  "oauth.incident.read"
] as const;

export interface AdminServicePrincipal {
  id: string;
  label: string;
  tokenHash: string;
  scopes: ServicePrincipalScope[];
  status: ServicePrincipalStatus;
  createdAt: string;
  revokedAt: string | null;
  createdBy: string;
}

export type AdminAuthorization =
  | { kind: "session"; session: AdminSession }
  | { kind: "service_principal"; principal: AdminServicePrincipal };
