import type { SigningKey } from "./types";

export interface KeyRepository {
  listActiveKeysForTenant(tenantId: string): Promise<SigningKey[]>;
  canBootstrap?(tenantId: string): Promise<boolean>;
  listVerificationKeysForTenant?(tenantId: string): Promise<SigningKey[]>;
}
