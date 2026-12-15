import { sql } from "drizzle-orm";
import type { drizzle } from "drizzle-orm/d1";
import type { KeyRotationRow, KeyRotationStore } from "../../../domain/keys/rotation";
import type { JWK } from "jose";

export class D1KeyRotationStore implements KeyRotationStore {
  constructor(private readonly db: ReturnType<typeof drizzle>) {}

  list(tenantId: string) {
    return this.db.all<KeyRotationRow>(sql`
      SELECT kid, alg, status, created_at AS published_at, activated_at, retire_at
      FROM signing_keys WHERE tenant_id = ${tenantId}
      ORDER BY created_at, kid`);
  }

  async staged(tenantId: string, kid?: string) {
    const rows = await this.db.all<KeyRotationRow & { private_key_ref: string | null; public_jwk: string }>(sql`
      SELECT kid, alg, status, created_at AS published_at, activated_at, retire_at, private_key_ref, public_jwk
      FROM signing_keys WHERE tenant_id = ${tenantId} AND status = 'prepublished'
      AND (${kid ?? null} IS NULL OR kid = ${kid ?? null}) LIMIT 1`);
    return rows[0] ?? null;
  }

  async stage(tenantId: string, kid: string, ref: string, publicJwk: JWK, at: string) {
    const rows = await this.db.all<{ kid: string }>(sql`
      INSERT INTO signing_keys (id, tenant_id, kid, alg, kty, public_jwk,
                                private_key_ref, status, created_at)
      SELECT ${crypto.randomUUID()}, ${tenantId}, ${kid}, 'RS256', 'RSA',
             ${JSON.stringify(publicJwk)}, ${ref}, 'prepublished', ${at}
      WHERE NOT EXISTS (
        SELECT 1 FROM signing_keys WHERE tenant_id = ${tenantId} AND status = 'prepublished'
      ) RETURNING kid`);
    return rows.length === 1;
  }

  async activate(tenantId: string, kid: string, at: string, cutoff: string,
                 retireAt: string, maxTtl: number) {
    // MATERIALIZED keeps the gate fixed for every row in this one atomic write;
    // the staged row changing state cannot cause us to miss any old signer.
    const rows = await this.db.all<{ kid: string }>(sql`
      WITH eligible AS MATERIALIZED (
        SELECT kid FROM signing_keys
        WHERE tenant_id = ${tenantId} AND kid = ${kid} AND status = 'prepublished'
          AND created_at <= ${cutoff} AND private_key_ref IS NOT NULL
          AND NOT EXISTS (
            SELECT 1 FROM client_auth_method_policies WHERE tenant_id = ${tenantId}
              AND MAX(password_token_ttl_seconds, magic_link_token_ttl_seconds,
                      passkey_token_ttl_seconds, google_token_ttl_seconds, apple_token_ttl_seconds,
                      facebook_token_ttl_seconds, wechat_token_ttl_seconds) > ${maxTtl}
          )
      )
      UPDATE signing_keys
        SET status = CASE WHEN kid = ${kid} THEN 'active' ELSE 'overlap' END,
            activated_at = CASE WHEN kid = ${kid} THEN ${at} ELSE activated_at END,
            retire_at = CASE WHEN kid = ${kid} THEN NULL ELSE ${retireAt} END
        WHERE tenant_id = ${tenantId} AND (kid = ${kid} OR status = 'active')
          AND EXISTS (SELECT 1 FROM eligible)
        RETURNING kid`);
    return rows.some(row => row.kid === kid);
  }

  async revoke(tenantId: string, kid: string, at: string, replacement: string | null) {
    const rows = await this.db.all<{ kid: string }>(sql`
      WITH eligible AS MATERIALIZED (
        SELECT kid FROM signing_keys
        WHERE tenant_id = ${tenantId} AND kid = ${kid} AND status <> 'revoked'
          AND (${replacement} IS NULL OR (status = 'active' AND EXISTS (
            SELECT 1 FROM signing_keys WHERE tenant_id = ${tenantId} AND kid = ${replacement}
              AND status = 'prepublished' AND private_key_ref IS NOT NULL
          )))
      )
      UPDATE signing_keys
        SET status = CASE WHEN kid = ${kid} THEN 'revoked' ELSE 'active' END,
            activated_at = CASE WHEN kid = ${kid} THEN activated_at ELSE ${at} END,
            retire_at = CASE WHEN kid = ${kid} THEN ${at} ELSE NULL END
        WHERE tenant_id = ${tenantId} AND (kid = ${kid} OR kid = ${replacement})
          AND EXISTS (SELECT 1 FROM eligible)
        RETURNING kid`);
    return rows.some(row => row.kid === kid);
  }
}
