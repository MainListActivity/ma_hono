import {
  createContentReaderIssuancePolicy,
  DEFAULT_CONTENT_READER_MAX_TTL_SECONDS,
  type ContentReaderIssuancePolicy
} from "../domain/tokens/content-reader-policy";

const REQUIRED_KEYS = [
  "admin_bootstrap_password_hash",
  "admin_whitelist",
  "management_api_token",
  "root_domain"
] as const;

const CONTENT_READER_KEYS = [
  "content_reader_allowed_client_ids",
  "content_reader_allowed_tenant_ids",
  "content_reader_allowed_databases",
  "content_reader_max_ttl_seconds"
] as const;

export interface PlatformConfig {
  adminBootstrapPasswordHash: string;
  adminWhitelist: string[];
  managementApiToken: string;
  /** Root domain, e.g. "maplayer.top". Derives authDomain = auth.{root} and oidcHost = o.{root}. */
  rootDomain: string;
}

const splitCsv = (value: string | undefined): string[] =>
  (value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);

export const loadPlatformConfig = async (
  db: D1Database
): Promise<PlatformConfig | null> => {
  const { results } = await db
    .prepare(
      `SELECT key, value FROM platform_config WHERE key IN (?, ?, ?, ?)`
    )
    .bind(...REQUIRED_KEYS)
    .all<{ key: string; value: string }>();

  const map = new Map(results.map((r) => [r.key, r.value]));

  for (const key of REQUIRED_KEYS) {
    if (!map.has(key)) {
      return null;
    }
  }

  return {
    adminBootstrapPasswordHash: map.get("admin_bootstrap_password_hash")!,
    adminWhitelist: splitCsv(map.get("admin_whitelist")),
    managementApiToken: map.get("management_api_token")!,
    rootDomain: map.get("root_domain")!
  };
};

/**
 * Optional content_reader issuance allowlist.
 * Requires `content_reader_allowed_client_ids`; databases default to `platform_content`.
 */
export const loadContentReaderIssuancePolicy = async (
  db: D1Database
): Promise<ContentReaderIssuancePolicy | null> => {
  const { results } = await db
    .prepare(
      `SELECT key, value FROM platform_config WHERE key IN (?, ?, ?, ?)`
    )
    .bind(...CONTENT_READER_KEYS)
    .all<{ key: string; value: string }>();

  const map = new Map(results.map((row) => [row.key, row.value]));
  const allowedClientIds = splitCsv(map.get("content_reader_allowed_client_ids"));

  if (allowedClientIds.length === 0) {
    return null;
  }

  const allowedContentDatabases = splitCsv(map.get("content_reader_allowed_databases"));
  const maxTtlRaw = map.get("content_reader_max_ttl_seconds");
  const maxTtlSeconds =
    maxTtlRaw === undefined || maxTtlRaw.trim().length === 0
      ? DEFAULT_CONTENT_READER_MAX_TTL_SECONDS
      : Number(maxTtlRaw);

  try {
    return createContentReaderIssuancePolicy({
      allowedClientIds,
      allowedTenantIds: splitCsv(map.get("content_reader_allowed_tenant_ids")),
      allowedContentDatabases:
        allowedContentDatabases.length > 0 ? allowedContentDatabases : ["platform_content"],
      maxTtlSeconds
    });
  } catch {
    return null;
  }
};

/**
 * 可选的测试物料账号停用规则（老板裁决 2026-12-10：production provision 主体不授予
 * user.write——它无租户与用户范围）。持 user.provision 的服务主体只允许 PATCH
 * 停用「邮箱整串命中该正则」的账号且仅限 ck 租户；规则未配置即全拒。
 */
export const loadTestUserDisableEmailPattern = async (
  db: D1Database
): Promise<string | null> => {
  const { results } = await db
    .prepare(`SELECT value FROM platform_config WHERE key = ?`)
    .bind("test_user_disable_email_pattern")
    .all<{ value: string }>();
  const value = results[0]?.value?.trim();
  return value ? value : null;
};
