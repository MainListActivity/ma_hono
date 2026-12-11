// D1 真实迁移回归（dot 复核项）：受限停用链路在真实 sqlite 迁移形态下的行为。
// 覆盖：迁移后开户（0019 带来源列+0020 规则行）→ 服务端固定标记+来源 → 允许停用；
// 迁移前存量账号（无来源列值 NULL、无标记）→ 一律拒绝；受保护账号（人类 admin、
// 普通客户）不动。与内存仓库用例互补——这里跑的是真实 D1 绑定与迁移文件本身。
import { readFile, readdir } from "node:fs/promises";
import { drizzle } from "drizzle-orm/d1";
import { describe, expect, it } from "vitest";
import { getPlatformProxy, unstable_splitSqlQuery } from "wrangler";

import { D1UserRepository } from "../../src/adapters/db/drizzle/runtime";
import { MemoryAdminRepository } from "../../src/adapters/db/memory/memory-admin-repository";
import { MemoryAuditRepository } from "../../src/adapters/db/memory/memory-audit-repository";
import { MemoryMfaPasskeyChallengeRepository } from "../../src/adapters/db/memory/memory-mfa-passkey-challenge-repository";
import { MemoryTenantRepository } from "../../src/adapters/db/memory/memory-tenant-repository";
import { MemoryTotpRepository } from "../../src/adapters/db/memory/memory-totp-repository";
import { createApp } from "../../src/app/app";
import { sha256Base64Url } from "../../src/lib/hash";
import { loadTestUserDisableEmailPattern } from "../../src/config/platform-config";

const CK_TENANT = "tenant_ck_d1";

const provisionerBearer = crypto.randomUUID();

const setupD1 = async () => {
  const platform = await getPlatformProxy<{ DB: D1Database }>({ persist: false });
  const db = platform.env.DB;
  const migrations = "drizzle/migrations";
  for (const file of (await readdir(migrations)).filter((name) => name.endsWith(".sql")).sort()) {
    const sql = await readFile(`${migrations}/${file}`, "utf8");
    await db.batch(unstable_splitSqlQuery(sql).map((statement) => db.prepare(statement)));
  }
  // ck 租户行（迁移不种租户，fixture 自带）
  await db
    .prepare("INSERT INTO tenants (id, slug, display_name, status, created_at, updated_at) VALUES (?, ?, ?, 'active', ?, ?)")
    .bind(CK_TENANT, "ck", "ck d1", "2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z")
    .run();
  return { platform, db, orm: drizzle(db) };
};

// MemoryAdminRepository 的 tokenHash 需要异步计算——用异步工厂替代字面量
const buildAppAsync = async (orm: ReturnType<typeof drizzle>, db: D1Database) => {
  const auditRepository = new MemoryAuditRepository();
  const app = createApp({
    adminBootstrapPasswordHash: "",
    adminWhitelist: [],
    managementApiToken: "",
    authDomain: "example.test",
    oidcHost: "idp.example.test",
    adminRepository: new MemoryAdminRepository({
      servicePrincipals: [
        {
          id: "principal_d1_provisioner",
          label: "d1 fixture provisioner",
          tokenHash: await sha256Base64Url(provisionerBearer),
          scopes: ["tenant.read", "user.read", "user.provision"],
          status: "active",
          createdAt: new Date().toISOString(),
          revokedAt: null,
          createdBy: "fixture"
        }
      ]
    }),
    tenantRepository: new MemoryTenantRepository([
      { id: CK_TENANT, slug: "ck", displayName: "ck d1", status: "active", issuers: [] }
    ]),
    totpRepository: new MemoryTotpRepository(),
    totpEncryptionKey: new Uint8Array(32),
    mfaPasskeyChallengeRepository: new MemoryMfaPasskeyChallengeRepository(),
    userRepository: new D1UserRepository(orm),
    auditRepository,
    testUserDisableEmailPattern: () => loadTestUserDisableEmailPattern(db)
  });
  return { app, auditRepository };
};

const provision = async (app: Awaited<ReturnType<typeof buildAppAsync>>["app"], email: string) => {
  const response = await app.request(`https://idp.example.test/admin/tenants/${CK_TENANT}/users`, {
    method: "POST",
    headers: { authorization: `Bearer ${provisionerBearer}`, "content-type": "application/json" },
    body: JSON.stringify({ email, display_name: "d1 fixture" })
  });
  if (response.status !== 201) {
    console.error("provision status", response.status, await response.text());
  }
  expect(response.status).toBe(201);
  return ((await response.json()) as { user: { id: string } }).user;
};

const patch = async (app: Awaited<ReturnType<typeof buildAppAsync>>["app"], userId: string) =>
  app.request(`https://idp.example.test/admin/tenants/${CK_TENANT}/users/${userId}`, {
    method: "PATCH",
    headers: { authorization: `Bearer ${provisionerBearer}`, "content-type": "application/json" },
    body: JSON.stringify({ status: "disabled" })
  });

describe("受限停用 D1 真实迁移回归", () => {
  it("迁移后开户：服务端固定标记+来源落库，受限 PATCH 放行", async () => {
    const { platform, db, orm } = await setupD1();
    try {
      const { app } = await buildAppAsync(orm, db);
      // 迁移 0020 种入的规则应被惰性加载读到（非空即证据）
      const rule = await loadTestUserDisableEmailPattern(db);
      expect(typeof rule).toBe("string");
      expect(rule!.length).toBeGreaterThan(0);

      const user = await provision(app, "qa-d1-migrated@qa.maplayer.top");
      // 来源与固定标记真实落库（不是内存幻觉）
      const row = await db
        .prepare("SELECT created_by_principal, test_origin, status FROM users WHERE id = ?")
        .bind(user.id)
        .first<{ created_by_principal: string | null; test_origin: string | null; status: string }>();
      expect(row?.created_by_principal).toBe("principal_d1_provisioner");
      expect(row?.test_origin).toBe("test-kit");

      const res = await patch(app, user.id);
      expect(res.status).toBe(200);
      const after = await db.prepare("SELECT status FROM users WHERE id = ?").bind(user.id).first<{ status: string }>();
      expect(after?.status).toBe("disabled");
    } finally {
      await platform.dispose();
    }
  });

  it("迁移前存量账号（0019 之前所建、无来源无标记 NULL 行）→ 一律 403", async () => {
    const { platform, db, orm } = await setupD1();
    try {
      const { app } = await buildAppAsync(orm, db);
      // 直接插入模拟迁移前形态的存量行：邮箱同形但 created_by_principal/test_origin 为 NULL
      await db
        .prepare(
          "INSERT INTO users (id, tenant_id, email, email_verified, username, display_name, status, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?, 'active', ?, ?)"
        )
        .bind("legacy_user_d1", CK_TENANT, "qa-d1-legacy@qa.maplayer.top", "legacyd1", "legacy", "2025-01-01T00:00:00.000Z", "2025-01-01T00:00:00.000Z")
        .run();
      const res = await patch(app, "legacy_user_d1");
      expect(res.status).toBe(403);
      const after = await db.prepare("SELECT status FROM users WHERE id = ?").bind("legacy_user_d1").first<{ status: string }>();
      expect(after?.status).toBe("active");
    } finally {
      await platform.dispose();
    }
  });

  it("受保护账号：规则未配置（platform_config 行删除）→ 全拒，含本主体所建", async () => {
    const { platform, db, orm } = await setupD1();
    try {
      const { app } = await buildAppAsync(orm, db);
      await db.prepare("DELETE FROM platform_config WHERE key = 'test_user_disable_email_pattern'").run();
      const user = await provision(app, "qa-d1-unconfigured@qa.maplayer.top");
      // 规则缺失时服务端也不打标——开户即普通账号
      const row = await db.prepare("SELECT test_origin FROM users WHERE id = ?").bind(user.id).first<{ test_origin: string | null }>();
      expect(row?.test_origin).toBeNull();
      const res = await patch(app, user.id);
      expect(res.status).toBe(403);
    } finally {
      await platform.dispose();
    }
  });
});
