-- 受限停用邮箱规则（user.provision 最小能力三重要求之一）。
-- 幂等：INSERT OR REPLACE 可重复应用；规则变更只能经本仓库迁移——
-- 能改它的人 = 能合并 ma_hono main 并应用 D1 迁移的人（老板/dbe），
-- 服务主体与任何运行时身份都无 platform_config 写权限。
INSERT OR REPLACE INTO platform_config (key, value, updated_at)
VALUES (
  'test_user_disable_email_pattern',
  '(?:yyx6953119[+][a-z0-9-]{1,40}@gmail[.]com|qa-[a-z0-9-]{1,40}@qa[.]maplayer[.]top)',
  '2026-12-11T00:00:00.000Z'
);
