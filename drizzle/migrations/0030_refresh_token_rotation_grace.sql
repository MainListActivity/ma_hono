-- MCP / 受管资源客户端 refresh_token 轮换短时幂等宽限期：
-- 仅保存使用旧 refresh_token 派生密钥 AES-256-GCM 封存的本次轮换响应密文，
-- 无明文凭据、无新增密钥；宽限期外或已被更新一代覆盖/吊销的旧 token 仍按 invalid_grant 拒绝。
ALTER TABLE refresh_tokens ADD COLUMN rotated_response_sealed TEXT;
