# 云 Agent 入职、单次登录网址与会话治理（Operations .157 对接契约）

本文是 IdP 侧（ma_hono）提供给 Operations .157 的 API、权限、错误码与幂等契约。范围仅限本仓库；Operations 静态授权下线与资源侧行为不在本单。未标注“已端到端验证”的项目只证明 IdP 单侧。

## 1. 基础约定

- 管理 API 主机：`https://o.maplayer.top`（平台路径）；下列路径均为管理 API。
- 浏览器会话主机：`https://auth.maplayer.top`。
- 管理鉴权沿用现有：人类管理员会话或服务主体 Bearer。人类会话不受 scope 限制；服务主体必须持有对应 scope，否则 `403 forbidden`。缺失/未知 Bearer 为 `401 unauthorized`。
- 本单沿用既有管理权限，不新增管理员类型：
  - `user.provision` 或 `user.write`：合成 Agent 入职（幂等创建/复用）。
  - `user.write`：签发单次登录网址、吊销会话/主体。
  - `user.read`：查询脱敏会话。
- 所有响应 `Cache-Control: no-store`。

## 2. 合成 Agent 身份（AC-1）

### `POST /admin/tenants/:tenantId/agent-identities`

幂等创建或复用独立的无密码合成 Agent 用户。**只按 `(tenant, identity_key)` 稳定绑定查找**；绝不按 `display_name` 或邮箱匹配/接管真实账号。邮箱由服务端从稳定身份确定性派生（`@cloud-agent.invalid`），调用方不能传入邮箱；不生成、不设置任何密码。

请求：

```json
{ "identity_key": "operations.agent.<stable-id>", "display_name": "可选显示名" }
```

`identity_key`：2–128 位 `[A-Za-z0-9][A-Za-z0-9._:-]*`。

响应：

- 首次创建：`201`
- 相同 `identity_key` 重放：`200`，`reused: true`，`user.id` 与首次一致
- 每个 `(tenant, identity_key)` 只对应一个 `kind: "agent"`、`status: "active"` 主体

```json
{
  "user": {
    "id": "agent_...",
    "user_id": "agent_...",
    "tenant_id": "tenant_...",
    "identity_key": "operations.agent.<stable-id>",
    "email": "agent-...@cloud-agent.invalid",
    "display_name": "...",
    "status": "active",
    "kind": "agent",
    "email_verified": false,
    "created_at": "..."
  },
  "identity_key": "operations.agent.<stable-id>",
  "reused": false
}
```

幂等/冲突规则：

| 情况 | 结果 |
| --- | --- |
| 同一租户、同一 `identity_key` 重放 | `200`，返回同一 user id；不修改既有主体 |
| 请求体出现 `email`（或其他未知字段） | `400 invalid_request`；不得按邮箱接管 |
| 派生邮箱/用户 id 已被非本绑定主体占用 | `409 conflict`；绝不修改真实用户 |
| 租户不存在 | `404 tenant_not_found` |
| 无/错 Bearer | `401 unauthorized` / `403 forbidden` |
| 服务主体无 `user.provision`/`user.write` | `403 forbidden` |

### `GET /admin/tenants/:tenantId/agent-identities/:identityKey`

读取既有绑定（`user.read`）。不存在或非 agent 一律 `404 not_found`，不区分跨租户。

## 3. 单次免密浏览器登录网址（AC-2）

### `POST /admin/tenants/:tenantId/agent-identities/:identityKey/login-links`

请求：

```json
{ "destination": "https://company.maplayer.top/approved/path" }
```

- `destination` 必须是 `https` 绝对 URL，且 origin 在服务端批准列表中（生产默认：`https://auth.<rootDomain>`、`https://o.<rootDomain>`、`https://l.<rootDomain>`、`https://company.<rootDomain>`；可用 `CLOUD_AGENT_LOGIN_ORIGINS` 逗号列表覆盖）。非批准跳转在签发时即 `400 destination_not_allowed`，消费时只使用服务端存储的目的地，忽略任何请求参数。
- 有效期固定 **600 秒**（10 分钟）。
- 随机授权码 32 字节（base64url），**仅在本次响应交付一次**；持久层只保存 `sha256` 哈希；不写入日志、审计、错误、指标、第三方请求、Referer 或截图。
- 绑定签发者（当前管理员/服务主体）、租户、Agent 主体、目的地、过期时间。

响应 `201`：

```json
{
  "grant_id": "alg_...",
  "user_id": "agent_...",
  "login_url": "https://auth.maplayer.top/api/agent-login?code=<once>",
  "expires_at": "...",
  "expires_in": 600
}
```

### 浏览器消费

1. `GET /api/agent-login?code=...`：仅返回确认页（HTTP 200），**不消费**。链接预览/预取（GET/HEAD）不会消耗；响应带 `Cache-Control: no-store`、严格 CSP；CSP `form-action` 放行 `'self'` 与签发白名单中的全部 https 源（Chromium 对表单提交后的整条 303 重定向链执行 form-action，必须放行目的地及其同站后续跳转；不泛放行 `https:`）。确认页 `Referrer-Policy: same-origin`：跨源消费与目的地跳转仍不带 Referer，同时保证表单提交携带合法 Origin（`no-referrer` 会使浏览器发送 `Origin: null` 而被消费校验拒绝）。
2. `POST /api/agent-login/consume`（表单 `code`、`csrf`）：要求 GET 时下发的 `agent_login_csrf` HttpOnly、SameSite=Lax Cookie 与表单值一致，且 `Origin` 为同一源、非 cross-site。通过后以原子条件更新单次消费（`consumed_at IS NULL` 且未过期），在 `auth.maplayer.top` 建立浏览器会话并 303 跳转到签发时绑定的目的地。
3. 拒绝：第二次、并发第二次、过期、伪造、跨租户、非批准目的地、缺少/不匹配 CSRF、跨站 Origin 均非 2xx；失败审计只记录原因类别（`csrf`/`invalid`/`expired`/`already_used`/`tenant_mismatch`/`user_unavailable`），不含码或会话凭据。

## 4. 会话列表与立即吊销（AC-3）

会话指由单次免密登录网址建立的合成 Agent 浏览器会话；其后续 OIDC 授权码/刷新凭据携带 `browser_session_id` 关联，访问令牌签发台账用于在线校验即时拒绝。人类真实账号/会话不在本功能范围，也不会被修改。

### `GET /admin/tenants/:tenantId/sessions?identity_key=...`

也可使用 `user_id=...`；不带过滤时最多返回该租户前 200 条活跃会话。`user.read`。返回脱敏字段（无 token、无 token hash、无邮箱）：

```json
{ "sessions": [
  { "session_id": "...", "tenant_id": "...", "user_id": "agent_...",
    "status": "active", "created_at": "...", "expires_at": "...",
    "destination_origin": "https://company.maplayer.top" }
] }
```

### `GET /admin/tenants/:tenantId/sessions/:sessionId`

`user.read`。跨租户/不存在均 `404 session_not_found`。

### `POST /admin/tenants/:tenantId/sessions/:sessionId/revoke`

`user.write`。立即：
- 标记该会话已吊销并删除浏览器 KV 会话；
- 将该会话关联的全部活跃 refresh token 置为已消费（下一次刷新 `invalid_grant`）；
- 将该会话签发的未过期访问令牌写入撤销台账（下一次 IdP `introspect` 返回 `active:false`；`/db/execTemplate` 在线校验拒绝）；
- 作废该合成主体尚未消费的单次登录网址（`login_grants_invalidated`），旧链接不能再建立会话。

只影响该会话的刷新/访问凭据；同主体其它活跃会话不受影响（未消费登录网址按主体一并作废）。响应：

```json
{ "revoked": true, "session_id": "...", "refresh_tokens_revoked": 1, "access_tokens_revoked": 1, "login_grants_invalidated": 0 }
```

### `POST /admin/tenants/:tenantId/agent-identities/:identityKey/sessions/revoke-all`

`user.write`。吊销该合成主体的全部活跃会话、全部 refresh token、全部已签发访问令牌，并作废其全部未消费登录网址。响应含 `sessions_revoked`、`login_grants_invalidated` 等计数。

### 禁用主体

沿用 `PATCH /admin/tenants/:tenantId/users/:userId` `{"status":"disabled"}`（`user.write`）；禁用后刷新一律 `invalid_grant`。`user.write` 之外的 scope 一律 `403`；跨租户会话 id 一律 `404`。

## 5. 在线校验/撤销契约（区分 IdP 单侧与 .157）

### IdP 单侧已实现

- `POST /t/:tenant/introspect`（RFC 7662 风格，`client_secret_basic`）：对**同一已签发访问令牌**在吊销后返回 `{"active": false}`。这是本轮提供的实际可用在线校验契约。
- `POST /t/:tenant/revoke`（RFC 7009 风格）：单票撤销 refresh / access token。
- 管理端会话/主体吊销写入相同撤销台账，introspect 立即生效。
- `/db/execTemplate` 在本地 JWT 验签后额外查询撤销台账，作为 IdP 受保护调用的示例。

### 边界（不得误称已测）

访问令牌是自包含 JWT；资源服务若只做本地 `jwtVerify` 而不调用 introspect/撤销接口，在自然过期前仍可能接受已吊销令牌。**Operations 资源侧下一请求 401 需要 .157 真实联调**，本单不宣称已端到端验证。请资源服务：
1. 对每个受保护请求调用 `POST /t/:tenant/introspect`（或缓存不超过极短 TTL，并在管理端吊销后失效）；
2. 或在资源侧实现等价的撤销同步，且完成 .157 联调后另报。

## 6. 刷新期（MCP OAuth）

- 受管 MCP 资源客户端（access token audience 为 `https://.../api/.../mcp`）的默认 refresh 绝对期下限为 **7776000 秒（90 天）**。
- 单次免密登录建立的合成 Agent 浏览器会话寿命与 90 天默认刷新绝对期对齐，不会在第 30 天截断有效 refresh；普通人类浏览器会话默认寿命仍为 30 天。
- 非 MCP 客户端维持既有 60 天默认，不改变旧客户端语义。
- 明确策略优先：remote grant 族仍以 grant 的 `expires_at` 为上限；`NO_REFRESH_TOKEN_CLIENT_IDS` 等既有停发语义不变。
- 访问令牌签发台账写入失败必须失败关闭：不交付访问令牌/refresh token，绝不静默吞错导致吊销找不到已签发凭据。

### 公司 MCP 精确会话撤销补充合同（Operations v0.13.158）

`POST /t/company/introspect` 仍按现有方式进行 confidential client 认证。仅对现有
公司资源网关（管理员登记的 first-party trusted、`client_credentials` 单一 grant、
audience=`company`、固定 `ac=gateway`），且访问令牌 audience **精确等于本租户受管
公司 MCP URL**、含三个新场景之一时，响应可额外返回
`{"active":true,"session_id":"<服务器登记的稳定会话ID>"}`。
该 ID 来自访问令牌 SHA256 签发台账及活跃合成 Agent 会话，核对租户、用户、签发
客户端、JTI、会话归属和失效时间；不读取 JWT 自报 session ID。发现台账/归属不一致、
已撤销或读失败时 `{"active":false}`，不输出会话元数据。普通用户、旧
`company.work` 以及其他合法 introspection 客户端仍只收到 `active`；
无 gateway 固定授权不得读取 ID。无需配置新增凭据。资源端不得将缺少可信会话 ID
的合成 Agent 请求当成已验证会话，且只能用明确的目标 ID 建立本地撤销屏障。

## 7. t/company MCP 资源与 scope（AC-4）

- 受管资源：`https://company.maplayer.top/api/mcp`。
- 精确支持：`company.self_upgrade`、`product.iterate`、`product.ops`；兼容旧 `company.work`（旧客户端 `allowedScopes` 不变）。
- 对新 DCR 客户端，省略 `scope` 时登记发现文档公布的全部公司范围（含 `openid`）；显式传入的范围自动补 `openid`。这仅规定该客户端今后可请求的范围，既不扩大既有客户端权限，也不为主体开通任何公司项目。
- `scope` 只是 IdP 授权范围，**不等于项目/代码权限**。本仓库不提供、也不自动生成项目/代码范围 claim；资源服务（.157/Operations）必须自行校验已批准的项目/代码范围，默认拒绝未知 scope/范围。
- resource/audience/租户不匹配：`invalid_scope`/`400`；未批准 scope：`400`。
- 本单不修改 Operations 当前接口，不下线 Operations 静态授权。

## 8. 错误码汇总

| HTTP | error | 含义 |
| --- | --- | --- |
| 400 | `invalid_request` | 字段/格式/CSRF/Origin 不合法 |
| 400 | `destination_not_allowed` | 目的地不在批准源 |
| 400 | `invalid_login_link` | 码无效/过期/已消费/跨租户不匹配（统一不外泄细节） |
| 401 | `unauthorized` | 缺失/未知管理 Bearer |
| 403 | `forbidden` | 服务主体 scope 不足或已撤销 |
| 404 | `tenant_not_found` / `not_found` / `session_not_found` | 目标不存在或跨租户 |
| 409 | `conflict` | 稳定身份绑定冲突（含试图按邮箱接管真实账号） |
| 409 | `user_unavailable` | 合成主体已禁用/过期/缺失 |
| 429 | 既有登录限流错误 | 与现有登录接口一致 |

## 9. 交付验证说明（当前轮）

- 本仓库内已用内存仓储与真实令牌签发链路验证 AC-1..AC-4 正反例（见 `tests/cloud-agent/`、`tests/oidc/company-mcp-scopes.test.ts`）。
- 真实生产部署、生产合成浏览器/API 烟测与 .157 资源端到端 401 验证需要对应生产权限与 Operations 联调窗口；若未具备，按“未上线/待验”记录，不以 CI 或隔离测试冒充生产证明。
