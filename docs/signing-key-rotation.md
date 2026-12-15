# IdP 签名钥轮换与吊销手册

适用于改版完整部署后的单租户操作。本文不授权操作生产钥。新代码复用
`signing_keys` 的状态、`created_at`、`activated_at` 与 `retire_at`，无 D1 migration。
配置不含钥本文；私钥只在原 R2 密钥材料桶。备份轮换前后各做一次匹配的 D1/R2
恢复集；不要把令牌、私钥或管理员票据贴到回执里。

## 验证方缓存

| 验证面 | 已知 kid | 未知 kid |
| --- | --- | --- |
| [生产 fork .5 的 JWKS URL 实现](https://github.com/MainListActivity/surrealdb/blob/34b789f56a492e4d4fe63696edd81f11b35f5f7b/surrealdb/core/src/iam/jwks.rs#L18-L109) | 数据存储句柄按 URL 内存缓存，默认 43,200 秒；需要校验时才拉，无后台定时刷新 | 最近一次成功拉取后默认 300 秒内拒绝；过冷却后按请求刷新。默认远端请求上限 1,000 ms。检查所有节点的 `SURREAL_JWKS_CACHE_EXPIRATION_SECONDS`、`SURREAL_JWKS_CACHE_COOLDOWN_SECONDS`、`SURREAL_JWKS_REMOTE_TIMEOUT_MILLISECONDS` 实值 |
| [surreal_ck origin](https://github.com/MainListActivity/surreal_ck/blob/e5aa4f79c3b029449d7141f63633b7453fc300f9/server/src/oidc/jwks.ts#L23-L36) | jose 进程级远端 JWKS 缓存 300 秒，按需加载 | jose 冷却 30 秒，之后遇未匹配 kid 按需重拉；默认上游超时 15 秒 |
| [surreal_ck Cloudflare edge](https://github.com/MainListActivity/surreal_ck/blob/be6a4466/cloudflare/edge-proxy.ts#L652-L750) | 该 API 代理把受保护请求交给 origin，不另做 JWT 验签缓存。核对 [ops JWKS 公共代理](https://github.com/MainListActivity/surreal_ck/blob/be6a4466/server/src/routes/auth.ts#L150-L186) 的 HTTP 缓存 300 秒及任何额外 Cache Rule | 不额外解释 kid，代理/HTTP 缓存并不等同于验证器缓存 |

ma_hono 两条 JWKS 路由改为 `Cache-Control: no-store`，发现文档缓存不变。
旧版路径曾发 `max-age=300`；部署不会驱逐验证方已经加载的旧集合，也不会
覆盖站点自行配置的缓存规则。13 小时是本实现的 **最小** 等待窗，覆盖上表
默认 12 小时、已知 HTTP 层和余量，不是生产环境读回结果。若任一验证面配置更大、
额外代理、时钟差或离线缓存更长，提高 `cache_window_seconds`；无法确认则不激活。
浏览器直连数据库时由实际 SurrealDB 节点校验，不等同于清理浏览器缓存。

## 正常轮换

1. 核对全量流量已运行新版、三个验证面的时长、生产所有受影响客户端的**历史最长 JWT
   生命周期**。不要用当前配置倒推出旧票寿命：旧版可给不同客户端/认证方法配置不同寿命，
   已签票不会随配置改短。选择足以覆盖当前和历史长票及在途时钟偏差的
   `max_token_ttl_seconds`，至少 86,400；算不清就不切。旧钥曾签 100 小时时，应不低于
   360,000 秒再加所需余量。此值是操作员的历史上界承诺；数据库另拒低于任一当前
   客户端策略的值。Opaque refresh 票不是旧签名 JWT，不把它们的生命周期等同。
2. 管理员或持 `key.rotate` 的专用主体调用
   `POST /api/admin/tenants/<tenantId>/keys/rotate`，无 body，结果
   `status=prepublished`、新 `kid`、`published_at`。应用路由名不带 `/api`；
   若部署入口无此前缀，按现有管理入口调用。参数是租户 ID，不是 slug。
   这个旧路径和 UI 按钮现在**只预发布**，不会切签发。
   `GET /api/admin/tenants/<tenantId>/keys` 读取脱敏状态；
   按元数据实际 `jwks_uri` 读到新旧公钥都在，真实新签发的仍是旧 kid。
3. 从 `published_at` 至少等 `cache_window_seconds`；跨各 issuer、origin、edge
   以及每个承载 JWT ACCESS 的数据库节点确认缓存路径正常；不满足则停在预发布。
   然后 `POST /api/admin/tenants/<tenantId>/keys/<newKid>/activate`，JSON：
   `{"max_token_ttl_seconds":360000,"cache_window_seconds":46800}` 是 100 小时示例，
   不是现网默认 TTL。一次 D1 原子更新把候选置 active、所有旧 active 置 overlap；
   旧公钥至少保留至 `activated_at + token TTL + cache window`，签发器不再挑选它们。
   核对运营回执后只使用合成身份、无副作用端点，分别核旧票、新票与 JWKS。
   409 不切流；若候选缺材料，不激活，核实后由人类管理员吊销该候选并重新预发布。
   503 先读状态/JWKS/审计，不盲重试。可保留旧的正确回执，不保留票本身。
4. 到时公钥自动从新鲜 JWKS 和本地验签集合消失，不需 cron，也不删私钥。核未命中缓存时
   旧 kid 被拒且新票继续通过。旧票通常早已 `exp`；验收须把票据过期与取不到公钥分开。
   私钥实体清理由单独保留策略和备份授权决定。旧状态 `retired` 本来就没发布，不自动复活。
   异常时不要回退到旧代码：它只发布 active，会提前切断仍使用 overlap 的客户端。
   激活前可停住；激活后保留现有公钥窗口，修前进版本。不要把已吊销钥重新激活。

## 泄露：紧急路径

1. 人类管理员用独立可信登录通道发
   `POST /api/admin/tenants/<tenantId>/keys/<compromisedKid>/revoke`，
   JSON `{"confirm_kid":"<compromisedKid>"}`。正常轮换权限的机器主体不能用。
   active、overlap 或 prepublished 都可吊销；提交后新鲜 JWKS 立刻不发布该 kid，
   IdP 依赖该集合的新校验拒绝它。此动作不等待到期，不软回滚。没有其他签发钥时签发
   暂停，不让 cron 或自动 bootstrap 越过；后续生成并激活新候选。
   若已有一把**核验过、未泄露、已预发布**的钥，可同时提交
   `replacement_kid` 在同一原子写内切它；应急时可绕过预发布等待，接受可能有新票
   因验证器冷却暂被拒。若替代钥/结果不确定，不假定已吊销；读回确认。
2. 这是发行方立即移除，不是分布式即时拒绝。外部已缓存公钥仍可接受旧票或伪造票，
   直到缓存刷新/失效。停止或隔离受影响入口，清适用的 CDN/代理缓存，按现有发布
   手册逐节点刷新或重启 origin 和 SurrealDB 并重建受影响长连接；不能清空的验证器
   不准继续承载受影响流量。Cloudflare 转发层没有可代替 origin/DB 的验签缓存。
   已认证 session、WebSocket 和 LIVE 不会因 JWKS 变化被自动踢出；提前断连与重新认证
   是独立动作。轮换也不撤销 opaque refresh、用户 cookie、注册令牌等；按事故范围
   另行撤销或强制重登。读到新鲜 JWKS、每个节点拒旧票/允许新票、旧连接已结束后再恢复流量。
3. 审计区分 prepublished、activated、revoked。D1 状态和 JWKS 是即时读回依据，
   审计投递不是签发状态的事务组成。若 R2 成功、D1 拒绝或响应不明，可能有未引用
   对象；保留至依可信清单确认，不靠文件名猜测删钥。另外仍在途的已选旧签名操作
   可能完成；其结果在读到新鲜 JWKS 的验证方不能通过，不能以请求完成顺序证明撤销。

## 隔离验收

`pnpm exec vitest run tests/oidc/key-rotation.test.ts tests/oidc/jwks.test.ts tests/admin/service-principal-scopes.test.ts`。
夹具使用独立本地 Workerd D1、合成 RSA 钥/时钟、无真实凭据，不调生产。
覆盖原子切换、提前激活与私钥缺失拒绝、双钥可验、到时旧 kid 移除、紧急吊销立即刷新拒绝、
缓存旧集合仍接受（负例）、无替代钥时不自动补签发、其他租户不变。线上仅允许发布后只读
确认版本和 JWKS 缓存头；生产真换钥与既有连接清退不在补丁验收范围内。
