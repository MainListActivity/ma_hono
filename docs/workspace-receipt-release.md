# W5 选库回执：自动发布与开关

正式 ma-auth 继续走现有 GitHub Actions。`wrangler.jsonc` 中的身份 `DB`
和 `WORKSPACE_SCOPE_RECEIPT_DB` 各有自己的占位符，发布时按 _确切的绑定和数据库名_
解析。两库 UUID 必须不同；专用库不能已有不相干的业务表。两套迁移分别对各自 binding
运行，正式 Worker 活动版本须读回两条实际不同的 D1 绑定。
缺授权、错库或已有不相干数据时停止，不改用身份库。Cloudflare 的
[Worker 权限说明](https://developers.cloudflare.com/workers/authorization/workers/)
将 Worker 发布权限和直接访问 D1 的权限分开；
[创建新 D1 需要 D1 Write](https://developers.cloudflare.com/api/d1/methods/create/)。

正式自动发布管理唯一的 Cron 槽，以 `wrangler.jsonc` 的五分钟表达式替换旧的
每日表达式。只在 Cloudflare 读回仍是旧单条时才将新表达式交给 Wrangler 整组替换；
已是新单条就不发 schedules PUT。未知配置（如邮件演练）或发布准备期间变更均停止，不覆盖。
发布后必须精确读回新单条；本地生成的非生产配置不传 Cron，也不传空列表。
每日任务仍按事件的计划时间在 19:17 UTC 执行一次，不跟随每次清扫；初次换槽避开 18:57–19:21 UTC。
特殊邮件演练期间不要合并或手工派发。Cloudflare
[调度传播](https://developers.cloudflare.com/workers/configuration/cron-triggers/#2-update-configuration)
可能需要 15 分钟，控制面读回不代表运行已传播。
Cloudflare Workers Builds 的原始生产/预览路径不会生成绑定配置，其本地构建守卫会在上传前拒绝；
不修改 Cloudflare 构建设置。其他 Worker/Pages 不受此配置影响。

## Ordinary Worker secret

W5 密封钥放在 **`WORKSPACE_SCOPE_RECEIPT_KEK`** 普通 Worker secret 中：
32 字节随机数、64 个十六进制字符。它不是签票钥，不进 D1、Git、CLI 参数或日志。
模式与客户端 ID 本身非密，按普通 Worker secret 保存只是为了只保留这两项，
而不为整个项目开启 `--keep-vars`。请用已有的授权，勿开启 shell trace。

等待现有 GitHub 部署和 Worker 版本上传结束再操作。确保当前活动的是一个
100% 的已核验版本，不存在晚于它的预览/未部署版本。
[`wrangler secret put`](https://developers.cloudflare.com/workers/configuration/secrets/)
会创建并立即部署 Worker 版本；不要在发布或演练窗口混用。发布回执只报告绑定存在，不打印普通 secret 的值。
仓库不声明这些变量，普通发版继承现有 Worker secrets；未配置模式默认 off，凭据不符时即使已有模式也不开放写重发。

1. 两边代码都已发布、没有在途生产或预览上传时，保持 `WORKSPACE_SCOPE_RECEIPT_MODE=prepared`。
   首次配置需要独立密封钥和已有 ck first-party confidential 客户端 ID。不修改客户端 claim hook。
   将 Origin 当前 `IDP_HOOK_SECRET` 的**原值**通过 stdin 或已授权的 Cloudflare API 直接设置到
   ma-auth 普通 Worker secret `WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET`。不要带 `Bearer ` 前缀、换行或引号，不要输出、写入 Git 或命令参数。
   先读 `https://o.maplayer.top/t/ck/scope-receipt/status`：缺失或错误应是 `prepared/false`；
   等正确配对得到 `prepared/true`。就绪只验证真实 Origin 认证（无数据 GET，返回固定协议头的 204），
   不是登录或签发证据。该 GET 每 Worker 实例合并并最多缓存 5 秒；真实 POST 始终重新鉴权和核对当前权限，收到 401 立即清掉实例中的就绪缓存。
   两种请求都用同账号 `WORKSPACE_SCOPE_RECEIPT_AUTHORITY` HTTP service binding 进入现有
   `surreal-ck-hono-edge` HTTP handler，匹配代码固定的 HTTPS 站点和路径，再由原边缘代理转发给 Origin。
   不新增公网入口、不修改该 Worker 的检查、Origin 的 Bearer 鉴权或 ma-auth 的全局 fetch 兼容性。
   不经过第二次公网路由匹配；无绑定、超时、跳转或契约不符一律失败，不回退到同区公网 fetch。
   自动发布读回活动版本绑定的目标。普通登录、旧 `/scope`、邮件、JWKS 等照旧。参见 Cloudflare
   [HTTP service binding](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/http/)
   和[同区全局 fetch 的兼容性](https://developers.cloudflare.com/workers/configuration/compatibility-flags/#global-fetch-strictly-public)。
2. 不另建 Cron，核对自动发布读回唯一表达式 `2,7,12,17,22,27,32,37,42,47,52,57 * * * *`。
   状态页要先显示 `prepared/true`，且等到连续两个真实五分钟清扫回执
   （`result=ok`、`oldestExpiredAgeMs=null`、`scheduledTime` 相差 300000 毫秒）。
   没有票据或工作区重发，不把空表当签发证据。
3. 只有明确开闸窗口才将模式设为 `enabled`。可读/可重发窗口最长 60 秒，
   也不得超过原 access token 的原始有效期。只密封 access token，不写 refresh token
   或明文，不记票据、地址或客户端证明。实际过期行清理不是硬时限。

## 核对两轮生产清扫

保持 `prepared`，仅用现有的 Workers Tail 只读权限，在下一次 `:02 / :07 / :12 / … / :57` 前打开：

```sh
pnpm exec wrangler tail ma-auth --format json --search workspace_scope_receipt_cleanup \
  | jq --unbuffered -c -f scripts/read-w5-cleanup.jq
```

不加 HTTP 方法过滤、不手工触发 Cron，不保存未筛选的 Tail。过滤器只接受新 Cron 的
真实 scheduled envelope，分享 `scheduledTime`、`result`、`oldestExpiredAgeMs`。
失败时不伪造 backlog 数字；任何非 ok、非空积压、跳过一档或重复时间不能算两轮通过。
若没有输出，等调度传播并排除 Tail 抽样或文本搜索限制，可去掉 `--search`，保留 jq 过滤。

## 就绪仍为 false：短时只读定位

只在生产 `prepared`、固定 GET 状态路径写私有日志；无响应字段、存储写入、登录数据或凭据变更。
同实例每 15 秒最多两条完整轨迹，可分清该请求走了新的出站调用，还是复用了 5 秒缓存。
有 Workers Tail 读取权限的维护者先打开流，再执行一次正常状态 GET。在同一终端只保留
本地过滤后的内容，别保存 Tail 原始日志、请求头或事件体。使用已授权的维护方式，不新增或分享 token：

```sh
pnpm exec wrangler tail ma-auth --format json --method GET --search workspace_scope_receipt_readiness_v1 \
  | jq --unbuffered -c -f scripts/read-w5-readiness.jq
```

另一个终端运行一次 `curl -fsS --max-time 10 https://o.maplayer.top/t/ck/scope-receipt/status`。如果因
Tail 搜索格式没命中，短时去掉 `--search`，保留同一过滤器，距离前一次状态 GET 至少 15 秒后测试一次。
Tail 抽样、没抓住时间窗或客户端掉线都可能丢证据；没有收到 `received`，不能单凭这一点判定未到 Worker。

- `received` 表示已进入 Worker；`worker_*_before_result` 或 `worker_returned_without_result` 表示未完成状态判定；
  本地校验类 `result` 没有出站（含 `authority_service_unavailable`）。`dispatch` 仅证明调用了专用绑定，不等于已到达 Origin。
- `probe: cached` 是复用的探测结果，没有再出站。 `probe_timeout` / `probe_transport_failed` 是超时/传输异常；
  `probe_not_found`、`probe_upstream_error` 或其它响应契约类失败只能证明收到了拒绝，不自动归因到 Origin。
  只有 `probe_verified` 表示真正读到了所要求的凭据 204 加协议头。
- 如果是 `receipt_schema_*`，再只读查**独立回执 D1**，预期 `schema_version=1`，无返回或报错均失败：

  ```sql
  SELECT schema_version FROM workspace_scope_receipt_clock WHERE id=1
    AND EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table' AND name='workspace_scope_receipt')
    AND NOT EXISTS (SELECT 1 FROM sqlite_schema WHERE type='table'
      AND name IN ('tenants','users','oidc_clients','audit_events'));
  ```

Origin 若收到了 Hono 请求，401 有逐条日志，204 进每分钟的按路径聚合。不要把没有逐条 Origin 日志当成
没发请求；如有出站但无 Origin 证据，再看同一 UTC 窗口的边缘记录和实际 Worker 路由类型。

回退设置 `prepared/off`，检查 100% 活动版本并让已进入的操作退场。轮换先关闸并
至少排空原 60 秒窗口，生成独立新钥后再恢复。新版本无旧钥解密备选；普通 Worker
secret 属于具体版本，[旧版本可能被重新部署](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)，
这不等于旧钥被加密擦除。禁止把带旧钥/旧开关的历史版本作为回退；从绿色提交以当前
secret 重发关闭版本。不要删去重表或回退旧 D1 快照以重签。
