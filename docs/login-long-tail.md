# 登录导航长尾：只读定位

代码只为正常的 GET 授权入口与挑战策略读取写两条受控日志（收到和完成）。用现有登录链重现，不发起密码请求、换票、注册或发邮件。没有打开 Cloudflare Invocation Logs，没有新 HTTP 路径、响应头、统计写入、定时器或新权限（正常匿名流程仍会创建短时登录挑战）；无需修改登录、CAPTCHA、PKCE、限流、跨站防护、Cookie 或缓存配置。

## 取证

1. 从发布任务确认 ma-auth 的活动版本包含本改动；不使用预览版本。保留受影响的 UTC 时间窗，浏览器只记录固定阶段、相对时长、HTTP 状态和边缘机房缩写。不输出请求参数、头、Cookie、页面正文、地址或 HAR。
2. 有现有读取权限的维护者先在本机打开一段实时日志，再做少量匿名正常冷开。Tail 只能看到开启后的流量，不能回放历史。此命令可在没有持久化 Workers Logs 的情况下运行（使用已有 Workers Tail 读取权限）；若没有该权限，报告取不到，不新增或分享 token。只保存或转交过滤器的输出，不截图/保存 Wrangler 过滤前的事件、头或地址。

   ```sh
   pnpm exec wrangler tail ma-auth --format json --method GET --search auth_login_timing_v1 \
     | jq --unbuffered -c -f scripts/read-login-flow-timing.jq
   ```

   如果当前 Tail 模式在结构化日志上不返回搜索命中，短时间去掉 `--search auth_login_timing_v1`，保留同一个本机管道投影；不要落盘原始流。用完关闭 Tail。没有 Tail 回执、Tail 抽样、多个请求同时落在同一时刻时应标记为证据缺失，不按 UTC 近似硬匹配。需要精确匹配时，拥有权限的人可在 Cloudflare 内部使用所测单次请求已有的平台关联，并只返回匹配后的阶段数字，不把关联值发进公共日志。
3. 普通登录入口只做到登录输入框可见。每轮连静态资源也计，实际请求总数不可超过 200；留出余量、顺序执行、请求间留间隔、不自动补发；遇 HTTP 429、Cloudflare 额度错误、挑战或异常认证限制立即停止。记录失败样本，不用新一批覆盖旧失败。客户端冷开不保证 Worker 重启，需把边缘位置和浏览器样本方法标明。

## 读法

| 字段 | 含义 |
| --- | --- |
| `route` | `issuer_authorize`（含协议域跳转）、`browser_authorize`（认证域授权）、`challenge_info`（读取当前挑战的允许方法）；均为常量，不含租户和实际 URL |
| `first_fetch` | 该 isolate 的首个 fetch，哪怕上一条是其他路由也不会给下一次标首个；**不是冷启动耗时**，定时任务也可能比首个 fetch 更早 |
| `handler_ms` | Worker 入函数到返回/抛错的计时，不能代表浏览器 TTFB、Worker 进入前排队、纯 CPU 或写回最后一字节 |
| `platform_wait` / `policy_wait` | 程序等待配置、租户、客户端和方法策略的总毫秒，包含命中或等待另一并发请求正在加载的缓存 |
| `platform_d1` / `policy_d1` | 此次请求亲自执行的 D1 仓储读取，已包含在上面的等待，不要相加；`calls` 是仓储调用次数，不是 SQL 或网络往返次数 |
| `session_kv_read/write`, `session_d1_read` | 会话 KV 与 D1 账号状态校验；匿名请求没有会话 Cookie，本来就没有这些读写 |
| `challenge_d1_read/write`, `other_d1_write` | 登录挑战、授权码/同意挑战创建、已有审计等调用的阶段耗时；总计不代表单条 SQL 的服务端执行时间 |

`calls=0` 是未实际执行该类调用或走缓存等待，不等于真库耗时为 0。“请求在 Worker 内”要有同一次调用的取证：如浏览器约 18 秒、某 D1 阶段也约 18 秒才归到该存储等待。若 Worker 很快完成，去对应的 Cloudflare 边缘记录、Runtime 的 Startup time / Cold starts 继续拆网络与入队。仅 `first_fetch=true` 或同一分钟的启动指标，不能证明单次请求冷启动；反过来无日志也不能证明没进 Worker。静态登录 HTML 由 Pages 返回，单独记录它的等待和前端可输入时间。

## 冷缓存下减少一次 D1 往返

正常租户入口按 slug 读取租户和该租户的 issuer 列表，现用一个 D1 只读批次发送两条 SELECT。第二条也按同一唯一 slug 锁定租户 ID；没有匹配租户时不返回任何 issuer。不改变平台配置的先决检查、租户/客户端/策略缓存的键、30 秒时长和写后失效，也不提前读取未核对挑战的客户端策略。平台配置单独决定接入 host 与初始化路径，不能跨这个边界投机并行。D1 批次失败不缓存请求结果。

这降低了冷读取的一次网络往返；不能用它解释没有复现的秒级长尾。参考：[D1 batch](https://developers.cloudflare.com/d1/worker-api/d1-database/#batch)。

参考：[Workers 实时日志](https://developers.cloudflare.com/workers/observability/logs/real-time-logs/)、[Worker 计时器与 I/O](https://developers.cloudflare.com/workers/runtime-apis/performance/)、[Runtime 指标](https://developers.cloudflare.com/workers/observability/metrics-and-analytics/)。
