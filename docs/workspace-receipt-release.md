# W5 选库回执：自动发布与开关

正式 ma-auth 继续走现有 GitHub Actions。`wrangler.jsonc` 中的身份 `DB`
和 `WORKSPACE_SCOPE_RECEIPT_DB` 各有自己的占位符，发布时按 _确切的绑定和数据库名_
解析。两库 UUID 必须不同；专用库不能已有不相干的业务表。两套迁移分别对各自 binding
运行，正式 Worker 活动版本须读回两条实际不同的 D1 绑定。
缺授权、错库或已有不相干数据时停止，不改用身份库。Cloudflare 的
[Worker 权限说明](https://developers.cloudflare.com/workers/authorization/workers/)
将 Worker 发布权限和直接访问 D1 的权限分开；
[创建新 D1 需要 D1 Write](https://developers.cloudflare.com/api/d1/methods/create/)。

正式自动发布生成的配置不包含 Cron（包括不传空列表），不覆盖 owner 已设置的单条
定时器，并在部署前后只读比对当前值。现役每日 19:17 UTC 的班次保留；
准备 W5 时由 owner 以既有单槽切换到五分钟表达式，特殊邮件演练期间不要合并或手工派发。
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
会创建并立即部署 Worker 版本；不要在发布或演练窗口混用。代码不会读回普通 secret 的值。
仓库不声明三项变量，所以普通发版继承现有 Worker secrets；缺配置时默认 off，绝不自动启用。

1. 关闭状态设置断言好的独立密封钥，并设置已存在的 ck confidential 客户端 ID；
   打开准备状态只设置 `WORKSPACE_SCOPE_RECEIPT_MODE=prepared`。客户端仍走原来的认证和受信核权。
2. 只替换现有一条 Cron 为 `2,7,12,17,22,27,32,37,42,47,52,57 * * * *`。
   每天 19:17 UTC 仍执行原有维护。状态页要先显示 `prepared/true`，且等到连续两个真实
   五分钟清扫回执（`result=ok`）。没有票据或工作区重发，不把空表当签发证据。
3. 只有明确开闸窗口才将模式设为 `enabled`。可读/可重发窗口最长 60 秒，
   也不得超过原 access token 的原始有效期。只密封 access token，不写 refresh token
   或明文，不记票据、地址或客户端证明。实际过期行清理不是硬时限。

回退设置 `prepared/off`，检查 100% 活动版本并让已进入的操作退场。轮换先关闸并
至少排空原 60 秒窗口，生成独立新钥后再恢复。新版本无旧钥解密备选；普通 Worker
secret 属于具体版本，[旧版本可能被重新部署](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)，
这不等于旧钥被加密擦除。禁止把带旧钥/旧开关的历史版本作为回退；从绿色提交以当前
secret 重发关闭版本。不要删去重表或回退旧 D1 快照以重签。
