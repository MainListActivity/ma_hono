# W5 选库签发回执：先部署关闭版

此次 IdP 改动只新增 `o.<domain>/t/ck/scope-receipt` 与对应只读 `/status`，默认关闭。原 `/scope`、`/token`、授权码和登录不接受这一新协议，也不会成为 404/503 时的重签回退。IdP 关闸后先验生产；Origin 独立发布、核权及绑定完成以后才考虑 Web 开写类重发。

## 数据、失效与轮换的边界

- D1 只存 access token 的 AES-256-GCM 密文、不可逆的操作/认证指纹、过期和限批清理元数据；不存 refresh token、明文登录票、浏览器证明、密钥或账号资料。每次用独立 Secrets Store Worker 绑定取 32 字节密封钥，不用签名钥、TOTP 键或现有 hook secret 作密封钥。HKDF 用密封钥、原票摘要和只留内存的一次性浏览器证明派生每条密封钥；随机 IV 和绑定作认证数据。没有旧钥解密备选。
- 原票和签出的 access token 不会延长。行的可用期限取 **60 秒、原票绝对 exp、签出票绝对 exp 中最早者**。过期或撤销先拒，返回前再查现时成员、账号、票与密封钥；用户在签出票过期后，即使假设另处取得旧钥并解开密文，得到的也仍是已过期的票。**过期不是密码学上的擦除。** 轮换后新钥无法解开旧密文，这是 GCM 认证标签不匹配，不是靠 JWT 的 exp；丢失密封回执不重签。
- Time Travel 在 D1 Free 始终开启，可保留七天的加密历史。单独的回执库不进入公司自建的 IdP 备份。活表在正常流量中按分钟限批回收；已有每日维护定时器兜底，没有新增 Cron。流量中断、平台延迟时不承诺立即物理删除。关闸不延长任何行的有效期。
- [Secrets Store](https://developers.cloudflare.com/secrets-store/) 是账户级 Beta；[一个 store/账号、最多 100 个生产 secret](https://developers.cloudflare.com/secrets-store/manage-secrets/)。Worker 版本只记录 [store ID/secret 名](https://developers.cloudflare.com/api/workers/versions/methods/get/)，运行时每次异步读取引用，不保留旧值。不要用普通、随版本保留的 `secret_text`。撤下旧绑定、[删除旧 Store 条目](https://developers.cloudflare.com/secrets-store/manage-secrets/how-to/#delete-a-secret)、不复用名字，才能在正常运行路径上打断旧版本对旧钥的访问。当前公开资料没有承诺平台缓存失效/删除的精确时间，也不证明任何供应商历史副本已物理擦除。

## 给 owner：只在关闭版上线后准备资源

用已有本机 Cloudflare 登录，不把钥值复制到聊天、GitHub、环境变量赋值或终端参数。**不改生产身份 D1、不改现有签名钥、不另占 Cron。**

```sh
# 在 ma_hono 的仓库根目录；首次建一个用途独立的数据库。
pnpm exec wrangler d1 create ma-auth-w5-receipts
pnpm exec wrangler d1 execute ma-auth-w5-receipts --remote \
  --file workers/w5-scope-receipts/migrations/0001_init.sql
pnpm exec wrangler d1 execute ma-auth-w5-receipts --remote \
  --command 'SELECT schema_version, floor_ms FROM workspace_scope_receipt_clock WHERE id=1; SELECT count(*) AS n FROM workspace_scope_receipt;'
# 空库预期 schema_version=1、floor_ms=0、n=0。
```

Secrets Store 首次由有权限的 owner 在 Dashboard 初始化；账号只有一个 Store。获取其 ID 后，使用仓库所锁 Wrangler 的 **stdin** 支持。它会只显示 secret 名、ID 和 `REDACTED`；不要加 `--value` 或 shell 调试回显：

```sh
KEY_NAME="ma-auth-w5-receipt-kek-$(date -u +%Y%m%dT%H%M%SZ)"
set -o pipefail
openssl rand -hex 32 | pnpm exec wrangler secrets-store secret create "$STORE_ID" \
  --name "$KEY_NAME" --scopes workers --remote
```

Worker `ma-auth` 配置只使用以下非敏信息：

| 名称 | 类型和值 |
|---|---|
| `WORKSPACE_SCOPE_RECEIPT_DB` | D1 binding，指向 **ma-auth-w5-receipts** 的 UUID，不是身份库 `DB` |
| `WORKSPACE_SCOPE_RECEIPT_KEK` | **Secrets Store secret binding**，指向该 `STORE_ID` 和新 `KEY_NAME`，不是明文 var / `secret_text` |
| `WORKSPACE_SCOPE_RECEIPT_CLIENT_ID` | 现有正式 ck Web 的 confidential OAuth client ID（非 secret）；必须已是 first-party `client_secret_basic` |
| `WORKSPACE_SCOPE_RECEIPT_MODE` | 初始保持 `off`；只验配置时用 `prepared`；**不先设 enabled** |

Owner 核对现有客户端的 claim hook 仍是 `https://l.<domain>/api/internal/idp/default-scope`，已有的 Bearer header 不必另传、不必轮换。IdP 新的成员复核调用只能去同一可信 origin 的 `/api/internal/idp/workspace-receipt-authority`；拒绝重定向、不传登录票或浏览器证明给该回查面。

只读读回（上线前先 `off/false`，资源准备好后应是 `prepared/true`）：

```sh
curl --fail --silent --show-error --max-time 10 \
  https://o.maplayer.top/t/ck/scope-receipt/status
```

结果只有协议名、模式、绑定/独立表/受信客户端的就绪位；不读用户数据、不签票、不记录原票。不要用生产伪造 POST 触发异常。生产状态关闭版不需要新 CI 授权。一个已有权限的 operator 可以先做一次绑定确认；在所有后续部署能稳定保留绑定前，不开闸。现有资源脚本改写配置时不得把两个 D1 ID 当成一个。`wrangler` 按仓库配置部署，不能假定手工 D1、Secrets Store 绑定或 mode 会自动保留。Cloudflare [明确要求自动部署绑定 Worker 的 API token 可 Edit Secrets Store](https://developers.cloudflare.com/secrets-store/access-control/)，只读不够。不要默认扩大现有 CI token；由 owner 决定继续独立 operator 路径，还是另批准可持久发布的令牌/配置。没有可重复发布路径就保持 off。

## 切换和回退

1. Origin 用实际跨库事务绑定并固定唯一请求的 `last_selected_at` 和客户端 ID 回执，覆盖所有会动成员和签票的入口。确保 Origin 旧版调用不了新版 IdP 的回执操作；新版 IdP 回查 Origin 旧版时 fail-closed、绝不打旧签发路径。
2. 验证两侧具备兼容能力后才从 prepared 升为 enabled，再逐步启用 Web。浏览器用同一原票/绑定/ID 最多再发一次，页面离开、换身份、业务错误、不明签发绝不能自动重签或退回旧协议。跨库和账号授权已变化时拒绝交付；必须有独立实测。
3. 回滚先关 Web 写类重发，接着把 IdP 设置为 prepared/off、确认没有流量投到启用写协议的旧部署；常规登录与只读重发继续。已在途而结果不清的请求提示用户重试，由用户发起新操作。保留未到期认领数据，不通过删表或还原快照试图重新签发。
4. 密钥轮换也先关闸、用状态确认 100% 非启用，并排空已进入的短窗；生成新名字的新独立 Store 条目，绑定到新版本，验证 prepared，确认没有旧条目仍在被使用再按旧条目 ID 删除。**不回滚到旧绑定、不再创建同名条目、不保存旧钥。** 一次正常轮换不会改变同一请求的 D1 去重键。恢复过期前的 D1 快照，要先关闸并等待原回执窗口全过；禁止在旧去重记录缺失的窗口自动重播。

## 隔离验收

`pnpm exec vitest run --maxWorkers=2 tests/oidc/workspace-scope-receipt*.test.ts`：真实 Workerd 和 D1、独立密封钥、提交后丢回执、进程重启、并发、当前权限负例、撤销、原票/签出的票到期、错误主体/角色/链接、密文交换、旧密封钥删除与轮换。配套 Origin 仍需把许可代际覆盖至正式链路后用真实 fork 跑三类浏览器阻塞再开写路径。隔离试验不等同于 Cloudflare 实际服务的旧密钥传播证明。
