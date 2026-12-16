# D63 三址真实投递试点（不改账号、正常发信模式仍关）

**这是送达测试，不是账号验证。** 三家各一封，沿用生产发件人、Resend、纯文本＋HTML 的验证呈现、D1 准入/额度/抑制/结果计数和既有告警。正文明确标「投递测试」，直达认证域无权限的说明页；没有账户令牌，不能验证或改密，页面无表单、脚本、跳转或记录动作。不得用试点代替真实注册验证、找回、邀请的验收。

无 HTTP 发信入口。仅 Cloudflare Cron 可发起，HTTP 请求不能触发。全量发信和 K 均不得开启：`EMAIL_MODE` 必须明确是 `off`，不能有 `EMAIL_LIVE_STOPPED_AT`；收件 Worker 不参与。未配置的生产版本不发信，说明页也 404。禁止在 K/其他 IdP 试点在途时合并、部署或开窗。试点只在 2026-12-16 UTC 内开放一个 10 分钟窗口；最晚在 2026-12-17 00:00:00Z 硬截止，不依赖改密钥或手工撤闸。重新上传同一版本不能延长；2026-12-16 当日允许的最晚 START 为 23:50:00Z。独立 D1 先核私有清单、领整批；主库的单独表 `d63_delivery_pilot_once` 再原子领取一次，防止换试点 DB、nonce、窗口或重发版本再次发信。无用户数据，没有令牌、密码、账号指针；只增加单例领取 UTC 时间。逐址最多 QQ、Outlook、Gmail 各一封，供应商幂等键也固定。任一被挡或结果不明即停，无重启恢复、无补发。试点只读取指定绑定，不换 Resend key，不改 DNS，不建、不读、不改用户。

## 1. 开窗前和离线准备（owner）

1. 确认 K 已关且无未处理邮件、GitHub Actions、主线 Workers Builds 及所有预览构建均无排队或在途；整个窗口内冻结 `ma_hono` 的**所有分支 push（含草稿 PR）**、合并、手工发布及其他演练。预览即使不接生产流量也可能先上传为最新 Worker 版本，不能靠“没合 main”判断安全。确保 Resend 使用同一已验证发件身份，维持关追踪，查日、月余量至少 3，无异常冷却。三个地址须已授权接收，仅限本次，不使用真实产品账号。记下当前 **100% 生效**且 `EMAIL_MODE=off` 的 Worker 版本供回退；用同一个待用代码版本切回 off，避免回退其他修复。
2. 确认代码部署完成且 `0027_d63_delivery_pilot_once.sql` 迁移已按现有发布链自动应用。只读执行 `pnpm exec wrangler d1 execute DB --remote --command 'SELECT count(*) AS claimed FROM d63_delivery_pilot_once;'`，必须恰为 0。已是 1 就不要再开窗；不删不复位，不为本试点启动新主库。
3. 本地终端（勿开 shell 跟踪）用两个文件准备配置。开窗 UTC 时间精确到秒，预留足够的准备与 Cron 传播时间（至少提前约 20 分钟配置），不跨午夜。三个邮箱按提示输入，不回显；私有文件不进 git，不贴到对话。

   ~~~bash
   set +x
   umask 077
   PILOT_TMP="$(mktemp -d)"
   START='填未来 UTC：YYYY-MM-DDTHH:MM:SSZ'
   python3 scripts/email-delivery-pilot/prepare.py "$START" "$PILOT_TMP"
   ~~~

4. 从已发布的同版代码工作树复制配置到临时文件（留仓库根目录使入口路径不变），创建全新空 D1，加到**临时**配置，绝不替换主绑定 `DB`。从命令返回和配置比对新旧 D1 UUID，不同才执行两个初始化命令。

   ~~~bash
   PILOT_WRANGLER="$PWD/.d63-delivery-local-$$.jsonc"
   (set -C; cat wrangler.jsonc > "$PILOT_WRANGLER")
   PILOT_D1="ma-auth-d63-delivery-$(date -u +%Y%m%d%H%M%S)"
   pnpm exec wrangler d1 create "$PILOT_D1" --config "$PILOT_WRANGLER" \
     --binding EMAIL_DELIVERY_PILOT_DB --update-config

   # 双人/独立读回确认新库 UUID != DB UUID；不对主库执行下列两句。
   pnpm exec wrangler d1 execute "$PILOT_D1" --config "$PILOT_WRANGLER" --remote \
     --file scripts/email-delivery-pilot/schema.sql
   pnpm exec wrangler d1 execute "$PILOT_D1" --config "$PILOT_WRANGLER" --remote \
     --file "$PILOT_TMP/seed.sql"
   pnpm exec wrangler d1 execute "$PILOT_D1" --config "$PILOT_WRANGLER" --remote --command \
     "SELECT id,start,state FROM email_delivery_pilot_run; SELECT count(*) AS n FROM email_delivery_pilot_receipt;"
   ~~~

   预期一行 `ready`、时间为 START、明细 0。主库没有这个标记。试点 D1 只存起始时间、盐化清单指纹、收件服务商代号及阶段，不存地址。Cloudflare 的 `EMAIL_DELIVERY_PILOT` 作为不透明绑定上传，不是新 Resend 密钥；既有凭据不动、不读。

## 2. 装载和读回（owner）

先确认仍在短冻结、K 已关闭、预定窗口尚未开始。重新核 `deployments list` 的当前活动版本及 `versions list` 的最近上传版本。若出现预览上传、无法归属的版本或绑定变化，暂停并保留已验证的 off 活动版本；不能用向“最新版本”写 secret 的方式开窗。只有部署者/Cloudflare 管理员能添加 Cron 和收件清单。从**已确认合并后的精确 Git SHA**上传并使用保护文件，一次建指定版本，但不立即启流：

~~~bash
env -u EMAIL_DELIVERY_PILOT pnpm exec wrangler versions upload --config "$PILOT_WRANGLER" \
  --keep-vars --secrets-file "$PILOT_TMP/worker-secrets.json"
pnpm exec wrangler versions view <PILOT_VERSION_ID> --name ma-auth
~~~

核对新版本仅加 `EMAIL_DELIVERY_PILOT_DB`（新 UUID）、`EMAIL_DELIVERY_PILOT`（secret binding，值不回显），主库和原绑定不变；不能确认则停止。用渐进部署指令在**窗口开始前**启用这一个新版本：

~~~bash
pnpm exec wrangler versions deploy <PILOT_VERSION_ID>@100% --name ma-auth
pnpm exec wrangler deployments list --name ma-auth
~~~

在 Cloudflare **ma-auth → Settings → Trigger Events → Cron Triggers** 单独新增 `*/2 * * * *`，保留原本每日任务（部署前读实际列表，当前代码默认 `17 19 * * *`）。不使用一次性覆盖所有路由的命令。新增后读回触发器及已启流版本，允许 Cron 传播。若快到 START 还未核清，切回已记的 off 版本、删新增 Cron；不要靠手工 HTTP、替换主库、改时间/清领用状态来补救。

## 3. 看结果，及时止损

~~~bash
pnpm exec wrangler d1 execute "$PILOT_D1" --config "$PILOT_WRANGLER" --remote --command \
  "SELECT start,state,claimed_at,finished_at FROM email_delivery_pilot_run; SELECT provider,state,attempted_at,finished_at FROM email_delivery_pilot_receipt ORDER BY rowid;"
~~~

- 成功：批次 `completed`、逐家恰好一条 `provider_accepted`。与 Resend 对应时间的事件和内容类型回执核对；收件人继续核实真的到箱。应用的 `accepted_2xx` 只代表供应商受理。供应商已接收的邮件撤闸也收不回。
- 异常：`stopped`、`blocked_or_throttled`、`failed_or_unknown`、`attempting` 或窗口结束仍 `ready/claimed`，立即撤闸，查计数和供应商；**均不手工重发、不复位标记、不为同日创建新批**。抑制、限流、预算、网络或 4xx/5xx 按既有结果计数及公司告警核实。不读、不回传地址、URL、供应商正文、凭据。保留失败证据，不制造退信再试。
- 用户取证：各自打开 QQ、Outlook、Gmail，记录到达 UTC、收件箱/正常分类/垃圾/未着。原始邮件只取 `Authentication-Results` 的 SPF、DKIM、DMARC 及对齐域；记录 Return-Path **域**、DKIM 的 d/s，不转发原邮件和完整邮件头。建议从对应尝试起 ≤120 秒、非垃圾和非隔离、三项 pass；`Delivered` 不是收件箱证明。试点邮件为受控样本，不代表真实认证链接或所有客户邮箱。

## 4. 撤闸后才解冻

若需要中途止损，先在**独立试点 D1**把未完成单批标记为 stopped。已经领取某一封的旧执行可能仍在跑，不能召回；后续地址不能再领取。若 D1 不可用，直接撤到 off 并删临时 Cron，查清之前的受理结果，不补发。

~~~bash
pnpm exec wrangler d1 execute "$PILOT_D1" --config "$PILOT_WRANGLER" --remote --command \
  "UPDATE email_delivery_pilot_run SET state='stopped',finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=1 AND state IN ('ready','claimed');"
~~~

1. 用 `pnpm exec wrangler versions deploy <OFF_VERSION_ID>@100% --name ma-auth` 指定已实证的 off 版本（与“最新上传”无关），活动版本读回 100%。**只移除**临时 `*/2 * * * *`，确认原 Cron 仍在。如果预览或调度中出现任何意外，首先在独立 D1 写停（可用时）并撤到这个确切的 off 版本；不切到预览，也不用 `secret put` 去尝试关闭。即使回退失败，旧版本到 START+10 分钟就不产生后续发信，绝对 UTC 截止不能延长。撤闸不是召回已经领取的供应商请求；主 D1 永久一次性标记须保留，回退不撤销迁移。
2. **只有确认关闭后**，再清理临时配置残留。这个清理不是关闭条件，也不得改动任何生产密钥。避免后续上传继承最新的试点 secret：若最新版本仍带 `EMAIL_DELIVERY_PILOT`，先仅移除这个临时绑定（不改 Resend、Webhook 或公司告警凭据），再从原始 `wrangler.jsonc` 上传一份干净版本，读回之后才切流量。关闭中的旧版本继续承载流量。

   ~~~bash
   pnpm exec wrangler versions secret delete EMAIL_DELIVERY_PILOT --name ma-auth
   pnpm exec wrangler versions upload --config wrangler.jsonc --keep-vars
   pnpm exec wrangler versions view <CLEAN_VERSION_ID> --name ma-auth
   pnpm exec wrangler versions deploy <CLEAN_VERSION_ID>@100% --name ma-auth
   ~~~

   仅当干净版本的两个试点绑定均不存在、原绑定都保留且仍是 off 才部署。试点版本留在 Cloudflare 的历史记录，不重新启用；本步骤不承诺擦除平台的历史加密版本。参考 [Cloudflare secret 版本说明](https://developers.cloudflare.com/workers/configuration/secrets/) 和 [Cron 传播说明](https://developers.cloudflare.com/workers/configuration/cron-triggers/)。

3. 只读 GET 或 HEAD 核 `https://auth.maplayer.top/api/d63-delivery-pilot` 为 404；ck discovery 可读；正常验证重发仍是 off。对隔离 D1 只留脱敏回执，清理本地临时配置和目录；不删主库、告警或已有抑制。本地确认 git 只含代码和手册，不含任何试点输入，再解冻。
