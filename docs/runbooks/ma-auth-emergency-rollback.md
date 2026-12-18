# ma-auth 紧急回退手册

只适用于托管 ma-auth Worker。先选操作：

- **只停止选库写请求重发（W5）**：前滚，只在当前已验证代码的新版本设置 `WORKSPACE_SCOPE_RECEIPT_MODE=prepared`。不改 KEK、身份回查凭据、邮件模式、D1、路由或 Cron。
- **代码回归**：只有上一个实际承载流量的版本已知良好，并兼容当前配置、密钥和数据时才切回。不要把上一个下载、上传或构建的版本当成上一个已部署版本。
- **涉及密钥泄露或轮换**：不要用历史 Worker 重新激活旧密钥。即使 binding 同名，也可能含旧值；不使用 `force`，不导出 secret。用当前有效密钥发布已验证的修复。

Cloudflare 部署旧版本时使用**该版本**的代码和版本化绑定，不会把当前 secret 自动叠加给旧代码。D1/KV/R2 数据及迁移不会跟随回退。GET 能证明名称、类型和非秘密资源指向，不能证明两个版本的 secret 值一致，也不能证明老代码兼容新数据。[版本与部署](https://developers.cloudflare.com/workers/versions-and-deployments/) · [回滚约束](https://developers.cloudflare.com/workers/versions-and-deployments/rollbacks/)

## 1. 只读预检

值守人暂停本仓合并、手动发布、Cloudflare 构建和其他设置写入，直到读回复核完成。确认没有在途发布。`CLOUDFLARE_ACCOUNT_ID`、`CLOUDFLARE_API_TOKEN` 只在本机安全环境里设置；查读用目标账号的 `Workers Scripts Read`，写操作才使用有权的 `Workers Scripts Write`，不更改 CI 的凭据。选用非默认 Worker 时，在本机设置 `MA_AUTH_WORKER_NAME`。若要校验回查 service 确实名为事先批准的目标，设置 `MA_AUTH_EXPECTED_AUTHORITY_SERVICE`。

```bash
gh run list -R MainListActivity/ma_hono --workflow deploy.yml --limit 50 \
  --json databaseId,status,headSha --jq '[.[] | select(.status != "completed")]'

bash scripts/ma-auth-rollback-dry-run.sh previous   # 只读：代码回退
bash scripts/ma-auth-rollback-dry-run.sh prepared   # 只读：关闭 W5 的写重发
```

[预检脚本](../../scripts/ma-auth-rollback-dry-run.sh)只对固定的 Cloudflare API 发 GET，无部署和 secret 写命令。它校验单一 100% 活动版本、最新上传、独立且不混用的两个 D1，以及 W5 绑定；对代码回退还比较前后版本的绑定名称和类型，及 D1、KV、R2、service 指向。`dry-run-only` 不是上线批准。脚本不会比较 secret 或普通变量的值，也不会检查 schema 或实际业务行为；这些由值守人按可信发布记录、密钥轮换记录和迁移兼容性独立确认。缺字段、权限错误、活动流量分流、绑定变化或并发写入时停止。复读不能替代维护窗口：API 没有公开的“仅当现有活动 deployment ID 未变才写”条件。

准备本机的通用读回函数。以下只读命令和后面的写命令不要放在同一段自动执行，不在日志保留原始响应：

```bash
set +x
W="https://api.cloudflare.com/client/v4/accounts/${CLOUDFLARE_ACCOUNT_ID:?}/workers/scripts/${MA_AUTH_WORKER_NAME:-ma-auth}"
cfapi() {
  printf 'Authorization: Bearer %s\n' "${CLOUDFLARE_API_TOKEN:?}" |
    curl -q -sS --no-location --retry 0 --max-time 20 --proto '=https' -H @- "$@"
}
read_active() {
  cfapi "$W/deployments" | jq -cer '
    select(.success == true) | .result.deployments[0] |
    select((.versions|length)==1 and .versions[0].percentage==100) | {id,versions}'
}
read_latest() {
  cfapi "$W/versions?per_page=1" | jq -er '
    select(.success == true) | .result.items[0].id | strings'
}
read_binding_metadata() {
  cfapi "$W/versions/$1" | jq -ceS --arg id "$1" '
    select(.success == true and .result.id == $id and (.result.resources.bindings|type) == "array") |
    [.result.resources.bindings[] |
      if .type == "d1" then {name,type,d1_id:.id}
      elif .type == "secret_text" or .type == "secret_key" then {name,type}
      else empty end] | sort_by(.name)'
}
read_active
read_latest
```

## 2. 代码回退（以下 POST 只由值守人执行）

先做 `PLAN=$(bash scripts/ma-auth-rollback-dry-run.sh previous)`，核对目标确实是前一个曾承载 100% 流量的良好版本。若 key 已轮换、目标模式未知或不符合当前要求、D1 schema 不向后兼容，就停止。事故中不要激活旧 `enabled` 版本来停 W5。保存 `BEFORE_META=$(read_binding_metadata "$(jq -r .active.version_id <<<"$PLAN")")` 供变更后核对。

确认窗口和目标后，紧挨着复读，再执行写操作。请求失败、超时或回执不明时先读回，不重发、不加 `force`。[Cloudflare Deployments API](https://developers.cloudflare.com/api/workers/deployments/methods/create/)

```bash
NOW=$(bash scripts/ma-auth-rollback-dry-run.sh previous) &&
  [ "$NOW" = "$PLAN" ] &&
  BODY=$(jq -ce 'select(.result=="dry-run-only" and .proposedMethod=="POST") | .proposedBody' <<<"$NOW") &&
  cfapi -X POST "$W/deployments" -H 'Content-Type: application/json' --data "$BODY" |
  jq -e '
    if .success == true then {success,deployment:(.result|{id,versions})}
    else {success,error_codes:[.errors[]?.code]} | ., false end'
```

验收：控制面 `read_active` 的 deployment ID 等于写入回执，新活动版本是审定目标 @100%。在本机用 `read_binding_metadata` 读取活动 UUID，结果等于 `BEFORE_META`。应用的 discovery、JWKS 和邮件/W5 状态符合事先核对的预期。读回相同绑定仍不是值相同的实证。读回不一致就停止并排查，不再尝试另一个历史版本。

## 3. 只停止 W5 写重发（以下 PUT 只由值守人执行）

若只读状态已是 `prepared`，不再写。否则确认当前代码通过正常路径发布，且最新上传 UUID 等于当前唯一的活动 UUID。执行 `PLAN=$(bash scripts/ma-auth-rollback-dry-run.sh prepared)`。如果输出 `STOP_latest_is_not_active`，先按 `10215` 段落处置，不尝试写。保存 `BEFORE_META` 同上。

```bash
NOW=$(bash scripts/ma-auth-rollback-dry-run.sh prepared) &&
  [ "$NOW" = "$PLAN" ] &&
  BODY=$(jq -ce 'select(.result=="dry-run-only" and .proposedMethod=="PUT") | .proposedBody' <<<"$NOW") &&
  cfapi -X PUT "$W/secrets" -H 'Content-Type: application/json' --data "$BODY" |
  jq -e '
    if .success == true then {success}
    else {success,error_codes:[.errors[]?.code]} | ., false end'
```

写入的是非机密模式枚举 `prepared`（`secret_text`），只通过[单项 Worker secret 接口](https://developers.cloudflare.com/api/workers/secrets/methods/update/)更新。以新版本承载 100% 且等于最新上传为准，不以 PUT 的 HTTP 200 代替验证。

本机把 `AUTH_ISSUER` 填为已经核对的 HTTPS 租户 issuer（例如 `https://issuer.example.invalid/t/tenant`，无末尾斜杠），使用正常网络入口，下面只发 GET，不登录、不签票：

```bash
read_active
read_latest
ACTIVE_VER=$(read_active | jq -er '.versions[0].version_id')
AFTER_META=$(read_binding_metadata "$ACTIVE_VER")
[ "$AFTER_META" = "$BEFORE_META" ]

curl -q -fsS --no-location --max-time 10 --proto '=https' -H 'Cache-Control: no-cache' \
  "${AUTH_ISSUER:?}/scope-receipt/status" |
  jq -e '{mode,bindingsReady} | select(.mode=="prepared" and .bindingsReady==true)'
curl -q -fsS --no-location --max-time 10 --proto '=https' \
  "$AUTH_ISSUER/.well-known/openid-configuration" |
  jq -e --arg expected "$AUTH_ISSUER" '
    {issuer,jwks_uri} | select(.issuer==$expected and (.jwks_uri|type)=="string")'
cfapi "$W/schedules" | jq -e 'select(.success==true) | [.result.schedules[] | .cron]'
```

预期原 Cron 不变、Discovery 正常、`prepared / bindingsReady=true`。`prepared` 即关闭新 W5 写重发；若 `bindingsReady=false`，就绪另有问题，不能算完整通过。正常登录与旧 `/scope` 路径不改；已签票不吊销，回执期限不延长，原清扫继续。传播和在途请求不保证瞬时清空，不能用一个测点宣布全网已生效。

### 10215：最新版本未部署

1. 先停 PUT，用 `read_active` 与 `read_latest` 查版本。不切到未知预览、不强制、不删未知版本，也不要从未经核验的最新版执行 `versions secret put`。
2. 若正常运行代码健康，只在无并发发布、`main` 精确等于已审核且仍适用当前凭据和 schema 的良好 SHA 时，值守人触发**一次**原有 `deploy.yml`。不要对着未知的 `main` 或未知分支发布。

```bash
test "$(gh api repos/MainListActivity/ma_hono/git/ref/heads/main --jq .object.sha)" \
  = "${KNOWN_GOOD_SHA:?fill the full approved commit SHA}" &&
gh workflow run deploy.yml -R MainListActivity/ma_hono --ref main
```

3. 确认实际 run 的 `headSha` 等于审定 SHA、正常完成，独立 D1/authority/secret 名称类型和应用状态读回通过；它的版本必须同时为**最新上传**和**活动 100%**。出现第三个版本或结果不明就停止。重新做 `prepared` 预检，检查是否已关闭；仅在未关闭且全部条件满足时再试**一次** PUT。若仍是 `10215`，升级为发布事故处理，不循环重跑。

## 演练边界

用隔离测试或仅 GET 的预检练习。不得为演练在生产上传未部署版本、切实际流量、写 secret 或修改 Cron。模拟响应应明确标注；不能用模拟证明某个生产旧版本仍持有当前 secret 值。复核部署历史时不要把非秘密绑定 ID、账号 ID 或完整响应转发到公开渠道。
