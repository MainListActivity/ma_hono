#!/usr/bin/env bash
# setup-cf-resources.sh
# 幂等地配置 Cloudflare 资源。只在隔离的临时配置解析 D1 ID，不改仓库模板。
# 本地和 CI 通用，CI 需设置 CLOUDFLARE_API_TOKEN 和 CLOUDFLARE_ACCOUNT_ID 环境变量。
#
# 部署拓扑：
#   auth.{ROOT_DOMAIN}        → Cloudflare Pages（admin + 租户登录 SPA）
#   auth.{ROOT_DOMAIN}/api/*  → Worker 路由（覆盖 Pages，处理所有 Hono API）
#   o.{ROOT_DOMAIN}/*         → Worker 路由（OIDC 协议端点专用子域名）
#
# 本脚本只发布现有生产 Worker。根域名由仓库中的生产目标固定；
# 可选的 ROOT_DOMAIN 只用于核对，不能改变发布目标。

set +x
set -euo pipefail

if ! [[ "${CLOUDFLARE_ACCOUNT_ID:-}" =~ ^[a-fA-F0-9]{32}$ ]]; then
  echo "[error] CLOUDFLARE_ACCOUNT_ID 缺失或格式无效" >&2
  exit 1
fi
if [ -z "${CLOUDFLARE_API_TOKEN:-}" ] || [[ "$CLOUDFLARE_API_TOKEN" =~ [[:space:][:cntrl:]] ]]; then
  echo "[error] CLOUDFLARE_API_TOKEN 缺失或格式无效" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$SCRIPT_DIR/../wrangler.jsonc"
umask 077
STATE=$(mktemp -d)
trap 'rm -rf "$STATE"' EXIT
BOUND_CONFIG="${MA_AUTH_BOUND_CONFIG:-$STATE/worker-release.json}"
export MA_AUTH_BOUND_CONFIG="$BOUND_CONFIG"
API_CONFIG="$STATE/resource-cli.json"
printf '{"name":"ma-auth","send_metrics":false}\n' > "$API_CONFIG"

WORKER_NAME="ma-auth"
PAGES_PROJECT="ma-hono-admin"
D1_NAME="ma-hono"
W5_NAME="ma-auth-w5-receipts"
W5_BINDING="WORKSPACE_SCOPE_RECEIPT_DB"
CF_API="https://api.cloudflare.com/client/v4"
LEGACY_CRONS='["17 19 * * *"]'
export MA_AUTH_SYNC_W5_CRON=0
KV_NAMES=("ADMIN_SESSIONS_KV" "USER_SESSIONS_KV" "REGISTRATION_TOKENS_KV")
node "$SCRIPT_DIR/ma-auth-deploy-plan.mjs" validate-template "$TEMPLATE"

refuse_target() {
  printf 'ma_auth_deploy stage=production_target status=refused reason=%s\n' "$1" >&2
  exit 1
}

read_metadata() {
  printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" |
    curl -q --fail --silent --show-error --no-location --retry 0 --max-time 15 --proto '=https' \
      --header @- --request GET "$1"
}

# This metadata call is read-only and returns the currently active deployment first.
# Require a single 100% version, not the most recent uploaded Worker version.
read_active_version() {
  read_metadata "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/scripts/$WORKER_NAME/deployments" |
    jq -er --arg uuid "$UUID" '
      select(.success == true) | .result.deployments[0].versions
      | select(type == "array" and length == 1 and .[0].percentage == 100)
      | .[0].version_id | strings | select(test($uuid))
    '
}

# Verify the domain and its uniquely matched active Zone before migrations,
# provider provisioning, Worker upload, routes, or Pages writes.
if ! PINNED_ROOT_DOMAIN=$(jq -er '.rootDomain | strings | select(length > 0)' "$SCRIPT_DIR/ma-auth-production-target.json" 2>/dev/null); then
  refuse_target missing_repository_root_domain
fi
if [ "$PINNED_ROOT_DOMAIN" != 'maplayer.top' ]; then
  refuse_target repository_root_domain_mismatch
fi
if [ "${ROOT_DOMAIN+x}" = x ] && [ "$ROOT_DOMAIN" != "$PINNED_ROOT_DOMAIN" ]; then
  refuse_target supplied_root_domain_mismatch
fi
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  [ "${GITHUB_REF:-}" = refs/heads/main ] || refuse_target not_main_release
elif [ "${ROOT_DOMAIN:-}" != "$PINNED_ROOT_DOMAIN" ]; then
  # Do not turn a local invocation without an explicit target into a production deploy.
  refuse_target manual_production_target_not_confirmed
fi
ROOT_DOMAIN="$PINNED_ROOT_DOMAIN"
AUTH_DOMAIN="auth.${ROOT_DOMAIN}"
OIDC_DOMAIN="o.${ROOT_DOMAIN}"
if ! ZONE_ID=$(read_metadata "$CF_API/zones?account.id=$CLOUDFLARE_ACCOUNT_ID&name=$ROOT_DOMAIN&status=active&match=all" |
    jq -er --arg domain "$ROOT_DOMAIN" --arg account "$CLOUDFLARE_ACCOUNT_ID" '
      select(.success == true and (.result_info.total_pages // 1) == 1) | .result
      | select(type == "array")
      | map(select(.name == $domain and .status == "active" and .account.id == $account))
      | select(length == 1) | .[0].id | strings | select(test("^[a-fA-F0-9]{32}$"))
    '); then
  refuse_target no_unique_active_zone
fi
printf 'ma_auth_deploy stage=production_target status=verified domain=%s\n' "$ROOT_DOMAIN"

UUID='^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
if ! ROLLBACK_VERSION=$(read_active_version); then
  printf 'ma_auth_deploy stage=rollback_preflight status=refused reason=no_verified_single_active_version\n' >&2
  exit 1
fi
printf 'ma_auth_deploy stage=rollback_preflight status=verified rollback_version=%s\n' "$ROLLBACK_VERSION"

report_public_readback_failure() {
  local reason="$1" http="$2" active
  if ! [[ "$http" =~ ^[0-9]{3}$ ]]; then http=unknown; fi
  if ! active=$(read_active_version); then active=unknown; fi
  printf 'ma_auth_deploy stage=w5_public_readback status=%s http=%s active_version=%s rollback_version=%s\n' \
    "$reason" "$http" "$active" "$ROLLBACK_VERSION" >&2
}

report_provider_failure() {
  local stage="$1" file="$2"
  printf 'ma_auth_deploy stage=%s status=failed\n' "$stage" >&2
  # Precise numeric status/error codes are sufficient for scope diagnosis.
  # No authenticated headers, SQL values, or provider error bodies in CI logs.
  grep -Eoi 'HTTP ?[45][0-9]{2}|\[code: [0-9]+\]|unauthorized|forbidden|timed out' "$file" \
    | sort -u >&2 || true
}

snapshot_cron() {
  local stage="$1" out="$2" http
  if ! http=$(printf 'header = "Authorization: Bearer %s"\n' "$CLOUDFLARE_API_TOKEN" | \
      curl --config - --silent --show-error --retry 0 --max-time 15 --output "$STATE/cron-api.json" \
        --write-out '%{http_code}' "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/workers/scripts/$WORKER_NAME/schedules"); then
    printf 'ma_auth_deploy stage=%s status=connection_failed\n' "$stage" >&2
    return 1
  fi
  if [ "$http" != 200 ]; then
    printf 'ma_auth_deploy stage=%s status=failed http=%s\n' "$stage" "$http" >&2
    jq -r '.errors[]? | .code | select(type == "number") | "cloudflare_error_code=\(.)"' "$STATE/cron-api.json" >&2 || true
    return 1
  fi
  if ! jq -ce --argjson legacy "$LEGACY_CRONS" --argjson desired "$APPROVED_CRONS" '
    select(.success == true) | .result.schedules | select(type == "array")
    | map(.cron)
    | select(. == $legacy or . == $desired)
  ' "$STATE/cron-api.json" > "$out"; then
    printf 'ma_auth_deploy stage=%s status=refused reason=unrecognized_cron_or_active_drill\n' "$stage" >&2
    return 1
  fi
}

# Only the authorized single-slot migration is allowed; an unknown scheduler
# can be a temporary drill. Refuse before provisioning, and recheck at upload.
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  APPROVED_CRONS=$(node "$SCRIPT_DIR/ma-auth-deploy-plan.mjs" approved-crons "$TEMPLATE")
  snapshot_cron cron_before "$STATE/cron-before"
  if [ "$(cat "$STATE/cron-before")" = "$LEGACY_CRONS" ]; then
    export MA_AUTH_SYNC_W5_CRON=1
  fi
fi

# --- D1: resolve exact names independently; no lookup/create on failed listing ---
refresh_d1_inventory() {
  if ! pnpm exec wrangler d1 list --config "$API_CONFIG" --json > "$STATE/d1-list" 2> "$STATE/error"; then
    report_provider_failure d1_list "$STATE/error"
    return 1
  fi
  jq -e 'type == "array" and all(.[]; type == "object" and (.name | type == "string"))' "$STATE/d1-list" >/dev/null
}
resolve_d1() {
  jq -er --arg name "$1" '
    map(select(.name == $name))
    | if length == 0 then "absent"
      elif length == 1 then .[0].uuid | select(type == "string" and test("^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$"))
      else error("duplicate_d1_name") end
  ' "$STATE/d1-list"
}
create_d1() {
  local name="$1" stage="$2"
  printf 'ma_auth_deploy stage=%s status=requested\n' "$stage"
  if ! pnpm exec wrangler d1 create "$name" --config "$API_CONFIG" --update-config=false > "$STATE/create" 2> "$STATE/error"; then
    report_provider_failure "$stage" "$STATE/error"
    return 1
  fi
  refresh_d1_inventory
}

refresh_d1_inventory
DATABASE_ID=$(resolve_d1 "$D1_NAME")
if [ "$DATABASE_ID" = absent ]; then
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    echo "ma_auth_deploy stage=identity_d1 status=refused reason=existing_identity_d1_not_found" >&2
    exit 1
  fi
  create_d1 "$D1_NAME" identity_d1_create
  DATABASE_ID=$(resolve_d1 "$D1_NAME")
fi
if [ "$DATABASE_ID" = absent ]; then
  echo "ma_auth_deploy stage=identity_d1 status=refused reason=database_not_visible" >&2
  exit 1
fi
RECEIPT_DB_ID=$(resolve_d1 "$W5_NAME")
if [ "$RECEIPT_DB_ID" = absent ]; then
  create_d1 "$W5_NAME" w5_d1_create
  # Re-read both names from the same post-create inventory. Never replace the
  # independently verified identity target during W5 provisioning.
  if [ "$(resolve_d1 "$D1_NAME")" != "$DATABASE_ID" ]; then
    echo "ma_auth_deploy stage=w5_d1_create status=refused reason=identity_binding_changed" >&2
    exit 1
  fi
  RECEIPT_DB_ID=$(resolve_d1 "$W5_NAME")
fi
if [ "$RECEIPT_DB_ID" = absent ]; then
  echo "ma_auth_deploy stage=w5_d1_create status=refused reason=dedicated_database_not_visible" >&2
  exit 1
fi

# --- KV ---
# Keep this compatible with the macOS system Bash (3.2), which does not
# support associative arrays.
ADMIN_SESSIONS_KV_ID=""
USER_SESSIONS_KV_ID=""
REGISTRATION_TOKENS_KV_ID=""
for KV_NAME in "${KV_NAMES[@]}"; do
  echo "[KV] 查找或创建 $KV_NAME ..."
  KV_ID=$(pnpm exec wrangler kv namespace list --config "$API_CONFIG" 2>/dev/null | jq -r ".[] | select(.title==\"$KV_NAME\") | .id // empty")
  if [ -z "$KV_ID" ]; then
    echo "[KV] 不存在，创建中..."
    pnpm exec wrangler kv namespace create "$KV_NAME" --config "$API_CONFIG" > /dev/null
    KV_ID=$(pnpm exec wrangler kv namespace list --config "$API_CONFIG" | jq -r ".[] | select(.title==\"$KV_NAME\") | .id")
  fi
  case "$KV_NAME" in
    ADMIN_SESSIONS_KV) ADMIN_SESSIONS_KV_ID="$KV_ID" ;;
    USER_SESSIONS_KV) USER_SESSIONS_KV_ID="$KV_ID" ;;
    REGISTRATION_TOKENS_KV) REGISTRATION_TOKENS_KV_ID="$KV_ID" ;;
  esac
  echo "[KV] ${KV_NAME} 已定位"
done

# --- Bindings plan: two exact placeholders, never a global database_id rewrite ---
MA_AUTH_IDENTITY_D1_ID="$DATABASE_ID" MA_AUTH_RECEIPT_D1_ID="$RECEIPT_DB_ID" \
  MA_AUTH_ADMIN_KV_ID="$ADMIN_SESSIONS_KV_ID" MA_AUTH_USER_KV_ID="$USER_SESSIONS_KV_ID" \
  MA_AUTH_REGISTRATION_KV_ID="$REGISTRATION_TOKENS_KV_ID" \
  node "$SCRIPT_DIR/ma-auth-deploy-plan.mjs" render "$TEMPLATE" "$BOUND_CONFIG"
echo "ma_auth_deploy stage=d1_plan status=verified identity_and_w5_distinct=true"

# Refuse any pre-existing same-name database with unrelated application tables.
if ! pnpm exec wrangler d1 execute "$W5_BINDING" --config "$BOUND_CONFIG" --remote --json \
    --command "SELECT count(*) AS n FROM sqlite_schema WHERE type='table' AND name NOT GLOB 'sqlite_*' AND name NOT GLOB '_cf_*' AND name NOT IN ('workspace_scope_receipt','workspace_scope_receipt_clock','d1_migrations')" \
    > "$STATE/w5-shape" 2> "$STATE/error"; then
  report_provider_failure w5_d1_schema_probe "$STATE/error"
  exit 1
fi
if ! jq -e '.[0].success == true and .[0].results == [{n:0}]' "$STATE/w5-shape" >/dev/null; then
  echo "ma_auth_deploy stage=w5_d1_schema_probe status=refused reason=unexpected_existing_tables" >&2
  exit 1
fi

# Only explicit binding names, each with its own migration directory.
migrate() {
  local target="$1" stage="$2"
  if ! pnpm exec wrangler d1 migrations apply "$target" --config "$BOUND_CONFIG" --remote \
      > "$STATE/migration" 2> "$STATE/error"; then
    report_provider_failure "$stage" "$STATE/migration"
    report_provider_failure "$stage" "$STATE/error"
    return 1
  fi
  printf 'ma_auth_deploy stage=%s status=applied\n' "$stage"
}
migrate DB identity_d1_migrate
migrate "$W5_BINDING" w5_d1_migrate
if ! pnpm exec wrangler d1 execute "$W5_BINDING" --config "$BOUND_CONFIG" --remote --json \
    --command "SELECT schema_version FROM workspace_scope_receipt_clock WHERE id=1" \
    > "$STATE/w5-schema" 2> "$STATE/error"; then
  report_provider_failure w5_d1_schema_readback "$STATE/error"
  exit 1
fi
jq -e '.[0].success == true and .[0].results == [{schema_version:1}]' "$STATE/w5-schema" >/dev/null
echo "ma_auth_deploy stage=w5_d1_schema_readback status=verified version=1"

# --- Deploy Worker only after both independent binding/migration checks ---
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  snapshot_cron cron_before_upload "$STATE/cron-before-upload"
  if ! cmp -s "$STATE/cron-before" "$STATE/cron-before-upload"; then
    echo "ma_auth_deploy stage=cron_before_upload status=refused reason=cron_changed_during_release_preparation" >&2
    exit 1
  fi
  if [ "$MA_AUTH_SYNC_W5_CRON" = 1 ]; then
    # Cloudflare propagates schedule changes globally; cut over away from 19:17.
    case "$(date -u +%H%M)" in
      185[7-9]|19[01][0-9]|192[01])
        echo "ma_auth_deploy stage=cron_before_upload status=refused reason=near_daily_maintenance" >&2
        exit 1 ;;
    esac
  fi
fi
if ! before_upload=$(read_active_version) || [ "$before_upload" != "$ROLLBACK_VERSION" ]; then
  printf 'ma_auth_deploy stage=rollback_preflight status=refused reason=active_version_changed_or_unknown\n' >&2
  exit 1
fi
if ! pnpm exec wrangler deploy --config "$BOUND_CONFIG" --var CIMD_PUBLIC_FETCH:1 --var CIMD_ADVERTISE:0 > "$STATE/worker-upload" 2>&1; then
  report_provider_failure worker_deploy "$STATE/worker-upload"
  exit 1
fi
if ! version=$(awk '$1=="Current" && $2=="Version" && $3=="ID:" { id=$4; n++ } END { if (n==1) print id; else exit 1 }' "$STATE/worker-upload") || ! [[ "$version" =~ $UUID ]]; then
  echo "ma_auth_deploy stage=worker_deploy status=unconfirmed reason=no_single_uploaded_version" >&2
  exit 1
fi

# Trust the active provider metadata, not just the upload success.
pnpm exec wrangler deployments list --config "$BOUND_CONFIG" --name "$WORKER_NAME" --json > "$STATE/deployments" 2> "$STATE/error"
pnpm exec wrangler versions view "$version" --config "$BOUND_CONFIG" --name "$WORKER_NAME" --json > "$STATE/version" 2> "$STATE/error"
jq -e --arg version "$version" '
  max_by(.created_on) | .versions
  | length == 1 and .[0].version_id == $version and .[0].percentage == 100
' "$STATE/deployments" >/dev/null
jq -ec --arg version "$version" --arg identity "$DATABASE_ID" --arg receipt "$RECEIPT_DB_ID" '
  select(.id == $version and (.resources.bindings | type) == "array") | .resources.bindings as $b
  | select([$b[] | select(.name == "DB" and .type == "d1") | .id] == [$identity]
       and [$b[] | select(.name == "WORKSPACE_SCOPE_RECEIPT_DB" and .type == "d1") | .id] == [$receipt]
       and [$b[] | select(.name == "WORKSPACE_SCOPE_RECEIPT_AUTHORITY" and .type == "service") | .service]
         == ["surreal-ck-hono-edge"])
  | {event:"w5_binding_readback",version:$version,traffic:100,independent_d1:true,
    authority_service_verified:true,
    ordinary_kek_present:any($b[]; .name == "WORKSPACE_SCOPE_RECEIPT_KEK" and .type == "secret_text"),
    origin_hook_secret_present:any($b[]; .name == "WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET" and .type == "secret_text")}
' "$STATE/version"
if [ "${GITHUB_ACTIONS:-}" = true ]; then
  snapshot_cron cron_after "$STATE/cron-after"
  observed_crons=$(cat "$STATE/cron-after")
  if [ "$observed_crons" != "$APPROVED_CRONS" ]; then
    echo "ma_auth_deploy stage=cron_after status=unconfirmed reason=approved_schedule_not_live" >&2
    exit 1
  fi
  if [ "$MA_AUTH_SYNC_W5_CRON" = 1 ]; then action=replaced; else action=kept; fi
  printf 'ma_auth_deploy stage=cron_after status=verified action=%s schedules=%s\n' "$action" "$observed_crons"
fi

# --- 配置 Worker 路由 ---
# Worker 路由让 auth.{domain}/api/* 和 o.{domain}/* 优先于 Pages
echo "[routes] 配置 Worker 路由 ..."

# Reuse the already verified Zone; never discover a different target after upload.
# 获取已部署 Worker 的 script name（即 WORKER_NAME）
configure_worker_route() {
  local PATTERN="$1"
  local DESCRIPTION="$2"
  echo "[routes] 配置路由: $PATTERN ..."
  # 检查是否已存在
  EXISTING=$(curl -s \
    -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    "$CF_API/zones/$ZONE_ID/workers/routes" \
    | jq -r ".result[] | select(.pattern==\"$PATTERN\") | .id // empty")
  if [ -z "$EXISTING" ]; then
    RESULT=$(curl -s -X POST \
      -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
      -H "Content-Type: application/json" \
      -d "{\"pattern\": \"$PATTERN\", \"script\": \"$WORKER_NAME\"}" \
      "$CF_API/zones/$ZONE_ID/workers/routes")
    SUCCESS=$(echo "$RESULT" | jq -r '.success')
    if [ "$SUCCESS" = "true" ]; then
      echo "[routes] $DESCRIPTION 路由已创建: $PATTERN"
    else
      echo "[warn] $DESCRIPTION 路由创建失败: $(echo "$RESULT" | jq -r '.errors')"
    fi
  else
    echo "[routes] $DESCRIPTION 路由已存在: $PATTERN (id=$EXISTING)"
  fi
}

configure_worker_route "${AUTH_DOMAIN}/api/*" "API (auth subdomain)"
configure_worker_route "${OIDC_DOMAIN}/*" "OIDC protocol (o subdomain)"

# --- 创建或更新 Cloudflare Pages 项目 ---
echo "[Pages] 检查 Pages 项目 $PAGES_PROJECT ..."
PAGES_EXISTS=$(curl -s \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/pages/projects/$PAGES_PROJECT" \
  | jq -r '.result.name // empty')

if [ -z "$PAGES_EXISTS" ]; then
  echo "[Pages] 项目不存在，创建 $PAGES_PROJECT ..."
  curl -s -X POST \
    -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{
      \"name\": \"$PAGES_PROJECT\",
      \"production_branch\": \"main\",
      \"build_config\": {
        \"build_command\": \"pnpm build\",
        \"destination_dir\": \"dist\",
        \"root_dir\": \"admin\"
      }
    }" \
    "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/pages/projects" > /dev/null
  echo "[Pages] 项目已创建"
else
  echo "[Pages] 项目已存在: $PAGES_PROJECT"
fi

# --- 配置 Pages 自定义域名 ---
echo "[Pages] 检查自定义域名 $AUTH_DOMAIN ..."
DOMAIN_EXISTS=$(curl -s \
  -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
  "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/pages/projects/$PAGES_PROJECT/domains" \
  | jq -r ".result[] | select(.name==\"$AUTH_DOMAIN\") | .name // empty")

if [ -z "$DOMAIN_EXISTS" ]; then
  echo "[Pages] 添加自定义域名 $AUTH_DOMAIN ..."
  DOMAIN_RESULT=$(curl -s -X POST \
    -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"name\": \"$AUTH_DOMAIN\"}" \
    "$CF_API/accounts/$CLOUDFLARE_ACCOUNT_ID/pages/projects/$PAGES_PROJECT/domains")
  DOMAIN_SUCCESS=$(echo "$DOMAIN_RESULT" | jq -r '.success')
  if [ "$DOMAIN_SUCCESS" = "true" ]; then
    echo "[Pages] 自定义域名已添加: $AUTH_DOMAIN"
  else
    echo "[warn] 自定义域名添加失败: $(echo "$DOMAIN_RESULT" | jq -r '.errors')"
  fi
else
  echo "[Pages] 自定义域名已存在: $AUTH_DOMAIN"
fi

if [ "${GITHUB_ACTIONS:-}" = true ]; then
  if ! public_http=$(curl -q --fail --silent --show-error --no-location --retry 0 --max-time 15 \
      --output "$STATE/live-w5-status" --write-out '%{http_code}' \
      "https://$OIDC_DOMAIN/t/ck/scope-receipt/status"); then
    report_public_readback_failure unavailable "$public_http"
    exit 1
  fi
  if [ "$public_http" != 200 ] || ! jq -ec '
    select(.protocol == "workspace-scope-receipt/v1"
      and (.mode == "off" or .mode == "prepared" or .mode == "enabled")
      and (.bindingsReady | type) == "boolean")
    | {event:"w5_public_readback", mode, bindingsReady}
  ' "$STATE/live-w5-status"; then
    report_public_readback_failure invalid_response "$public_http"
    exit 1
  fi
fi

echo ""
echo "=== 部署完成 ==="
echo "  Pages SPA (admin + 租户登录): https://$AUTH_DOMAIN"
echo "  Worker API:                    https://$AUTH_DOMAIN/api/*"
echo "  Worker OIDC 协议:              https://$OIDC_DOMAIN/t/{tenant}/*"
echo ""
echo "  首次访问后，请完成 Setup Wizard 配置平台参数。"
echo "  Setup Wizard 完成后将重定向至 https://$AUTH_DOMAIN/"
