#!/usr/bin/env bash
# Strict read-only preflight: GET metadata and print a proposed operation. Do not pipe its output into curl.
set +x
set -euo pipefail
export LC_ALL=C
: "${CLOUDFLARE_ACCOUNT_ID:?set locally}"
: "${CLOUDFLARE_API_TOKEN:?set locally}"
[[ "$CLOUDFLARE_ACCOUNT_ID" =~ ^[a-fA-F0-9]{32}$ ]] || { echo 'invalid account ID' >&2; exit 2; }
[[ ! "$CLOUDFLARE_API_TOKEN" =~ [[:space:][:cntrl:]] ]] || { echo 'invalid API token shape' >&2; exit 2; }
WORKER="${MA_AUTH_WORKER_NAME:-ma-auth}"
[[ "$WORKER" =~ ^[a-z0-9_][a-z0-9_-]*$ ]] || { echo 'invalid Worker name' >&2; exit 2; }
PATH_PREFIX="/workers/scripts/$WORKER"
ROOT="https://api.cloudflare.com/client/v4/accounts/$CLOUDFLARE_ACCOUNT_ID$PATH_PREFIX"
uuid='^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$'
case "${1-}" in previous|prepared) :;; *) echo 'usage: bash ma-auth-rollback-dry-run.sh previous|prepared' >&2; exit 2;; esac
(( $# == 1 )) || exit 2

get() {
  printf 'Authorization: Bearer %s\n' "$CLOUDFLARE_API_TOKEN" |
    curl -q -sSf --no-location --retry 0 --max-time 20 --proto '=https' \
      -H @- --request GET "$ROOT$1"
}
stop() { printf 'STOP: %s\n' "$1" >&2; exit 3; }
footprint() {
  local id="$1"
  [[ "$id" =~ $uuid ]] || return 1
  get "/versions/$id" | jq -ecS --arg v "$id" --arg u "$uuid" \
    --arg authority "${MA_AUTH_EXPECTED_AUTHORITY_SERVICE:-}" '
    def required_secret:
      ["WORKSPACE_SCOPE_RECEIPT_CLIENT_ID","WORKSPACE_SCOPE_RECEIPT_KEK",
       "WORKSPACE_SCOPE_RECEIPT_MODE","WORKSPACE_SCOPE_RECEIPT_ORIGIN_HOOK_SECRET"];
    select(.success == true and .result.id == $v and (.result.resources.bindings|type) == "array")
    | .result.resources.bindings as $b
    | select(all($b[]; (.name|type) == "string" and (.type|type) == "string"))
    | select(($b|length) == ($b|map(.name)|unique|length))
    | select((required_secret - [$b[] | select(.type == "secret_text") | .name])|length == 0)
    | [$b[] | {name,type}
      + (if .type == "d1" then {resource:.id}
         elif .type == "kv_namespace" then {resource:.namespace_id}
         elif .type == "r2_bucket" then {resource:.bucket_name,jurisdiction}
         elif .type == "service" then {resource:.service,environment,entrypoint}
         else {} end)] | sort_by(.name)
    | select([.[] | select(.type=="d1") | .name] == ["DB","WORKSPACE_SCOPE_RECEIPT_DB"])
    | select([.[] | select(.type=="d1") | .resource | strings | select(test($u))] | map(ascii_downcase) | unique | length == 2)
    | select(any(.[]; .name == "WORKSPACE_SCOPE_RECEIPT_AUTHORITY" and .type == "service"
        and ($authority == "" or .resource == $authority)))
    | select(all(.[] | select(.type=="d1" or .type=="service" or .type=="kv_namespace" or .type=="r2_bucket"); (.resource|type)=="string" and (.resource|length)>0))
  '
}
single() {
  jq -cer --argjson i "$1" --arg u "$uuid" '
    select(.success == true) | .result.deployments[$i] |
    select((.id|type)=="string" and (.id|test($u)) and (.versions|length)==1
           and .versions[0].percentage==100 and (.versions[0].version_id|test($u))) |
    {deployment_id:.id, version_id:.versions[0].version_id}
  '
}
latest() {
  get '/versions?per_page=1' | jq -er --arg u "$uuid" '
    select(.success == true) | .result.items[0].id | strings | select(test($u))'
}

LIST=$(get /deployments) || stop 'cannot read deployment history'
ACTIVE=$(printf '%s' "$LIST" | single 0) || stop 'active deployment is not a single known version at 100%'
ACTIVE_ID=$(jq -r .version_id <<<"$ACTIVE")
LATEST=$(latest) || stop 'cannot identify latest upload'
BASE=$(footprint "$ACTIVE_ID") || stop 'active binding checks failed'
PREVIOUS=""
BODY=""
if [[ "$1" == previous ]]; then
  PREVIOUS=$(printf '%s' "$LIST" | single 1) || stop 'previous deployment is missing or a traffic split'
  TARGET=$(jq -r .version_id <<<"$PREVIOUS")
  [[ "$TARGET" != "$ACTIVE_ID" ]] || stop 'previous deployment has the same version'
  OLD=$(footprint "$TARGET") || stop 'previous version does not have the expected binding shape'
  [[ "$BASE" == "$OLD" ]] || stop 'visible bindings differ; do not switch production'
  BODY=$(jq -nc --arg v "$TARGET" '{strategy:"percentage",versions:[{version_id:$v,percentage:100}]}')
else
  [[ "$LATEST" == "$ACTIVE_ID" ]] || {
    jq -nc --arg active "$ACTIVE_ID" --arg latest "$LATEST" \
      '{result:"STOP_latest_is_not_active",active:$active,latest:$latest,proposedWrite:null}'
    exit 4
  }
  BODY='{"name":"WORKSPACE_SCOPE_RECEIPT_MODE","text":"prepared","type":"secret_text"}'
fi
LIVE_AGAIN=$(get /deployments | single 0) || stop 'failed recheck of active deployment'
LATEST_AGAIN=$(latest) || stop 'failed recheck of latest upload'
[[ "$LIVE_AGAIN" == "$ACTIVE" && "$LATEST_AGAIN" == "$LATEST" ]] || stop 'deployment or latest upload changed during the dry run'
jq -nc --arg action "$1" --argjson active "$ACTIVE" --arg latest "$LATEST" --argjson body "$BODY" \
  --arg path "$PATH_PREFIX" \
  '{result:"dry-run-only",active:$active,latest:$latest,
    bindingMetadataChecked:true,secretValuesAndKeyEpochChecked:false,ownerApprovalRequired:true,
    proposedMethod:(if $action=="previous" then "POST" else "PUT" end),
    proposedPath:(if $action=="previous" then ($path + "/deployments") else ($path + "/secrets") end),
    proposedBody:$body}'
