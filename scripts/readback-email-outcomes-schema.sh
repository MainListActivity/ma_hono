#!/usr/bin/env bash
# CI readback: verify the D1 schema needed by transactional email outcome accounting.
# Prints schema metadata only; never provider keys, recipient data, or message content.
set -euo pipefail
umask 077

D1_NAME="${D1_NAME:-ma-hono}"
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
trap 'echo "email_outcomes_schema_readback status=failed" >&2' ERR

d1() {
  local config_args=()
  if [ -n "${MA_AUTH_BOUND_CONFIG:-}" ]; then config_args=(--config "$MA_AUTH_BOUND_CONFIG"); fi
  pnpm exec wrangler d1 execute "$D1_NAME" --remote --json "${config_args[@]}" --command "$1"
}

d1 "PRAGMA table_info(transactional_email_outcome)" > "$temp/columns"
jq -e '
  .[0].success == true
  and ([.[0].results[] | {name,type,notnull,pk}] == [
    {name:"day",type:"TEXT",notnull:1,pk:1},
    {name:"outcome",type:"TEXT",notnull:1,pk:2},
    {name:"count",type:"INTEGER",notnull:1,pk:0}
  ])
' "$temp/columns" > /dev/null

d1 "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='transactional_email_provider_auth_alert'" > "$temp/trigger"
jq -e '
  .[0].success == true
  and (.[0].results | length) == 1
  and (.[0].results[0].sql | contains("INSERT OR IGNORE INTO transactional_email_alert"))
  and (.[0].results[0].sql | contains("provider_auth"))
' "$temp/trigger" > /dev/null

jq -c '[.[0].results[] | {name,type,notnull,pk}]' "$temp/columns" \
  | sed 's/^/email_outcomes_schema_readback status=success columns=/'
echo 'email_outcomes_auth_trigger present=true category=provider_auth'
