#!/usr/bin/env bash
# Only run from trusted CI on main. This deploys no DNS, routing or public hostname.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
: "${CLOUDFLARE_ACCOUNT_ID:?Missing Cloudflare account binding}"
: "${CLOUDFLARE_API_TOKEN:?Missing Cloudflare deployment credential}"
umask 077
dir="$root/workers/d63-qa-inbox"
cfg=$(mktemp "$dir/.deploy.XXXXXX")
tmp=$(mktemp -d)
trap 'rm -f "$cfg" "$cfg.json"; rm -rf "$tmp"' EXIT
mv "$cfg" "$cfg.json"
cfg="$cfg.json"
phase=check
trap 'printf "qa_email_inbox stage=%s status=failed\n" "$phase" >&2' ERR
# Refuse changes to externally visible surfaces; default deployment adds only D1.
jq -e '
  .name == "d63-qa-inbox" and .workers_dev == false and .preview_urls == false
  and .observability.enabled == false and .vars == {INBOX_MODE:"off"}
  and (has("route") or has("routes") or has("env") or has("account_id") or has("d1_databases") | not)
' "$dir/wrangler.json" > /dev/null

lookup() {
  pnpm exec wrangler d1 list --json > "$tmp/list" 2> "$tmp/error" || return 1
  jq -er '
    if type != "array" then error("unexpected response") else . end
    | map(select(.name == "d63-qa-inbox"))
    | if length == 0 then ""
      elif length == 1 then .[0].uuid | select(type == "string" and test("^[0-9a-f-]{36}$"))
      else error("duplicate database") end
  ' "$tmp/list"
}
phase=database
id=$(lookup)
if [[ -z "$id" ]]; then
  pnpm exec wrangler d1 create d63-qa-inbox > "$tmp/create" 2>&1
  id=$(lookup)
fi
[[ "$id" =~ ^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$ ]]
jq --arg id "$id" '.d1_databases = [{
  binding:"INBOX_DB", database_name:"d63-qa-inbox", database_id:$id, migrations_dir:"migrations"
}]' "$dir/wrangler.json" > "$cfg"
phase=migration
pnpm exec wrangler d1 migrations apply INBOX_DB --remote -c "$cfg" > "$tmp/migrate" 2>&1
echo 'qa_email_inbox stage=migration status=success'

phase=deploy
pnpm exec wrangler deploy -c "$cfg" > "$tmp/deploy" 2>&1
version=$(awk '/^Current Version ID: / {print $NF}' "$tmp/deploy" | tail -n 1)
[[ "$version" =~ ^[a-f0-9-]{36}$ ]]
phase=readback
pnpm exec wrangler deployments list -c "$cfg" --json > "$tmp/versions" 2> "$tmp/error"
jq -e --arg v "$version" '
  max_by(.created_on).versions | length == 1 and .[0].version_id == $v and .[0].percentage == 100
' "$tmp/versions" > /dev/null
pnpm exec wrangler versions view "$version" -c "$cfg" --json > "$tmp/active" 2> "$tmp/error"
jq -e --arg v "$version" '
  .id == $v and (.resources.bindings | type) == "array"
  and (.resources.bindings | any(.name == "INBOX_DB" and .type == "d1"))
  and (.resources.bindings | any(.name == "INBOX_MODE" and .type == "plain_text" and .text == "off"))
' "$tmp/active" > /dev/null
printf 'qa_email_inbox stage=readback status=success version=%s traffic=100 mode=off d1_bound=true\n' "$version"
