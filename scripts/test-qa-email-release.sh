#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
mkdir -p "$d/repo/scripts" "$d/repo/workers/d63-qa-inbox" "$d/bin"
cp "$src"/scripts/{deploy-qa-email-inbox,readback-mail-release}.sh "$d/repo/scripts"
cfg="$d/repo/workers/d63-qa-inbox/wrangler.json"
cat > "$cfg" <<'JSON'
{"name":"d63-qa-inbox","main":"src/index.ts","workers_dev":false,"preview_urls":false,"observability":{"enabled":false},"vars":{"INBOX_MODE":"off"}}
JSON
export FIXTURE="$d" PATH="$d/bin:$PATH" CLOUDFLARE_ACCOUNT_ID=fixture CLOUDFLARE_API_TOKEN=fixture-secret
cat > "$d/bin/pnpm" <<'SH'
#!/usr/bin/env bash
set -eu
shift 2
case "$1 ${2:-}" in
  'd1 list') if [[ -e "$FIXTURE/created" ]]; then echo '[{"name":"d63-qa-inbox","uuid":"12345678-1234-1234-1234-123456789000"}]'; else echo '[]'; fi ;;
  'd1 create') touch "$FIXTURE/created" ;;
  'd1 migrations') jq -e '.d1_databases[0].binding == "INBOX_DB"' "${@: -1}" > /dev/null ;;
  'deploy -c') [[ "$3" = /* && -f "$3" ]]; echo 'Current Version ID: 87654321-1234-1234-1234-123456789000' ;;
  'deployments list') echo '[{"created_on":"2026-01-01","versions":[{"version_id":"87654321-1234-1234-1234-123456789000","percentage":100}]}]' ;;
  'versions view')
    if [[ "$*" == *" -c "* ]]; then
      echo '{"id":"87654321-1234-1234-1234-123456789000","resources":{"bindings":[{"type":"d1","name":"INBOX_DB"},{"type":"plain_text","name":"INBOX_MODE","text":"off"}]}}'
    else
      echo '{"id":"87654321-1234-1234-1234-123456789000","resources":{"bindings":[{"type":"secret_text","name":"COMPANY_OWNER_POLICY","text":"fixture-secret"}]}}'
    fi ;;
  *) exit 1;;
esac
SH
chmod +x "$d/bin/pnpm"
# Run fresh provision and idempotent re-release. No real Cloudflare call.
for n in 1 2; do bash "$d/repo/scripts/deploy-qa-email-inbox.sh"; done
r=$(bash "$d/repo/scripts/readback-mail-release.sh")
jq -e '.configured_mode=="absent" and .owner_policy_binding and (.resend_binding | not)' <<< "$r" > /dev/null
[[ "$r" != *fixture-secret* ]]
jq '.workers_dev = true' "$cfg" > "$d/unsafe"; mv "$d/unsafe" "$cfg"
if bash "$d/repo/scripts/deploy-qa-email-inbox.sh" > "$d/rejected" 2>&1; then exit 1; fi
grep -qx 'qa_email_inbox stage=check status=failed' "$d/rejected"
echo 'PASS deploy fixture: provision, rerun, readback redaction, reject public surface'
