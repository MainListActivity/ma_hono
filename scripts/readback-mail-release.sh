#!/usr/bin/env bash
# CI readback: print rollout metadata and booleans only, never binding values.
set -euo pipefail
umask 077
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
trap 'echo "auth_release_readback status=failed" >&2' ERR
pnpm exec wrangler deployments list --name ma-auth --json > "$temp/deployments" 2> "$temp/error"
version=$(jq -er '
  max_by(.created_on).versions | select(length == 1 and .[0].percentage == 100)
  | .[0].version_id | select(test("^[a-f0-9-]{36}$"))
' "$temp/deployments")
pnpm exec wrangler versions view "$version" --name ma-auth --json > "$temp/version" 2> "$temp/error"
jq -ec --arg version "$version" '
  select(.id == $version and (.resources.bindings | type) == "array")
  | (.resources.bindings) as $bindings
  | ($bindings | map(.name)) as $names
  | ($bindings | map(select(.name == "EMAIL_MODE" and .type == "plain_text")) | first | .text) as $mode
  | {version:$version, traffic:100,
     configured_mode:(if $mode == "qa" or $mode == "live" or $mode == "invite_qa" or $mode == "invite_only" or $mode == "verify_only" then $mode
                      elif ($names | index("EMAIL_MODE")) == null then "absent"
                      elif $mode == "off" then "off" else "invalid" end),
     resend_binding:($names | index("RESEND_API_KEY") != null),
     owner_policy_binding:($names | index("COMPANY_OWNER_POLICY") != null)}
' "$temp/version"
