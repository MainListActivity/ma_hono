#!/usr/bin/env bash
# 依赖漏洞门禁：osv-scanner 扫 pnpm-lock.yaml，CVSS3.1 ≥7.0 未豁免即失败。
# 豁免走 osv-scanner.toml（effectiveUntil + reason，过期自动失效）。
set -euo pipefail
VERSION="2.7.1"
SHA256_LINUX="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"
BIN="${RUNNER_TEMP:-/tmp}/osv-scanner-${VERSION}"
if [ ! -x "${BIN}" ]; then
  curl -sfSL --max-time 120 -o "${BIN}" \
    "https://github.com/google/osv-scanner/releases/download/v${VERSION}/osv-scanner_linux_amd64"
  echo "${SHA256_LINUX}  ${BIN}" | sha256sum -c - >/dev/null
  chmod +x "${BIN}"
fi
cd "$(dirname "$0")/.."
out="$(mktemp)"
trap 'rm -f "${out}"' EXIT
if [ -f osv-scanner.toml ]; then
  "${BIN}" scan --lockfile=pnpm-lock.yaml --config=osv-scanner.toml --format=json > "${out}" 2>/dev/null || true
else
  "${BIN}" scan --lockfile=pnpm-lock.yaml --format=json > "${out}" 2>/dev/null || true
fi
python3 scripts/check-dependency-vulns.py "${out}"
