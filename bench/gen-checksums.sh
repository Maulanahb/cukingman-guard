#!/bin/sh
# Deterministically generates SHA256SUMS for Doberman release files.
set -eu

repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repo_dir"

sha_line() {
  _f=$1
  if command -v sha256sum >/dev/null 2>&1; then
    _h=$(sha256sum < "$_f" | awk '{ print tolower($1) }')
  elif command -v shasum >/dev/null 2>&1; then
    _h=$(shasum -a 256 < "$_f" | awk '{ print tolower($1) }')
  elif command -v openssl >/dev/null 2>&1; then
    _h=$(openssl dgst -sha256 < "$_f" | awk '{ print tolower($NF) }')
  else
    echo "Error: no SHA-256 tool found." >&2
    exit 3
  fi
  printf '%s  %s\n' "$_h" "$_f"
}

{
  for _p in \
    ".claude-plugin/marketplace.json" \
    ".claude-plugin/plugin.json" \
    "install.ps1" \
    "install.sh" \
    "plugin.json" \
    "skills/doberman/SKILL.md" \
    "skills/doberman/references/mcp-and-lockfile.md" \
    "skills/doberman/references/rule-catalog.md" \
    "skills/doberman/scripts/doctor.ps1" \
    "skills/doberman/scripts/doctor.sh" \
    "skills/doberman/scripts/lock.ps1" \
    "skills/doberman/scripts/lock.sh" \
    "skills/doberman/scripts/scan.ps1" \
    "skills/doberman/scripts/scan.sh" \
    "skills/doberman/scripts/sweep.ps1" \
    "skills/doberman/scripts/sweep.sh"; do
    sha_line "$_p"
  done
} | LC_ALL=C sort -k2,2 > "$repo_dir/SHA256SUMS"

echo "Wrote $repo_dir/SHA256SUMS ($(wc -l < "$repo_dir/SHA256SUMS" | tr -d ' \t') entries)"
