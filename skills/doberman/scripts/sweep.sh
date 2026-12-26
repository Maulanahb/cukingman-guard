#!/bin/sh
# Doberman by Maulanahb v0.1.1 — 7-agent installed ecosystem sweep (POSIX sh).
set -eu

usage() {
  cat <<'EOF'
Usage: sweep.sh [options]

Options:
  --agent <name>       all | antigravity | claude | claude-fcc | codex | cursor | opencode | agents (default: all)
  --project [<dir>]    Sweep project-local agent dirs/configs (defaults to $PWD)
  --home-root <dir>    Override home directory (or DOBERMAN_HOME_ROOT env)
  --json               Emit JSON report to stdout
  --sarif              Emit SARIF 2.1.0 report to stdout
  --json-out <file>    Write JSON report to file (symlink-safe atomic write)
  --sarif-out <file>   Write SARIF 2.1.0 report to file (symlink-safe atomic write)
  --fail-on <level>    critical | high | medium | low | none (default: high)
  --ignore-rule <ids>  Repeatable or comma-separated rule IDs (DB001..DB024)
  --strict             Default threshold medium + human-doc advisories
  --max-files <n>      Max files scanned before exit 5 (default: 25000)
  -h, --help           Show this help and exit 0
EOF
}

need_val() {
  if [ "$1" -lt 2 ] || [ -z "$2" ]; then
    echo "Error: option '$3' requires a value." >&2
    usage >&2
    exit 2
  fi
  case "$2" in
    -*)
      echo "Error: option '$3' requires a value." >&2
      usage >&2
      exit 2 ;;
  esac
}

script_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
scan_sh="$script_dir/scan.sh"
[ -f "$scan_sh" ] || { echo "Error: missing scan.sh at $scan_sh" >&2; exit 3; }

agent="all"
project=0
project_dir=""
home_root=${DOBERMAN_HOME_ROOT:-${HOME:-}}
emit_json=0
emit_sarif=0
json_out=""
sarif_out=""
fail_on=""
ignore_args=""
strict=0
max_files=""

while [ $# -gt 0 ]; do
  case "$1" in
    --agent)
      need_val "$#" "${2:-}" "$1"
      agent=$2
      shift 2 ;;
    --agent=*)
      agent=${1#*=}
      [ -n "$agent" ] || { echo "Error: option '--agent' requires a value." >&2; exit 2; }
      shift ;;
    --project)
      project=1
      if [ "$#" -ge 2 ]; then
        case "${2:-}" in
          ""|-*) shift ;;
          *) project_dir=$2; shift 2 ;;
        esac
      else
        shift
      fi ;;
    --project=*)
      project=1
      project_dir=${1#*=}
      [ -n "$project_dir" ] || { echo "Error: option '--project' requires a directory path." >&2; exit 2; }
      shift ;;
    --home-root)
      need_val "$#" "${2:-}" "$1"
      home_root=$2
      shift 2 ;;
    --home-root=*)
      home_root=${1#*=}
      [ -n "$home_root" ] || { echo "Error: option '--home-root' requires a value." >&2; exit 2; }
      shift ;;
    --json) emit_json=1; shift ;;
    --sarif) emit_sarif=1; shift ;;
    --json-out)
      need_val "$#" "${2:-}" "$1"
      json_out=$2
      shift 2 ;;
    --json-out=*)
      json_out=${1#*=}
      [ -n "$json_out" ] || { echo "Error: option '--json-out' requires a value." >&2; exit 2; }
      shift ;;
    --sarif-out)
      need_val "$#" "${2:-}" "$1"
      sarif_out=$2
      shift 2 ;;
    --sarif-out=*)
      sarif_out=${1#*=}
      [ -n "$sarif_out" ] || { echo "Error: option '--sarif-out' requires a value." >&2; exit 2; }
      shift ;;
    --fail-on)
      need_val "$#" "${2:-}" "$1"
      fail_on=$2
      shift 2 ;;
    --fail-on=*)
      fail_on=${1#*=}
      [ -n "$fail_on" ] || { echo "Error: option '--fail-on' requires a value." >&2; exit 2; }
      shift ;;
    --ignore-rule)
      need_val "$#" "${2:-}" "$1"
      if [ -z "$ignore_args" ]; then ignore_args=$2; else ignore_args="$ignore_args,$2"; fi
      shift 2 ;;
    --ignore-rule=*)
      _ir=${1#*=}
      [ -n "$_ir" ] || { echo "Error: option '--ignore-rule' requires a value." >&2; exit 2; }
      if [ -z "$ignore_args" ]; then ignore_args=$_ir; else ignore_args="$ignore_args,$_ir"; fi
      shift ;;
    --max-files)
      need_val "$#" "${2:-}" "$1"
      max_files=$2
      shift 2 ;;
    --max-files=*)
      max_files=${1#*=}
      [ -n "$max_files" ] || { echo "Error: option '--max-files' requires a value." >&2; exit 2; }
      shift ;;
    --strict) strict=1; shift ;;
    -h|--help)
      usage
      exit 0 ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
  esac
done

case "$agent" in
  all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents) ;;
  *)
    echo "Error: invalid --agent '$agent'." >&2
    exit 2 ;;
esac

if [ "$project" -eq 1 ]; then
  [ -n "$project_dir" ] || project_dir=$PWD
  if [ ! -d "$project_dir" ]; then
    echo "Error: project directory not found: $project_dir" >&2
    exit 3
  fi
  base_root=$(CDPATH='' cd -P -- "$project_dir" && pwd -P)
else
  if [ -z "$home_root" ] || [ ! -d "$home_root" ]; then
    echo "Error: home root not found: ${home_root:-<unset>}" >&2
    exit 3
  fi
  base_root=$(CDPATH='' cd -P -- "$home_root" && pwd -P)
fi

_old_umask=$(umask)
umask 077
_tmpdir=${TMPDIR:-/tmp}
_tmpdir=${_tmpdir%/}
work=$(mktemp -d "$_tmpdir/doberman-sweep.XXXXXX")
umask "$_old_umask"
trap 'rm -rf -- "$work"' EXIT INT TERM HUP

raw_targets="$work/targets_raw.tsv"
summary_file="$work/agents.tsv"
manifest_file="$work/internal-manifest.tsv"
: > "$raw_targets"
: > "$summary_file"

count_skills_in_dir() {
  _cd=$1
  _cc=0
  if [ ! -d "$_cd" ] || [ -L "$_cd" ]; then
    echo 0
    return 0
  fi
  for _e in "$_cd"/*; do
    [ -e "$_e" ] || [ -L "$_e" ] || continue
    if [ -d "$_e" ] || [ -L "$_e" ]; then
      _cc=$((_cc + 1))
    fi
  done
  echo "$_cc"
}

record_dir_target() {
  _ra=$1
  _rk=$2
  _rp=$3
  if [ -d "$_rp" ] || [ -L "$_rp" ]; then
    printf '%s\t%s\t%s\t%s\n' "$_ra" "$_rk" "$base_root" "$_rp" >> "$raw_targets"
    return 0
  fi
  return 1
}

record_file_target() {
  _ra=$1
  _rk=$2
  _rp=$3
  if [ -f "$_rp" ] || [ -L "$_rp" ]; then
    printf '%s\t%s\t%s\t%s\n' "$_ra" "$_rk" "$base_root" "$_rp" >> "$raw_targets"
    return 0
  fi
  return 1
}

discover_agent() {
  _ag=$1
  _pres=0
  _skills=0
  _mcps=0

  if [ "$project" -eq 1 ]; then
    case "$_ag" in
      antigravity)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.gemini/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.gemini/skills")))
        fi
        if record_dir_target "$_ag" "skills-dir" "$base_root/.agent/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.agent/skills")))
        fi
        if record_file_target "$_ag" "mcp-config" "$base_root/.gemini/settings.json"; then
          _pres=1; _mcps=$((_mcps + 1))
        fi ;;
      claude|claude-fcc)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.claude/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.claude/skills")))
        fi
        if record_dir_target "$_ag" "commands-dir" "$base_root/.claude/commands"; then
          _pres=1
        fi
        for _cf in ".claude/settings.json" ".claude/settings.local.json" ".mcp.json"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done
        if record_file_target "$_ag" "agent-doc" "$base_root/CLAUDE.md"; then
          _pres=1
        fi ;;
      codex)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.codex/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.codex/skills")))
        fi
        if record_file_target "$_ag" "mcp-config" "$base_root/.codex/config.toml"; then
          _pres=1; _mcps=$((_mcps + 1))
        fi ;;
      cursor)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.cursor/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.cursor/skills")))
        fi
        if record_dir_target "$_ag" "rules-dir" "$base_root/.cursor/rules"; then
          _pres=1
        fi
        if record_file_target "$_ag" "mcp-config" "$base_root/.cursor/mcp.json"; then
          _pres=1; _mcps=$((_mcps + 1))
        fi
        if record_file_target "$_ag" "agent-doc" "$base_root/.cursorrules"; then
          _pres=1
        fi ;;
      opencode)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.opencode/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.opencode/skills")))
        fi
        for _cf in "opencode.json" "opencode.jsonc"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done ;;
      agents)
        if record_dir_target "$_ag" "skills-dir" "$base_root/.agents/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.agents/skills")))
        fi
        if record_file_target "$_ag" "agent-doc" "$base_root/AGENTS.md"; then
          _pres=1
        fi ;;
    esac
  else
    case "$_ag" in
      antigravity)
        [ -d "$base_root/.gemini" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.gemini/config/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.gemini/config/skills")))
        fi
        if record_dir_target "$_ag" "plugins-dir" "$base_root/.gemini/config/plugins"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.gemini/config/plugins")))
        fi
        for _cf in ".gemini/antigravity/mcp_config.json" ".gemini/config/mcp_config.json" ".gemini/settings.json"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done ;;
      claude)
        [ -d "$base_root/.claude" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.claude/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.claude/skills")))
        fi
        if record_dir_target "$_ag" "commands-dir" "$base_root/.claude/commands"; then
          _pres=1
        fi
        for _cf in ".claude.json" ".claude/settings.json" ".claude/settings.local.json" ".claude/mcp.json"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done ;;
      claude-fcc)
        [ -d "$base_root/.claude-fcc" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.claude-fcc/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.claude-fcc/skills")))
        fi
        if record_dir_target "$_ag" "commands-dir" "$base_root/.claude-fcc/commands"; then
          _pres=1
        fi
        for _cf in ".claude-fcc.json" ".claude-fcc/settings.json" ".claude-fcc/settings.local.json" ".claude-fcc/mcp.json"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done ;;
      codex)
        [ -d "$base_root/.codex" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.codex/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.codex/skills")))
        fi
        if record_file_target "$_ag" "mcp-config" "$base_root/.codex/config.toml"; then
          _pres=1; _mcps=$((_mcps + 1))
        fi ;;
      cursor)
        [ -d "$base_root/.cursor" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.cursor/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.cursor/skills")))
        fi
        if record_file_target "$_ag" "mcp-config" "$base_root/.cursor/mcp.json"; then
          _pres=1; _mcps=$((_mcps + 1))
        fi ;;
      opencode)
        [ -d "$base_root/.config/opencode" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.config/opencode/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.config/opencode/skills")))
        fi
        for _cf in ".config/opencode/opencode.json" ".config/opencode/opencode.jsonc"; do
          if record_file_target "$_ag" "mcp-config" "$base_root/$_cf"; then
            _pres=1; _mcps=$((_mcps + 1))
          fi
        done ;;
      agents)
        [ -d "$base_root/.agents" ] && _pres=1
        if record_dir_target "$_ag" "skills-dir" "$base_root/.agents/skills"; then
          _pres=1; _skills=$((_skills + $(count_skills_in_dir "$base_root/.agents/skills")))
        fi ;;
    esac
  fi

  printf '%s\t%d\t%d\t%d\t0\n' "$_ag" "$_pres" "$_skills" "$_mcps" >> "$summary_file"
}

if [ "$agent" = "all" ]; then
  for _a in antigravity claude claude-fcc codex cursor opencode agents; do
    discover_agent "$_a"
  done
else
  discover_agent "$agent"
fi

# Generate 128-bit random nonce and write authenticated 0600 internal manifest
nonce=$(od -An -tx1 -N 16 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
if [ "${#nonce}" -ne 32 ]; then
  echo "Error: failed to generate internal manifest nonce." >&2
  exit 3
fi

(
  set -C
  umask 077
  {
    printf '# DOBERMAN-INTERNAL %s\n' "$nonce"
    printf 'MODE\tsweep\n'
    printf 'BASE\t%s\n' "$base_root"
    printf 'EMIT_TSV\t\n'
    awk -F'\t' '{ printf "AGENT\t%s\n", $0 }' < "$summary_file"
    # Deduplicate shared paths (e.g., .claude/ shared by claude + claude-fcc) and merge owning agents CSV
    awk -F'\t' '
      NF >= 4 {
        ag = $1; kind = $2; base = $3; path = $4
        if (!(path in seen)) {
          seen[path] = 1
          ord[++n] = path
          p_kind[path] = kind
          p_base[path] = base
          p_agents[path] = ag
        } else {
          if (index("," p_agents[path] ",", "," ag ",") == 0) {
            p_agents[path] = p_agents[path] "," ag
          }
        }
      }
      END {
        for (i = 1; i <= n; i++) {
          p = ord[i]
          printf "TARGET\t%s\t%s\t%s\t%s\n", p_agents[p], p_kind[p], p_base[p], p
        }
      }
    ' < "$raw_targets"
  } > "$manifest_file"
)
chmod 600 "$manifest_file" 2>/dev/null || true

# Build positional args safely for scan.sh
set -- --internal-manifest "$manifest_file" --internal-token "$nonce"
[ "$emit_json" -eq 1 ] && set -- "$@" --json
[ "$emit_sarif" -eq 1 ] && set -- "$@" --sarif
[ -n "$json_out" ] && set -- "$@" --json-out "$json_out"
[ -n "$sarif_out" ] && set -- "$@" --sarif-out "$sarif_out"
[ -n "$fail_on" ] && set -- "$@" --fail-on "$fail_on"
[ -n "$ignore_args" ] && set -- "$@" --ignore-rule "$ignore_args"
[ -n "$max_files" ] && set -- "$@" --max-files "$max_files"
[ "$strict" -eq 1 ] && set -- "$@" --strict

sh "$scan_sh" "$@"
