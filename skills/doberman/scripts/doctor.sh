#!/bin/sh
# Doberman by Maulanahb v0.1.1 — Zero-dependency readiness & 7-agent discovery inventory (POSIX sh).
set -eu

DOBERMAN_VERSION="0.1.1"

usage() {
  cat <<'EOF'
Usage: doctor.sh [options]

Options:
  --home-root <dir>    Override home directory (or DOBERMAN_HOME_ROOT env)
  --project [<dir>]    Also check project-local agent dirs & doberman.lock.json
  --json               Emit JSON readiness report to stdout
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

home_root=${DOBERMAN_HOME_ROOT:-${HOME:-}}
project=0
project_dir=""
emit_json=0

while [ $# -gt 0 ]; do
  case "$1" in
    --home-root)
      need_val "$#" "${2:-}" "$1"
      home_root=$2; shift 2 ;;
    --home-root=*)
      home_root=${1#*=}
      [ -n "$home_root" ] || { echo "Error: option '--home-root' requires a value." >&2; exit 2; }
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
    --json) emit_json=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
  esac
done

missing_core=0
check_tool() {
  if command -v "$1" >/dev/null 2>&1; then
    echo "1"
  else
    echo "0"
  fi
}

has_sh=$(check_tool sh)
has_awk=$(check_tool awk)
has_sed=$(check_tool sed)
has_od=$(check_tool od)
has_tr=$(check_tool tr)
has_find=$(check_tool find)
has_tar=$(check_tool tar)
has_wc=$(check_tool wc)
has_sort=$(check_tool sort)
has_grep=$(check_tool grep)
has_cp=$(check_tool cp)
has_mv=$(check_tool mv)
has_rm=$(check_tool rm)
has_chmod=$(check_tool chmod)
has_date=$(check_tool date)
has_mktemp=$(check_tool mktemp)
has_head=$(check_tool head)
has_tail=$(check_tool tail)
has_cut=$(check_tool cut)
has_curl=$(check_tool curl)
has_readlink=$(check_tool readlink)

sha_provider="none"
if command -v sha256sum >/dev/null 2>&1; then sha_provider="sha256sum"
elif command -v shasum >/dev/null 2>&1; then sha_provider="shasum"
elif command -v openssl >/dev/null 2>&1; then sha_provider="openssl"
fi

for _req in "$has_sh" "$has_awk" "$has_sed" "$has_od" "$has_tr" "$has_find" "$has_tar" \
            "$has_wc" "$has_sort" "$has_grep" "$has_cp" "$has_mv" "$has_rm" "$has_chmod" \
            "$has_date" "$has_mktemp" "$has_head" "$has_tail" "$has_cut"; do
  [ "$_req" -eq 1 ] || missing_core=1
done
[ "$sha_provider" != "none" ] || missing_core=1

count_subdirs() {
  _cd=$1; _cc=0
  [ -d "$_cd" ] || { echo 0; return 0; }
  for _e in "$_cd"/*; do
    [ -e "$_e" ] || [ -L "$_e" ] || continue
    if [ -d "$_e" ] || [ -L "$_e" ]; then _cc=$((_cc + 1)); fi
  done
  echo "$_cc"
}

count_files() {
  _cf_cnt=0
  for _f in "$@"; do
    if [ -f "$_f" ] || [ -L "$_f" ]; then _cf_cnt=$((_cf_cnt + 1)); fi
  done
  echo "$_cf_cnt"
}

_old_umask=$(umask)
umask 077
_tmpdir=${TMPDIR:-/tmp}
_tmpdir=${_tmpdir%/}
work=$(mktemp -d "$_tmpdir/doberman-doc.XXXXXX")
umask "$_old_umask"
trap 'rm -rf -- "$work"' EXIT INT TERM HUP
ag_tsv="$work/agents.tsv"
: > "$ag_tsv"

check_agent() {
  _a=$1; _p=0; _s=0; _m=0
  if [ -n "$home_root" ] && [ -d "$home_root" ]; then
    case "$_a" in
      antigravity)
        [ -d "$home_root/.gemini" ] && _p=1
        _s=$(( $(count_subdirs "$home_root/.gemini/config/skills") + $(count_subdirs "$home_root/.gemini/config/plugins") ))
        _m=$(count_files "$home_root/.gemini/antigravity/mcp_config.json" "$home_root/.gemini/config/mcp_config.json" "$home_root/.gemini/settings.json") ;;
      claude)
        [ -d "$home_root/.claude" ] && _p=1
        _s=$(count_subdirs "$home_root/.claude/skills")
        _m=$(count_files "$home_root/.claude.json" "$home_root/.claude/settings.json" "$home_root/.claude/settings.local.json" "$home_root/.claude/mcp.json") ;;
      claude-fcc)
        [ -d "$home_root/.claude-fcc" ] && _p=1
        _s=$(count_subdirs "$home_root/.claude-fcc/skills")
        _m=$(count_files "$home_root/.claude-fcc.json" "$home_root/.claude-fcc/settings.json" "$home_root/.claude-fcc/settings.local.json" "$home_root/.claude-fcc/mcp.json") ;;
      codex)
        [ -d "$home_root/.codex" ] && _p=1
        _s=$(count_subdirs "$home_root/.codex/skills")
        _m=$(count_files "$home_root/.codex/config.toml") ;;
      cursor)
        [ -d "$home_root/.cursor" ] && _p=1
        _s=$(count_subdirs "$home_root/.cursor/skills")
        _m=$(count_files "$home_root/.cursor/mcp.json") ;;
      opencode)
        [ -d "$home_root/.config/opencode" ] && _p=1
        _s=$(count_subdirs "$home_root/.config/opencode/skills")
        _m=$(count_files "$home_root/.config/opencode/opencode.json" "$home_root/.config/opencode/opencode.jsonc") ;;
      agents)
        [ -d "$home_root/.agents" ] && _p=1
        _s=$(count_subdirs "$home_root/.agents/skills")
        _m=0 ;;
    esac
    if [ "$_s" -gt 0 ] || [ "$_m" -gt 0 ]; then _p=1; fi
  fi
  printf '%s\t%d\t%d\t%d\n' "$_a" "$_p" "$_s" "$_m" >> "$ag_tsv"
}

for _ag in antigravity claude claude-fcc codex cursor opencode agents; do
  check_agent "$_ag"
done

user_lock_exists=0
[ -n "$home_root" ] && [ -f "$home_root/.agents/doberman.lock.json" ] && user_lock_exists=1

proj_lock_exists=0
if [ "$project" -eq 1 ]; then
  [ -n "$project_dir" ] || project_dir=$PWD
  [ -f "$project_dir/doberman.lock.json" ] && proj_lock_exists=1
fi

ok_val=1
[ "$missing_core" -eq 1 ] && ok_val=0

if [ "$emit_json" -eq 1 ]; then
  DB_VER="$DOBERMAN_VERSION" \
  DB_OK="$ok_val" \
  DB_HOME="${home_root:-}" \
  DB_SH="$has_sh" DB_AWK="$has_awk" DB_SED="$has_sed" DB_OD="$has_od" \
  DB_TR="$has_tr" DB_FIND="$has_find" DB_TAR="$has_tar" DB_WC="$has_wc" \
  DB_SORT="$has_sort" DB_GREP="$has_grep" DB_CP="$has_cp" DB_MV="$has_mv" \
  DB_RM="$has_rm" DB_CHMOD="$has_chmod" DB_DATE="$has_date" DB_MKTEMP="$has_mktemp" \
  DB_HEAD="$has_head" DB_TAIL="$has_tail" DB_CUT="$has_cut" \
  DB_CURL="$has_curl" DB_READLINK="$has_readlink" \
  DB_SHA="$sha_provider" \
  DB_ULOCK="$user_lock_exists" \
  DB_PLOCK="$proj_lock_exists" \
  DB_PROJ="$project" \
  DB_AG="$ag_tsv" \
  awk '
    function jesc(s,    out, i, c) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else out = out c
      }
      return out
    }
    function b(v) { return (v == "1" ? "true" : "false") }
    BEGIN {
      print "{"
      print "  \"schemaVersion\": \"1.0.0\","
      print "  \"tool\": {\"name\": \"doberman\", \"version\": \"" jesc(ENVIRON["DB_VER"]) "\"},"
      print "  \"ok\": " b(ENVIRON["DB_OK"]) ","
      print "  \"homeRoot\": \"" jesc(ENVIRON["DB_HOME"]) "\","
      print "  \"tools\": {"
      print "    \"sh\": " b(ENVIRON["DB_SH"]) ","
      print "    \"awk\": " b(ENVIRON["DB_AWK"]) ","
      print "    \"sed\": " b(ENVIRON["DB_SED"]) ","
      print "    \"od\": " b(ENVIRON["DB_OD"]) ","
      print "    \"tr\": " b(ENVIRON["DB_TR"]) ","
      print "    \"find\": " b(ENVIRON["DB_FIND"]) ","
      print "    \"tar\": " b(ENVIRON["DB_TAR"]) ","
      print "    \"wc\": " b(ENVIRON["DB_WC"]) ","
      print "    \"sort\": " b(ENVIRON["DB_SORT"]) ","
      print "    \"grep\": " b(ENVIRON["DB_GREP"]) ","
      print "    \"cp\": " b(ENVIRON["DB_CP"]) ","
      print "    \"mv\": " b(ENVIRON["DB_MV"]) ","
      print "    \"rm\": " b(ENVIRON["DB_RM"]) ","
      print "    \"chmod\": " b(ENVIRON["DB_CHMOD"]) ","
      print "    \"date\": " b(ENVIRON["DB_DATE"]) ","
      print "    \"mktemp\": " b(ENVIRON["DB_MKTEMP"]) ","
      print "    \"head\": " b(ENVIRON["DB_HEAD"]) ","
      print "    \"tail\": " b(ENVIRON["DB_TAIL"]) ","
      print "    \"cut\": " b(ENVIRON["DB_CUT"]) ","
      print "    \"curl\": " b(ENVIRON["DB_CURL"]) ","
      print "    \"readlink\": " b(ENVIRON["DB_READLINK"]) ","
      print "    \"sha256Provider\": \"" jesc(ENVIRON["DB_SHA"]) "\""
      print "  },"
      print "  \"lockfiles\": {"
      print "    \"userPresent\": " b(ENVIRON["DB_ULOCK"]) ","
      print "    \"projectChecked\": " b(ENVIRON["DB_PROJ"]) ","
      print "    \"projectPresent\": " b(ENVIRON["DB_PLOCK"])
      print "  },"
      print "  \"agents\": ["
      af = ENVIRON["DB_AG"]; i = 0
      while ((getline line < af) > 0) {
        if (line == "") continue
        split(line, a, "\t"); i++
        if (i > 1) print ","
        printf "    {\"agent\": \"%s\", \"present\": %s, \"skillCount\": %d, \"mcpConfigCount\": %d}",
          jesc(a[1]), b(a[2]), a[3]+0, a[4]+0
      }
      close(af)
      print ""
      print "  ]"
      print "}"
    }
  '
else
  printf 'Doberman by Maulanahb v%s — Readiness & Discovery Inventory\n' "$DOBERMAN_VERSION"
  printf 'Home Root: %s\n' "${home_root:-<unset>}"
  printf 'Core Tools: sh=%s awk=%s sed=%s od=%s tr=%s find=%s tar=%s wc=%s sort=%s grep=%s cp=%s mv=%s rm=%s chmod=%s date=%s mktemp=%s head=%s tail=%s cut=%s sha256=%s\n' \
    "$has_sh" "$has_awk" "$has_sed" "$has_od" "$has_tr" "$has_find" "$has_tar" \
    "$has_wc" "$has_sort" "$has_grep" "$has_cp" "$has_mv" "$has_rm" "$has_chmod" \
    "$has_date" "$has_mktemp" "$has_head" "$has_tail" "$has_cut" "$sha_provider"
  printf 'Optional:   curl=%s (--repo) readlink=%s (symlink target fallback: ls -ld)\n' "$has_curl" "$has_readlink"
  printf '\nAgents:\n'
  while IFS='	' read -r _an _ap _as _am; do
    if [ "$_ap" = "1" ]; then
      printf '  [FOUND] %-12s %s skill(s), %s mcp config(s)\n' "$_an" "$_as" "$_am"
    else
      printf '  [  -  ] %-12s not present\n' "$_an"
    fi
  done < "$ag_tsv"
  if [ "$user_lock_exists" -eq 1 ]; then
    printf '\nUser Lockfile: present\n'
  else
    printf '\nUser Lockfile: absent\n'
  fi
  if [ "$project" -eq 1 ]; then
    if [ "$proj_lock_exists" -eq 1 ]; then
      printf 'Project Lockfile: present (%s)\n' "$project_dir"
    else
      printf 'Project Lockfile: absent (%s)\n' "$project_dir"
    fi
  fi
  if [ "$ok_val" -eq 1 ]; then
    printf '\nStatus: READY\n'
  else
    printf '\nStatus: MISSING REQUIRED TOOLS\n'
  fi
fi

[ "$ok_val" -eq 1 ] && exit 0
exit 1
