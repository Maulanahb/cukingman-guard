#!/bin/sh
# Doberman by Maulanahb v0.1.1 — SHA-256 tamper-evident skill & MCP lockfile (POSIX sh).
set -eu

DOBERMAN_VERSION="0.1.1"

usage() {
  cat <<'EOF'
Usage: lock.sh <--init|--verify|--update> [options]

Options:
  --init               Run security scan and create deterministic SHA-256 lockfile
  --verify             Read-only comparison against existing lockfile (exit 1 on drift)
  --update             Re-scan and update lockfile with +added / ~modified / -removed summary
  --lockfile <path>    Override lockfile path
  --project [<dir>]    Lock project-local agent files (default lock: <dir>/doberman.lock.json)
  --agent <name>       all | antigravity | claude | claude-fcc | codex | cursor | opencode | agents
  --home-root <dir>    Override home directory (or DOBERMAN_HOME_ROOT env)
  --allow-findings     Permit --init / --update even when critical/high findings exist
  --json               Emit JSON result to stdout
  -h, --help           Show this help and exit 0

Exit codes:
  0  Intact / initialized / updated
  1  Drift detected (--verify) or blocked by security findings (--init/--update)
  2  CLI argument / validation error
  3  Lockfile or target directory not found
  5  Directory depth limit (64) exceeded
  6  Unsafe path (symlink refused) or hostile filename control character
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

action=""
lockfile=""
project=0
project_dir=""
agent="all"
home_root=${DOBERMAN_HOME_ROOT:-${HOME:-}}
allow_findings=0
emit_json=0

while [ $# -gt 0 ]; do
  case "$1" in
    --init)
      [ -z "$action" ] || { echo "Error: choose only one of --init, --verify, --update." >&2; exit 2; }
      action="init"; shift ;;
    --verify)
      [ -z "$action" ] || { echo "Error: choose only one of --init, --verify, --update." >&2; exit 2; }
      action="verify"; shift ;;
    --update)
      [ -z "$action" ] || { echo "Error: choose only one of --init, --verify, --update." >&2; exit 2; }
      action="update"; shift ;;
    --lockfile)
      need_val "$#" "${2:-}" "$1"
      lockfile=$2; shift 2 ;;
    --lockfile=*)
      lockfile=${1#*=}
      [ -n "$lockfile" ] || { echo "Error: option '--lockfile' requires a value." >&2; exit 2; }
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
    --agent)
      need_val "$#" "${2:-}" "$1"
      agent=$2; shift 2 ;;
    --agent=*)
      agent=${1#*=}
      [ -n "$agent" ] || { echo "Error: option '--agent' requires a value." >&2; exit 2; }
      shift ;;
    --home-root)
      need_val "$#" "${2:-}" "$1"
      home_root=$2; shift 2 ;;
    --home-root=*)
      home_root=${1#*=}
      [ -n "$home_root" ] || { echo "Error: option '--home-root' requires a value." >&2; exit 2; }
      shift ;;
    --allow-findings) allow_findings=1; shift ;;
    --json) emit_json=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [ -z "$action" ]; then
  echo "Error: specify one of --init, --verify, or --update." >&2
  usage >&2
  exit 2
fi

case "$agent" in
  all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents) ;;
  *) echo "Error: invalid --agent '$agent'." >&2; exit 2 ;;
esac

if [ "$project" -eq 1 ]; then
  [ -n "$project_dir" ] || project_dir=$PWD
  if [ ! -d "$project_dir" ]; then
    echo "Error: project directory not found: $project_dir" >&2
    exit 3
  fi
  base_root=$(CDPATH='' cd -P -- "$project_dir" && pwd -P)
  lock_scope="project"
  root_hint="."
  [ -n "$lockfile" ] || lockfile="$base_root/doberman.lock.json"
else
  if [ -z "$home_root" ] || [ ! -d "$home_root" ]; then
    echo "Error: home root not found: ${home_root:-<unset>}" >&2
    exit 3
  fi
  base_root=$(CDPATH='' cd -P -- "$home_root" && pwd -P)
  lock_scope="user"
  # shellcheck disable=SC2088
  root_hint="~/.agents"
  [ -n "$lockfile" ] || lockfile="$base_root/.agents/doberman.lock.json"
fi

# Verify lockfile target path & parent dir are not symlinks
check_safe_lock_path() {
  _cl_dest=$1
  if [ -L "$_cl_dest" ]; then
    echo "Error: refusing symlink lockfile path: $_cl_dest" >&2
    exit 6
  fi
  if [ -d "$_cl_dest" ]; then
    echo "Error: lockfile path is a directory: $_cl_dest" >&2
    exit 6
  fi
  _cl_dir=$(dirname -- "$_cl_dest")
  case "$_cl_dir" in
    /|/tmp|/var|/var/tmp) ;;
    *)
      if [ -L "$_cl_dir" ]; then
        echo "Error: refusing lockfile inside symlink directory: $_cl_dir" >&2
        exit 6
      fi ;;
  esac
}

# Reject filenames containing tab, CR, LF, or ASCII control chars (0x00..0x1F, 0x7F)
check_clean_filename() {
  if ! DB_PATH="$1" awk '
    BEGIN {
      for (k = 0; k < 128; k++) ord[sprintf("%c", k)] = k
      s = ENVIRON["DB_PATH"]
      for (i = 1; i <= length(s); i++) {
        c = ord[substr(s, i, 1)]
        if (c != "" && (c < 32 || c == 127)) exit 1
      }
      exit 0
    }
  '; then
    echo "Error: refusing lockfile operation on filename with control characters." >&2
    exit 6
  fi
}

# Detect portable SHA-256 command
sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum < "$1" | awk '{ print tolower($1) }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 < "$1" | awk '{ print tolower($1) }'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 < "$1" | awk '{ print tolower($NF) }'
  else
    echo "Error: no SHA-256 tool found (sha256sum, shasum, or openssl)." >&2
    exit 3
  fi
}

active_stage=""
_old_umask=$(umask)
umask 077
_tmpdir=${TMPDIR:-/tmp}
_tmpdir=${_tmpdir%/}
work=$(mktemp -d "$_tmpdir/doberman-lock.XXXXXX")
umask "$_old_umask"
# shellcheck disable=SC2329
cleanup_lock() {
  if [ -n "$active_stage" ] && [ -e "$active_stage" ]; then
    rm -f -- "$active_stage"
  fi
  rm -rf -- "$work"
}
trap 'cleanup_lock' EXIT INT TERM HUP

entries_tsv="$work/entries.tsv"
scan_targets="$work/targets.tsv"
seen_canonical="$work/seen_canon.txt"
: > "$entries_tsv"
: > "$scan_targets"
: > "$seen_canonical"

# Subshell recursive collector for lockable files (never follows symlinks; exit 5 on depth > 64; exit 6 on control chars)
collect_dir_files() (
  _ca=$1
  _ck=$2
  _cd=$3
  _cdepth=$4
  if [ "$_cdepth" -gt 64 ]; then
    echo "Error: lockfile traversal exceeded maximum directory depth (64) at $_cd." >&2
    exit 5
  fi
  for _e in "$_cd"/* "$_cd"/.*; do
    [ -e "$_e" ] || [ -L "$_e" ] || continue
    _b=${_e##*/}
    case "$_b" in .|..|.git) continue ;; esac
    _rel=${_e#"$base_root"/}
    check_clean_filename "$_rel" || exit $?
    _id="$lock_scope:$_ca:$_rel"
    if [ -L "$_e" ]; then
      printf '%s\t%s\t%s\t%s\tSYMLINK\t0\n' "$_id" "$_ca" "$_ck" "$_rel" >> "$entries_tsv"
    elif [ -d "$_e" ]; then
      collect_dir_files "$_ca" "$_ck" "$_e" $((_cdepth + 1)) || exit $?
    elif [ -f "$_e" ]; then
      _h=$(sha256_file "$_e")
      _sz=$(wc -c < "$_e" | tr -d ' \t\r\n')
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$_id" "$_ca" "$_ck" "$_rel" "$_h" "$_sz" >> "$entries_tsv"
    fi
  done
  exit 0
)

collect_single_file() {
  _ca=$1
  _ck=$2
  _fp=$3
  [ -e "$_fp" ] || [ -L "$_fp" ] || return 0
  # Deduplicate shared paths (e.g. .claude/ across claude and claude-fcc in --project mode)
  if grep -Fxq -- "$_fp" "$seen_canonical" 2>/dev/null; then
    return 0
  fi
  printf '%s\n' "$_fp" >> "$seen_canonical"
  _rel=${_fp#"$base_root"/}
  check_clean_filename "$_rel" || exit $?
  _id="$lock_scope:$_ca:$_rel"
  printf '%s\t%s\t%s\t%s\n' "$_ca" "$_ck" "$base_root" "$_fp" >> "$scan_targets"
  if [ -L "$_fp" ]; then
    printf '%s\t%s\t%s\t%s\tSYMLINK\t0\n' "$_id" "$_ca" "$_ck" "$_rel" >> "$entries_tsv"
  elif [ -f "$_fp" ]; then
    _h=$(sha256_file "$_fp")
    _sz=$(wc -c < "$_fp" | tr -d ' \t\r\n')
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$_id" "$_ca" "$_ck" "$_rel" "$_h" "$_sz" >> "$entries_tsv"
  fi
}

collect_dir_target() {
  _ca=$1
  _ck=$2
  _dp=$3
  [ -d "$_dp" ] || [ -L "$_dp" ] || return 0
  # Deduplicate shared directories across agents
  if grep -Fxq -- "$_dp" "$seen_canonical" 2>/dev/null; then
    return 0
  fi
  printf '%s\n' "$_dp" >> "$seen_canonical"
  _rel=${_dp#"$base_root"/}
  check_clean_filename "$_rel" || exit $?
  printf '%s\t%s\t%s\t%s\n' "$_ca" "$_ck" "$base_root" "$_dp" >> "$scan_targets"
  if [ -L "$_dp" ]; then
    printf '%s\t%s\t%s\t%s\tSYMLINK\t0\n' "$lock_scope:$_ca:$_rel" "$_ca" "$_ck" "$_rel" >> "$entries_tsv"
  else
    _crc=0
    collect_dir_files "$_ca" "$_ck" "$_dp" 0 || _crc=$?
    if [ "$_crc" -ne 0 ]; then exit "$_crc"; fi
  fi
}

discover_for_agent() {
  _ag=$1
  if [ "$project" -eq 1 ]; then
    case "$_ag" in
      antigravity)
        collect_dir_target "$_ag" "skill-file" "$base_root/.gemini/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.agent/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/.gemini/settings.json" ;;
      claude|claude-fcc)
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude/commands"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude/settings.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude/settings.local.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.mcp.json"
        collect_single_file "$_ag" "agent-doc" "$base_root/CLAUDE.md" ;;
      codex)
        collect_dir_target "$_ag" "skill-file" "$base_root/.codex/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/.codex/config.toml" ;;
      cursor)
        collect_dir_target "$_ag" "skill-file" "$base_root/.cursor/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.cursor/rules"
        collect_single_file "$_ag" "mcp-config" "$base_root/.cursor/mcp.json"
        collect_single_file "$_ag" "agent-doc" "$base_root/.cursorrules" ;;
      opencode)
        collect_dir_target "$_ag" "skill-file" "$base_root/.opencode/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/opencode.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/opencode.jsonc" ;;
      agents)
        collect_dir_target "$_ag" "skill-file" "$base_root/.agents/skills"
        collect_single_file "$_ag" "agent-doc" "$base_root/AGENTS.md" ;;
    esac
  else
    case "$_ag" in
      antigravity)
        collect_dir_target "$_ag" "skill-file" "$base_root/.gemini/config/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.gemini/config/plugins"
        collect_single_file "$_ag" "mcp-config" "$base_root/.gemini/antigravity/mcp_config.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.gemini/config/mcp_config.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.gemini/settings.json" ;;
      claude)
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude/commands"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude/settings.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude/settings.local.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude/mcp.json" ;;
      claude-fcc)
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude-fcc/skills"
        collect_dir_target "$_ag" "skill-file" "$base_root/.claude-fcc/commands"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude-fcc.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude-fcc/settings.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude-fcc/settings.local.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.claude-fcc/mcp.json" ;;
      codex)
        collect_dir_target "$_ag" "skill-file" "$base_root/.codex/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/.codex/config.toml" ;;
      cursor)
        collect_dir_target "$_ag" "skill-file" "$base_root/.cursor/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/.cursor/mcp.json" ;;
      opencode)
        collect_dir_target "$_ag" "skill-file" "$base_root/.config/opencode/skills"
        collect_single_file "$_ag" "mcp-config" "$base_root/.config/opencode/opencode.json"
        collect_single_file "$_ag" "mcp-config" "$base_root/.config/opencode/opencode.jsonc" ;;
      agents)
        collect_dir_target "$_ag" "skill-file" "$base_root/.agents/skills" ;;
    esac
  fi
}

check_safe_lock_path "$lockfile"

if [ "$agent" = "all" ]; then
  for _a in antigravity claude claude-fcc codex cursor opencode agents; do
    discover_for_agent "$_a"
  done
else
  discover_for_agent "$agent"
fi

# Sort lexicographically by id and deduplicate
LC_ALL=C sort -u -t '	' -k1,1 "$entries_tsv" > "$work/entries_sorted.tsv"
mv "$work/entries_sorted.tsv" "$entries_tsv"

parse_lockfile_tsv() {
  _pl_file=$1
  _pl_out=$2
  awk '
    { txt = txt $0 "\n" }
    END {
      n = length(txt)
      in_str = 0; esc = 0; cur = ""; expect_k = 0; last_k = ""
      depth = 0; in_entries = 0; entry_depth = 0
      for (i = 1; i <= n; i++) {
        c = substr(txt, i, 1)
        if (in_str) {
          if (esc) { cur = cur c; esc = 0 }
          else if (c == "\\") { esc = 1 }
          else if (c == "\"") {
            in_str = 0
            if (expect_k) { last_k = cur; expect_k = 0 }
            else if (entry_depth > 0 && depth == entry_depth) {
              if (last_k == "id") e_id = cur
              else if (last_k == "agent") e_ag = cur
              else if (last_k == "kind") e_kd = cur
              else if (last_k == "relPath") e_rp = cur
              else if (last_k == "sha256") e_sh = cur
            }
          } else { cur = cur c }
          continue
        }
        if (c == "\"") { in_str = 1; cur = ""; esc = 0; continue }
        if (c == "[") {
          depth++
          if (last_k == "entries") { in_entries = 1; ent_arr_depth = depth }
        } else if (c == "]") {
          if (in_entries && depth == ent_arr_depth) in_entries = 0
          depth--
        } else if (c == "{") {
          depth++
          if (in_entries && depth == ent_arr_depth + 1) {
            entry_depth = depth
            e_id = ""; e_ag = ""; e_kd = ""; e_rp = ""; e_sh = ""; e_sz = ""
          }
          expect_k = 1; last_k = ""
        } else if (c == "}") {
          if (entry_depth > 0 && depth == entry_depth) {
            if (e_id != "") {
              printf "%s\t%s\t%s\t%s\t%s\t%s\n", e_id, e_ag, e_kd, e_rp, e_sh, (e_sz + 0)
            }
            entry_depth = 0
          }
          depth--
        } else if (c == ",") { expect_k = 1 }
        else if (c == ":") { expect_k = 0 }
        else if (entry_depth > 0 && depth == entry_depth && last_k == "sizeBytes" && c ~ /[0-9]/) {
          e_sz = e_sz c
        }
      }
    }
  ' < "$_pl_file" | LC_ALL=C sort -u -t '	' -k1,1 > "$_pl_out"
}

write_lockfile_json() {
  _wl_tsv=$1
  _wl_dest=$2
  _wl_tmp="$work/lock.new.json"

  check_safe_lock_path "$_wl_dest"

  DB_VER="$DOBERMAN_VERSION" \
  DB_SCOPE="$lock_scope" \
  DB_HINT="$root_hint" \
  DB_TSV="$_wl_tsv" \
  awk '
    function jesc(s,    out, i, c) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c == "\t") out = out "\\t"
        else if (c == "\r") out = out "\\r"
        else if (c == "\n") out = out "\\n"
        else out = out c
      }
      return out
    }
    BEGIN {
      cnt = 0
      f = ENVIRON["DB_TSV"]
      while ((getline line < f) > 0) {
        if (line == "") continue
        split(line, a, "\t")
        cnt++
        e_id[cnt] = a[1]; e_ag[cnt] = a[2]; e_kd[cnt] = a[3]
        e_rp[cnt] = a[4]; e_sh[cnt] = a[5]; e_sz[cnt] = a[6] + 0
      }
      close(f)
      print "{"
      print "  \"schemaVersion\": \"1.0.0\","
      print "  \"tool\": {"
      print "    \"name\": \"doberman\","
      printf "    \"version\": \"%s\"\n", jesc(ENVIRON["DB_VER"])
      print "  },"
      printf "  \"scope\": \"%s\",\n", jesc(ENVIRON["DB_SCOPE"])
      printf "  \"rootHint\": \"%s\",\n", jesc(ENVIRON["DB_HINT"])
      printf "  \"entryCount\": %d,\n", cnt
      if (cnt == 0) {
        print "  \"entries\": []"
      } else {
        print "  \"entries\": ["
        for (i = 1; i <= cnt; i++) {
          print "    {"
          printf "      \"id\": \"%s\",\n", jesc(e_id[i])
          printf "      \"agent\": \"%s\",\n", jesc(e_ag[i])
          printf "      \"kind\": \"%s\",\n", jesc(e_kd[i])
          printf "      \"relPath\": \"%s\",\n", jesc(e_rp[i])
          printf "      \"sha256\": \"%s\",\n", jesc(e_sh[i])
          printf "      \"sizeBytes\": %d\n", e_sz[i]
          printf "    }%s\n", (i < cnt ? "," : "")
        }
        print "  ]"
      }
      print "}"
    }
  ' > "$_wl_tmp"

  _ldir=$(dirname -- "$_wl_dest")
  mkdir -p -- "$_ldir"
  _lbase=$(basename -- "$_wl_dest")
  _tries=0
  _stage=""
  while [ "$_tries" -lt 20 ]; do
    _tries=$((_tries + 1))
    _rand=$(od -An -tx1 -N 8 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
    [ -n "$_rand" ] || _rand="$$.$_tries"
    _cand="$_ldir/.${_lbase}.tmp.${_rand}"
    if ( set -C; umask 077; : > "$_cand" ) 2>/dev/null; then
      _stage=$_cand
      break
    fi
  done
  if [ -z "$_stage" ]; then
    echo "Error: failed to create exclusive staging lockfile." >&2
    exit 6
  fi
  active_stage=$_stage
  cat < "$_wl_tmp" > "$_stage"
  chmod 600 "$_stage" 2>/dev/null || true
  if [ -L "$_wl_dest" ]; then
    rm -f -- "$_stage"
    active_stage=""
    echo "Error: lockfile became a symlink before replace: $_wl_dest" >&2
    exit 6
  fi
  mv -f -- "$_stage" "$_wl_dest"
  active_stage=""
}

run_security_gate() {
  if [ ! -s "$scan_targets" ]; then
    return 0
  fi
  _nonce=$(od -An -tx1 -N 16 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
  if [ "${#_nonce}" -ne 32 ]; then
    echo "Error: failed to generate internal manifest nonce." >&2
    exit 3
  fi
  _mf="$work/internal-manifest.tsv"
  (
    set -C
    umask 077
    {
      printf '# DOBERMAN-INTERNAL %s\n' "$_nonce"
      printf 'MODE\tlock\n'
      printf 'BASE\t%s\n' "$base_root"
      printf 'EMIT_TSV\t%s\n' "$work/gate-findings.tsv"
      awk -F'\t' '{ printf "TARGET\t%s\n", $0 }' < "$scan_targets"
    } > "$_mf"
  )
  chmod 600 "$_mf" 2>/dev/null || true

  _scan_rc=0
  sh "$scan_sh" --internal-manifest "$_mf" --internal-token "$_nonce" --fail-on high > "$work/gate.out" 2>&1 || _scan_rc=$?
  if [ "$_scan_rc" -ne 0 ] && [ "$allow_findings" -ne 1 ]; then
    if [ "$emit_json" -eq 1 ]; then
      printf '{"schemaVersion":"1.0.0","tool":{"name":"doberman","version":"%s"},"ok":false,"action":"%s","passed":false,"exitCode":1,"reason":"security_findings_blocked"}\n' \
        "$DOBERMAN_VERSION" "$action"
    else
      echo "Error: refusing to $action lockfile due to critical/high security findings (pass --allow-findings to override)." >&2
      cat "$work/gate.out" >&2
    fi
    exit 1
  fi
  if [ "$_scan_rc" -gt 1 ]; then
    echo "Error: security scan failed with exit code $_scan_rc." >&2
    cat "$work/gate.out" >&2
    exit "$_scan_rc"
  fi
}

compare_tsv() {
  _old_tsv=$1
  _new_tsv=$2
  _diff_out=$3
  DB_OLD="$_old_tsv" DB_NEW="$_new_tsv" awk '
    BEGIN {
      of = ENVIRON["DB_OLD"]
      while ((getline line < of) > 0) {
        if (line == "") continue
        split(line, a, "\t")
        old_hash[a[1]] = a[5]; old_size[a[1]] = a[6]; old_rel[a[1]] = a[4]; old_seen[a[1]] = 1
      }
      close(of)
      nf = ENVIRON["DB_NEW"]
      while ((getline line < nf) > 0) {
        if (line == "") continue
        split(line, a, "\t")
        id = a[1]; new_hash[id] = a[5]; new_size[id] = a[6]; new_rel[id] = a[4]; new_seen[id] = 1
        if (!(id in old_seen)) {
          printf "ADDED\t%s\t%s\n", id, a[4]
        } else if (a[5] == "SYMLINK" && old_hash[id] != "SYMLINK") {
          printf "SYMLINK_TAMPER\t%s\t%s\n", id, a[4]
        } else if (a[5] != old_hash[id] || a[6] != old_size[id]) {
          printf "MODIFIED\t%s\t%s\n", id, a[4]
        }
      }
      close(nf)
      for (id in old_seen) {
        if (!(id in new_seen)) {
          printf "MISSING\t%s\t%s\n", id, old_rel[id]
        }
      }
    }
  ' | LC_ALL=C sort -t '	' -k1,1 -k2,2 > "$_diff_out"
}

if [ "$action" = "verify" ]; then
  if [ ! -f "$lockfile" ]; then
    echo "Error: lockfile not found: $lockfile" >&2
    exit 3
  fi
  old_tsv="$work/old.tsv"
  diff_tsv="$work/diff.tsv"
  parse_lockfile_tsv "$lockfile" "$old_tsv"
  compare_tsv "$old_tsv" "$entries_tsv" "$diff_tsv"
  drift_cnt=$(wc -l < "$diff_tsv" | tr -d ' \t\r\n')
  entry_cnt=$(wc -l < "$entries_tsv" | tr -d ' \t\r\n')
  if [ "${drift_cnt:-0}" -eq 0 ]; then
    if [ "$emit_json" -eq 1 ]; then
      printf '{"schemaVersion":"1.0.0","tool":{"name":"doberman","version":"%s"},"ok":true,"action":"verify","passed":true,"exitCode":0,"lockfile":"%s","entryCount":%d,"driftCount":0,"drift":[]}\n' \
        "$DOBERMAN_VERSION" "$(printf '%s' "$lockfile" | sed 's/\\/\\\\/g; s/"/\\"/g')" "${entry_cnt:-0}"
    else
      printf 'Doberman v%s — Lockfile Verify: INTACT (%d entries verified)\n' "$DOBERMAN_VERSION" "${entry_cnt:-0}"
    fi
    exit 0
  else
    if [ "$emit_json" -eq 1 ]; then
      DB_VER="$DOBERMAN_VERSION" DB_LF="$lockfile" DB_EC="${entry_cnt:-0}" DB_DC="${drift_cnt:-0}" DB_DIFF="$diff_tsv" awk '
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
        BEGIN {
          printf "{\"schemaVersion\":\"1.0.0\",\"tool\":{\"name\":\"doberman\",\"version\":\"%s\"},\"ok\":true,\"action\":\"verify\",\"passed\":false,\"exitCode\":1,\"lockfile\":\"%s\",\"entryCount\":%d,\"driftCount\":%d,\"drift\":[",
            jesc(ENVIRON["DB_VER"]), jesc(ENVIRON["DB_LF"]), ENVIRON["DB_EC"]+0, ENVIRON["DB_DC"]+0
          df = ENVIRON["DB_DIFF"]; i = 0
          while ((getline line < df) > 0) {
            if (line == "") continue
            split(line, a, "\t"); i++
            if (i > 1) printf ","
            printf "{\"status\":\"%s\",\"id\":\"%s\",\"relPath\":\"%s\"}", jesc(a[1]), jesc(a[2]), jesc(a[3])
          }
          close(df)
          print "]}"
        }
      '
    else
      printf 'Doberman v%s — Lockfile Verify: DRIFT DETECTED (%d issue(s))\n' "$DOBERMAN_VERSION" "${drift_cnt:-0}"
      while IFS='	' read -r _ds _di _dr; do
        printf '  [%-14s] %s\n' "$_ds" "$_dr"
      done < "$diff_tsv"
    fi
    exit 1
  fi
fi

# --init or --update
run_security_gate

added_cnt=0; mod_cnt=0; rem_cnt=0
if [ "$action" = "update" ] && [ -f "$lockfile" ]; then
  old_tsv="$work/old.tsv"
  diff_tsv="$work/diff.tsv"
  parse_lockfile_tsv "$lockfile" "$old_tsv"
  compare_tsv "$old_tsv" "$entries_tsv" "$diff_tsv"
  added_cnt=$(awk -F'\t' '$1=="ADDED"{c++} END{print c+0}' < "$diff_tsv")
  mod_cnt=$(awk -F'\t' '$1=="MODIFIED"||$1=="SYMLINK_TAMPER"{c++} END{print c+0}' < "$diff_tsv")
  rem_cnt=$(awk -F'\t' '$1=="MISSING"{c++} END{print c+0}' < "$diff_tsv")
fi

write_lockfile_json "$entries_tsv" "$lockfile"
entry_cnt=$(wc -l < "$entries_tsv" | tr -d ' \t\r\n')

if [ "$emit_json" -eq 1 ]; then
  printf '{"schemaVersion":"1.0.0","tool":{"name":"doberman","version":"%s"},"ok":true,"action":"%s","passed":true,"exitCode":0,"lockfile":"%s","entryCount":%d,"added":%d,"modified":%d,"removed":%d}\n' \
    "$DOBERMAN_VERSION" "$action" "$(printf '%s' "$lockfile" | sed 's/\\/\\\\/g; s/"/\\"/g')" "${entry_cnt:-0}" "$added_cnt" "$mod_cnt" "$rem_cnt"
else
  if [ "$action" = "update" ]; then
    printf 'Doberman v%s — Lockfile Updated: %s (%d entries; +%d added, ~%d modified, -%d removed)\n' \
      "$DOBERMAN_VERSION" "$lockfile" "${entry_cnt:-0}" "$added_cnt" "$mod_cnt" "$rem_cnt"
  else
    printf 'Doberman v%s — Lockfile Initialized: %s (%d entries)\n' \
      "$DOBERMAN_VERSION" "$lockfile" "${entry_cnt:-0}"
  fi
fi
exit 0
