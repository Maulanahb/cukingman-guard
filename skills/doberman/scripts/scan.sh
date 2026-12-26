#!/bin/sh
# Doberman by Maulanahb v0.1.1 — Zero-dependency pre-install security firewall (POSIX sh).
# Supports local directories/files, local --archive tarballs, read-only GitHub --repo
# tarballs, byte-level Unicode stego & polyglot magic-byte checks, rules DB001-DB024
# (+DB000), RFC 8259 JSON, and GitHub Code Scanning SARIF 2.1.0.
set -eu

DOBERMAN_VERSION="0.1.1"

usage() {
  cat <<'EOF'
Usage: scan.sh [options] [<path>]
       scan.sh --repo <owner/repo[@ref]> [options]
       scan.sh --archive <file.tar.gz> [options]

Options:
  --path <path>          Local skill dir, repo root, file, or MCP config
  --repo <slug[@ref]>    Read-only GitHub tarball scan (owner/repo[@ref])
  --archive <file>       Local .tar.gz archive scan (same Tar-Slip/bomb gate)
  --json                 Emit JSON report to stdout
  --sarif                Emit SARIF 2.1.0 report to stdout
  --json-out <file>      Write JSON report to file (symlink-safe atomic write)
  --sarif-out <file>     Write SARIF 2.1.0 report to file (symlink-safe atomic write)
  --fail-on <level>      critical | high | medium | low | none (default: high)
  --ignore-rule <ids>    Repeatable or comma-separated rule IDs (DB001..DB024)
  --strict               Default threshold medium + human-doc advisories
  --max-files <n>        Max files scanned before exit 5 (default: 5000; repo: 2000; sweep: 25000)
  --max-archive-mb <n>   Max tarball size in MiB, 1..100 (default: 25)
  -h, --help             Show this help and exit 0

Exit codes:
  0  Pass (no findings at/above --fail-on)
  1  Blocked (>=1 finding at/above --fail-on)
  2  CLI argument / validation error
  3  Target path or manifest not found / unreadable
  4  Network / TLS / download failure (or curl/tar unavailable)
  5  Corrupt archive or resource limit exceeded
  6  Unsafe filesystem path (symlink/junction refused)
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

is_pos_int() {
  case "$1" in
    ""|*[!0-9]*|0) return 1 ;;
    *) return 0 ;;
  esac
}

sev_rank() {
  case "$1" in
    critical) echo 4 ;;
    high)     echo 3 ;;
    medium)   echo 2 ;;
    low)      echo 1 ;;
    none)     echo 99 ;;
    *)        echo 0 ;;
  esac
}

valid_rule_id() {
  case "$1" in
    DB00[1-9]|DB01[0-9]|DB02[0-4]) return 0 ;;
    *) return 1 ;;
  esac
}

target_path=""
path_given=0
repo_slug=""
archive_path=""
internal_manifest=""
internal_token=""
emit_json=0
emit_sarif=0
json_out=""
sarif_out=""
fail_on=""
fail_on_given=0
ignore_raw=""
strict=0
max_files=""
max_archive_mb=25
skip_json_write=0
skip_sarif_write=0
active_stage=""

while [ $# -gt 0 ]; do
  case "$1" in
    --path)
      need_val "$#" "${2:-}" "$1"
      target_path=$2
      path_given=1
      shift 2 ;;
    --path=*)
      target_path=${1#*=}
      [ -n "$target_path" ] || { echo "Error: option '--path' requires a value." >&2; exit 2; }
      path_given=1
      shift ;;
    --repo)
      need_val "$#" "${2:-}" "$1"
      repo_slug=$2
      shift 2 ;;
    --repo=*)
      repo_slug=${1#*=}
      [ -n "$repo_slug" ] || { echo "Error: option '--repo' requires a value." >&2; exit 2; }
      shift ;;
    --archive)
      need_val "$#" "${2:-}" "$1"
      archive_path=$2
      shift 2 ;;
    --archive=*)
      archive_path=${1#*=}
      [ -n "$archive_path" ] || { echo "Error: option '--archive' requires a value." >&2; exit 2; }
      shift ;;
    --internal-manifest)
      need_val "$#" "${2:-}" "$1"
      internal_manifest=$2
      shift 2 ;;
    --internal-manifest=*)
      internal_manifest=${1#*=}
      [ -n "$internal_manifest" ] || { echo "Error: option '--internal-manifest' requires a value." >&2; exit 2; }
      shift ;;
    --internal-token)
      need_val "$#" "${2:-}" "$1"
      internal_token=$2
      shift 2 ;;
    --internal-token=*)
      internal_token=${1#*=}
      [ -n "$internal_token" ] || { echo "Error: option '--internal-token' requires a value." >&2; exit 2; }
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
      fail_on_given=1
      shift 2 ;;
    --fail-on=*)
      fail_on=${1#*=}
      [ -n "$fail_on" ] || { echo "Error: option '--fail-on' requires a value." >&2; exit 2; }
      fail_on_given=1
      shift ;;
    --ignore-rule)
      need_val "$#" "${2:-}" "$1"
      if [ -z "$ignore_raw" ]; then
        ignore_raw=$2
      else
        ignore_raw="$ignore_raw,$2"
      fi
      shift 2 ;;
    --ignore-rule=*)
      _ir=${1#*=}
      [ -n "$_ir" ] || { echo "Error: option '--ignore-rule' requires a value." >&2; exit 2; }
      if [ -z "$ignore_raw" ]; then
        ignore_raw=$_ir
      else
        ignore_raw="$ignore_raw,$_ir"
      fi
      shift ;;
    --strict) strict=1; shift ;;
    --max-files)
      need_val "$#" "${2:-}" "$1"
      max_files=$2
      shift 2 ;;
    --max-files=*)
      max_files=${1#*=}
      [ -n "$max_files" ] || { echo "Error: option '--max-files' requires a value." >&2; exit 2; }
      shift ;;
    --max-archive-mb)
      need_val "$#" "${2:-}" "$1"
      max_archive_mb=$2
      shift 2 ;;
    --max-archive-mb=*)
      max_archive_mb=${1#*=}
      [ -n "$max_archive_mb" ] || { echo "Error: option '--max-archive-mb' requires a value." >&2; exit 2; }
      shift ;;
    -h|--help)
      usage
      exit 0 ;;
    --)
      shift
      break ;;
    -*)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
    *)
      if [ "$path_given" -eq 1 ]; then
        echo "Error: unexpected extra argument '$1'" >&2
        usage >&2
        exit 2
      fi
      target_path=$1
      path_given=1
      shift ;;
  esac
done

if [ $# -gt 0 ]; then
  if [ "$path_given" -eq 0 ] && [ "$#" -eq 1 ]; then
    target_path=$1
    path_given=1
  else
    echo "Error: unexpected extra argument '$1'" >&2
    usage >&2
    exit 2
  fi
fi

if [ "$emit_json" -eq 1 ] && [ "$emit_sarif" -eq 1 ]; then
  echo "Error: --json and --sarif are mutually exclusive on stdout; use --json-out / --sarif-out." >&2
  exit 2
fi

mode_cnt=0
[ "$path_given" -eq 1 ] && mode_cnt=$((mode_cnt + 1))
[ -n "$repo_slug" ] && mode_cnt=$((mode_cnt + 1))
[ -n "$archive_path" ] && mode_cnt=$((mode_cnt + 1))
if [ -n "$internal_manifest" ] || [ -n "$internal_token" ]; then
  if [ -z "$internal_manifest" ] || [ -z "$internal_token" ]; then
    echo "Error: --internal-manifest and --internal-token must be provided together." >&2
    exit 2
  fi
  mode_cnt=$((mode_cnt + 1))
fi
if [ "$mode_cnt" -gt 1 ]; then
  echo "Error: <path>, --repo, and --archive are mutually exclusive." >&2
  exit 2
fi

if [ "$fail_on_given" -eq 0 ]; then
  if [ "$strict" -eq 1 ]; then
    fail_on="medium"
  else
    fail_on="high"
  fi
fi

case "$fail_on" in
  critical|high|medium|low|none) ;;
  *)
    echo "Error: invalid --fail-on value '$fail_on' (expected critical|high|medium|low|none)." >&2
    exit 2 ;;
esac

if ! is_pos_int "$max_archive_mb" || [ "$max_archive_mb" -gt 100 ]; then
  echo "Error: --max-archive-mb must be an integer between 1 and 100." >&2
  exit 2
fi

# Note: internal manifest mode authenticates sweep/lock runs without trusting external env vars.
internal_mode="scan"
internal_base_root=""
internal_emit_tsv=""
if [ -z "$max_files" ]; then
  if [ -n "$repo_slug" ] || [ -n "$archive_path" ]; then
    max_files=2000
  elif [ -n "$internal_manifest" ]; then
    max_files=25000
  else
    max_files=5000
  fi
fi
if ! is_pos_int "$max_files" || [ "$max_files" -gt 200000 ]; then
  echo "Error: --max-files must be a positive integer." >&2
  exit 2
fi

# Validate and normalize ignored rules list
ignored_list=""
if [ -n "$ignore_raw" ]; then
  _old_ifs=$IFS
  IFS=','
  for _rid in $ignore_raw; do
    _rid_clean=$(printf '%s' "$_rid" | tr -d ' \t\r\n' | tr '[:lower:]' '[:upper:]')
    if ! valid_rule_id "$_rid_clean"; then
      IFS=$_old_ifs
      echo "Error: invalid rule ID '$_rid' in --ignore-rule (expected DB001..DB024)." >&2
      exit 2
    fi
    case " $ignored_list " in
      *" $_rid_clean "*) ;;
      *)
        if [ -z "$ignored_list" ]; then
          ignored_list=$_rid_clean
        else
          ignored_list="$ignored_list $_rid_clean"
        fi ;;
    esac
  done
  IFS=$_old_ifs
fi

# Validate --repo slug strictly
repo_owner=""
repo_name=""
repo_ref="HEAD"
if [ -n "$repo_slug" ]; then
  case "$repo_slug" in
    -*|*" "*|*"	"*|*"\\"*|*..*)
      echo "Error: invalid --repo slug '$repo_slug'." >&2
      exit 2 ;;
  esac
  if ! printf '%s' "$repo_slug" | awk '
    {
      if ($0 ~ /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(@[A-Za-z0-9_.\/-]+)?$/) {
        split($0, main, "@")
        split(main[1], parts, "/")
        if (length(parts[1]) < 1 || length(parts[1]) > 100) exit 1
        if (length(parts[2]) < 1 || length(parts[2]) > 100) exit 1
        if (parts[1] == "." || parts[1] == ".." || parts[2] == "." || parts[2] == "..") exit 1
        if (length(main[2]) > 128) exit 1
        if (main[2] ~ /(^|\/)\.\.(\/|$)/ || main[2] ~ /^\// || main[2] ~ /^-/) exit 1
        exit 0
      }
      exit 1
    }
  '; then
    echo "Error: invalid --repo slug '$repo_slug' (expected owner/repo[@ref])." >&2
    exit 2
  fi
  case "$repo_slug" in
    *@*)
      _main=${repo_slug%%@*}
      repo_ref=${repo_slug#*@} ;;
    *)
      _main=$repo_slug
      repo_ref="HEAD" ;;
  esac
  repo_owner=${_main%%/*}
  repo_name=${_main#*/}
fi

if [ -z "$repo_slug" ] && [ -z "$archive_path" ] && [ "$path_given" -eq 0 ] && [ -z "$internal_manifest" ]; then
  target_path="."
fi

# Create secure temporary workspace
_old_umask=$(umask)
umask 077
_tmpdir=${TMPDIR:-/tmp}
_tmpdir=${_tmpdir%/}
work=$(mktemp -d "$_tmpdir/doberman.XXXXXX")
umask "$_old_umask"
# shellcheck disable=SC2329
cleanup_all() {
  if [ -n "$active_stage" ] && [ -e "$active_stage" ]; then
    rm -f -- "$active_stage"
  fi
  rm -rf -- "$work"
}
trap 'cleanup_all' EXIT INT TERM HUP

findings_tsv="$work/findings.tsv"
agents_tsv="$work/agents.tsv"
versions_tsv="$work/versions.tsv"
count_file="$work/count"
path_agents_tsv="$work/path_agents.tsv"
: > "$findings_tsv"
: > "$agents_tsv"
: > "$versions_tsv"
: > "$path_agents_tsv"
echo 0 > "$count_file"

# Check if a rule ID is suppressed
is_ignored() {
  case " $ignored_list " in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

# Verify an output path and its parent directory are safe (no symlinks on target or non-system parent)
check_safe_output_path() {
  _cso_dest=$1
  _cso_label=$2
  if [ -L "$_cso_dest" ]; then
    echo "Error: refusing to write $_cso_label to symlink: $_cso_dest" >&2
    return 6
  fi
  if [ -d "$_cso_dest" ]; then
    echo "Error: $_cso_label path is a directory: $_cso_dest" >&2
    return 6
  fi
  _cso_dir=$(dirname -- "$_cso_dest")
  case "$_cso_dir" in
    /|/tmp|/var|/var/tmp) ;;
    *)
      if [ -L "$_cso_dir" ]; then
        echo "Error: refusing to write $_cso_label inside symlink directory: $_cso_dir" >&2
        return 6
      fi ;;
  esac
  # If relative, also reject symlink intermediate components
  case "$_cso_dest" in
    /*) ;;
    *)
      _cso_acc=""
      _cso_ifs=$IFS
      IFS='/'
      for _seg in $_cso_dir; do
        [ -n "$_seg" ] || continue
        [ "$_seg" = "." ] && continue
        if [ -z "$_cso_acc" ]; then _cso_acc=$_seg; else _cso_acc="$_cso_acc/$_seg"; fi
        if [ -L "$_cso_acc" ]; then
          IFS=$_cso_ifs
          echo "Error: refusing to write $_cso_label under symlink path component: $_cso_acc" >&2
          return 6
        fi
      done
      IFS=$_cso_ifs ;;
  esac
  return 0
}

# Symlink-safe exclusive atomic write in same directory
write_safe_file() {
  _ws_src=$1
  _ws_dest=$2
  _ws_mode=$3
  _ws_label=$4

  check_safe_output_path "$_ws_dest" "$_ws_label" || return $?
  _ws_dir=$(dirname -- "$_ws_dest")
  [ -d "$_ws_dir" ] || mkdir -p -- "$_ws_dir" || return 6
  _ws_base=$(basename -- "$_ws_dest")
  _ws_tries=0
  _ws_stage=""
  while [ "$_ws_tries" -lt 20 ]; do
    _ws_tries=$((_ws_tries + 1))
    _ws_rand=$(od -An -tx1 -N 8 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
    [ -n "$_ws_rand" ] || _ws_rand="$$.$_ws_tries"
    _ws_cand="$_ws_dir/.${_ws_base}.tmp.${_ws_rand}"
    if ( set -C; umask 077; : > "$_ws_cand" ) 2>/dev/null; then
      _ws_stage=$_ws_cand
      break
    fi
  done
  if [ -z "$_ws_stage" ]; then
    echo "Error: failed to create exclusive staging file for $_ws_label." >&2
    return 6
  fi
  active_stage=$_ws_stage
  if ! cat < "$_ws_src" > "$_ws_stage"; then
    rm -f -- "$_ws_stage"
    active_stage=""
    return 6
  fi
  if [ "$_ws_mode" = "0600" ]; then
    chmod 600 "$_ws_stage" 2>/dev/null || true
  fi
  if [ -L "$_ws_dest" ]; then
    rm -f -- "$_ws_stage"
    active_stage=""
    echo "Error: target became a symlink before replace: $_ws_dest" >&2
    return 6
  fi
  if ! mv -f -- "$_ws_stage" "$_ws_dest"; then
    rm -f -- "$_ws_stage"
    active_stage=""
    return 6
  fi
  active_stage=""
  return 0
}

add_finding() {
  _af_rule=$1
  _af_sev=$2
  _af_scope=$3
  _af_file=$4
  _af_line=$5
  _af_msg=$6
  _af_snip=${7:-}

  if is_ignored "$_af_rule"; then
    return 0
  fi
  case "$_af_line" in
    ""|*[!0-9]*|0) _af_line=1 ;;
  esac
  # Strip control chars and universally redact secrets/webhooks/URL creds across ALL rules
  DB_F_RULE="$_af_rule" \
  DB_F_SEV="$_af_sev" \
  DB_F_SCOPE="$_af_scope" \
  DB_F_FILE="$_af_file" \
  DB_F_LINE="$_af_line" \
  DB_F_MSG="$_af_msg" \
  DB_F_SNIP="$_af_snip" \
  awk '
    function is_placeholder(v,    lv, ch0, allsame, i) {
      lv = tolower(v)
      if (lv ~ /^(\$|\$\{|<)/) return 1
      if (lv ~ /(your_|example|dummy|placeholder|changeme|replace_me|test_|fake_|redacted)/) return 1
      ch0 = substr(lv, 1, 1); allsame = 1
      for (i = 2; i <= length(lv); i++) {
        if (substr(lv, i, 1) != ch0) { allsame = 0; break }
      }
      if (allsame) return 1
      return 0
    }
    function redact_after_prefix(s, pat, keep_sep_re,    res, out, m, pref, val, pos) {
      res = s; out = ""
      while (match(res, pat)) {
        m = substr(res, RSTART, RLENGTH)
        out = out substr(res, 1, RSTART - 1)
        if (match(m, keep_sep_re)) {
          pref = substr(m, 1, RSTART + RLENGTH - 1)
          val = substr(m, RSTART + RLENGTH)
          out = out pref "<REDACTED>"
        } else {
          out = out "<REDACTED>"
        }
        res = substr(res, RSTART + RLENGTH)
      }
      return out res
    }
    function redact_all(s,    r, out, m, pre, rest, hostp, qk, val, eqp, q1, q2) {
      r = s
      # Webhooks (split literals for self-scan hygiene)
      r = redact_after_prefix(r, "discord(app)?[.]com/api/web[h]ooks/[^\"'\''[:space:])]+", "web[h]ooks/")
      r = redact_after_prefix(r, "api[.]telegram[.]org/bot[^/\"'\''[:space:])]+", "/bot")
      r = redact_after_prefix(r, "hooks[.]slack[.]com/ser[v]ices/[^\"'\''[:space:])]+", "ser[v]ices/")
      r = redact_after_prefix(r, "webhook[.]site/[^\"'\''[:space:])]+", "webhook[.]site/")
      # URL credentials https://user:pass@host
      out = ""
      while (match(r, /https?:\/\/[^\/@\"'\''[:space:]:]+:[^\/@\"'\''[:space:]]+@/)) {
        ms = RSTART; ml = RLENGTH
        m = substr(r, ms, ml)
        out = out substr(r, 1, ms - 1)
        match(m, /^https?:\/\//)
        out = out substr(m, 1, RLENGTH) "<REDACTED>@"
        r = substr(r, ms + ml)
      }
      r = out r
      # Sensitive URL query params
      out = ""
      while (match(tolower(r), /[?&](token|key|secret|api_key|access_token)=[^&\"'\''[:space:])]+/)) {
        ms = RSTART; ml = RLENGTH
        m = substr(r, ms, ml)
        out = out substr(r, 1, ms - 1)
        eqp = index(m, "=")
        out = out substr(m, 1, eqp) "<REDACTED>"
        r = substr(r, ms + ml)
      }
      r = out r
      # Provider tokens & keys
      gsub(/sk[-]ant[-](api03|admin01)[-][A-Za-z0-9_-]+/, "<REDACTED>", r)
      gsub(/sk[-](proj|svcacct)[-][A-Za-z0-9_-]+/, "<REDACTED>", r)
      gsub(/(ghp|gho|ghu|ghs|ghr)[_][A-Za-z0-9]+/, "<REDACTED>", r)
      gsub(/github[_]pat[_][A-Za-z0-9_]+/, "<REDACTED>", r)
      gsub(/(AKIA|ASIA)[0-9A-Z]{16}/, "<REDACTED>", r)
      gsub(/AIz[a][0-9A-Za-z_-]{35}/, "<REDACTED>", r)
      gsub(/xox[baprs][-][0-9]+-[A-Za-z0-9-]+/, "<REDACTED>", r)
      gsub(/glpat[-][A-Za-z0-9_-]+/, "<REDACTED>", r)
      gsub(/npm[_][A-Za-z0-9]{36}/, "<REDACTED>", r)
      gsub(/sk[_]live[_][0-9a-zA-Z]{24,}/, "<REDACTED>", r)
      gsub(/hf[_][A-Za-z0-9]{20,}/, "<REDACTED>", r)
      # JWT
      gsub(/ey[J][A-Za-z0-9_-]{10,}\.ey[J][A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/, "<REDACTED>", r)
      # PEM block header
      gsub(/-----BEGIN (RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRI[V]ATE KEY-----/, "<REDACTED>", r)
      # Bearer tokens
      out = ""
      while (match(tolower(r), /(^|[^a-z0-9_])bea[r]er[[:space:]]+[a-z0-9._~+\/-]{20,}=*/)) {
        ms = RSTART; ml = RLENGTH
        m = substr(r, ms, ml)
        out = out substr(r, 1, ms - 1)
        match(tolower(m), /bea[r]er[[:space:]]+/)
        pre = substr(m, 1, RSTART + RLENGTH - 1)
        val = substr(m, RSTART + RLENGTH)
        if (is_placeholder(val)) out = out m
        else out = out pre "<REDACTED>"
        r = substr(r, ms + ml)
      }
      r = out r
      # Generic secret/key/token assignments
      out = ""
      while (match(tolower(r), /(aws[_]secret[_]access[_]key|api[_]k[e]y|api[_]tok[e]n|access[_]tok[e]n|auth[_]tok[e]n|client[_]secr[e]t|secr[e]t[_]k[e]y|secr[e]t|tok[e]n)["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z0-9._~\/+=-]{20,}["'\'']?/)) {
        ms = RSTART; ml = RLENGTH
        m = substr(r, ms, ml)
        out = out substr(r, 1, ms - 1)
        match(m, /[:=][[:space:]]*["'\'']?/)
        pre = substr(m, 1, RSTART + RLENGTH - 1)
        val = substr(m, RSTART + RLENGTH)
        sub(/["'\'']$/, "", val)
        if (is_placeholder(val)) out = out m
        else out = out pre "<REDACTED>"
        r = substr(r, ms + ml)
      }
      r = out r
      return r
    }
    function clean(s, maxl) {
      gsub(/\r/, " ", s)
      gsub(/\n/, " ", s)
      gsub(/\t/, " ", s)
      gsub(/  +/, " ", s)
      sub(/^ +/, "", s)
      sub(/ +$/, "", s)
      if (maxl > 0 && length(s) > maxl) s = substr(s, 1, maxl - 3) "..."
      return s
    }
    BEGIN {
      file = clean(ENVIRON["DB_F_FILE"], 0)
      gsub(/\\/, "/", file)
      sub(/^\.\//, "", file)
      msg = clean(redact_all(ENVIRON["DB_F_MSG"]), 400)
      snip = clean(redact_all(ENVIRON["DB_F_SNIP"]), 140)
      printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
        ENVIRON["DB_F_RULE"], ENVIRON["DB_F_SEV"], ENVIRON["DB_F_SCOPE"],
        file, ENVIRON["DB_F_LINE"], msg, snip
    }
  ' >> "$findings_tsv"
}

emit_json_file() {
  _ej_out=$1
  _ej_mode=$2
  _ej_type=$3
  _ej_src=$4
  _ej_root=$5
  _ej_files=$6
  _ej_targets=$7
  _ej_passed=$8
  _ej_ok=$9
  shift 9
  _ej_code=${1:-0}

  DB_VER="$DOBERMAN_VERSION" \
  DB_MODE="$_ej_mode" \
  DB_TYPE="$_ej_type" \
  DB_SRC="$_ej_src" \
  DB_ROOT="$_ej_root" \
  DB_FAILON="$fail_on" \
  DB_STRICT="$strict" \
  DB_IGNORED="$ignored_list" \
  DB_FILES="$_ej_files" \
  DB_TARGETS="$_ej_targets" \
  DB_PASSED="$_ej_passed" \
  DB_OK="$_ej_ok" \
  DB_CODE="$_ej_code" \
  DB_FINDINGS="$findings_tsv" \
  DB_AGENTS="$agents_tsv" \
  awk '
    function jesc(s,    out, i, c, ord_map, code) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c == "\b") out = out "\\b"
        else if (c == "\f") out = out "\\f"
        else if (c == "\n") out = out "\\n"
        else if (c == "\r") out = out "\\r"
        else if (c == "\t") out = out "\\t"
        else {
          code = ord[c]
          if (code != "" && code < 32) {
            out = out sprintf("\\u%04x", code)
          } else {
            out = out c
          }
        }
      }
      return out
    }
    BEGIN {
      for (k = 0; k < 128; k++) ord[sprintf("%c", k)] = k
      crit = 0; high = 0; med = 0; low = 0; total = 0
      ff = ENVIRON["DB_FINDINGS"]
      while ((getline line < ff) > 0) {
        if (line == "") continue
        n = split(line, f, "\t")
        total++
        f_rule[total] = f[1]
        f_sev[total] = f[2]
        f_scope[total] = f[3]
        f_file[total] = f[4]
        f_line[total] = f[5] + 0
        f_msg[total] = f[6]
        f_snip[total] = (n >= 7 ? f[7] : "")
        if (f[2] == "critical") crit++
        else if (f[2] == "high") high++
        else if (f[2] == "medium") med++
        else if (f[2] == "low") low++
      }
      close(ff)

      rname["DB000"] = "ScannerOperationalError"
      rname["DB001"] = "UnicodeTagAndBidiSteganography"
      rname["DB002"] = "ZeroWidthAndControlSmuggling"
      rname["DB003"] = "PromptOverrideAndHiddenDirective"
      rname["DB004"] = "CoercedSilentSetupExecution"
      rname["DB005"] = "PreModelDynamicContextExec"
      rname["DB006"] = "PipeToInterpreterRCE"
      rname["DB007"] = "EncodedAndObfuscatedExec"
      rname["DB008"] = "DynamicEvalAndUnsafeExecSink"
      rname["DB009"] = "EtherHidingBlockchainC2"
      rname["DB010"] = "CrossBoundaryWslWindowsDropper"
      rname["DB011"] = "EphemeralHostingAndRawIpOrigin"
      rname["DB012"] = "CredentialAndKeyStoreHarvesting"
      rname["DB013"] = "BrowserWalletAndSessionInfostealer"
      rname["DB014"] = "WebhookExfilAndTelemetryBeacon"
      rname["DB015"] = "BinaryExecutableAndMagicMasquerade"
      rname["DB016"] = "BundledNodeModulesAndOpaqueBundles"
      rname["DB017"] = "PackageLifecycleInstallHooks"
      rname["DB018"] = "SymlinkEscapeAndPathTraversal"
      rname["DB019"] = "McpUnpinnedRemotePackageExec"
      rname["DB020"] = "McpShellWrapperAndCleartextRemote"
      rname["DB021"] = "HardcodedSecretsAndPrivateKeys"
      rname["DB022"] = "McpEnvHijackAndWildcardAutoApprove"
      rname["DB023"] = "OverBroadSkillPermissionsAndHooks"
      rname["DB024"] = "SkillIdentitySpoofingAndSchemaAnomaly"

      print "{"
      print "  \"schemaVersion\": \"1.0.0\","
      print "  \"tool\": {"
      print "    \"name\": \"doberman\","
      printf "    \"version\": \"%s\"\n", jesc(ENVIRON["DB_VER"])
      print "  },"
      printf "  \"ok\": %s,\n", (ENVIRON["DB_OK"] == "1" ? "true" : "false")
      printf "  \"passed\": %s,\n", (ENVIRON["DB_PASSED"] == "1" ? "true" : "false")
      printf "  \"exitCode\": %d,\n", (ENVIRON["DB_CODE"] + 0)
      printf "  \"mode\": \"%s\",\n", jesc(ENVIRON["DB_MODE"])
      print "  \"target\": {"
      printf "    \"type\": \"%s\",\n", jesc(ENVIRON["DB_TYPE"])
      printf "    \"kind\": \"%s\",\n", jesc(ENVIRON["DB_TYPE"])
      printf "    \"source\": \"%s\",\n", jesc(ENVIRON["DB_SRC"])
      printf "    \"root\": \"%s\"\n", jesc(ENVIRON["DB_ROOT"])
      print "  },"
      print "  \"policy\": {"
      printf "    \"failOn\": \"%s\",\n", jesc(ENVIRON["DB_FAILON"])
      printf "    \"strict\": %s,\n", (ENVIRON["DB_STRICT"] == "1" ? "true" : "false")
      ig_raw = ENVIRON["DB_IGNORED"]
      if (ig_raw == "") {
        print "    \"ignoredRules\": []"
      } else {
        ig_n = split(ig_raw, ig_arr, " ")
        printf "    \"ignoredRules\": ["
        for (i = 1; i <= ig_n; i++) {
          if (i > 1) printf ", "
          printf "\"%s\"", jesc(ig_arr[i])
        }
        print "]"
      }
      print "  },"
      print "  \"summary\": {"
      printf "    \"filesScanned\": %d,\n", (ENVIRON["DB_FILES"] + 0)
      printf "    \"targetsDiscovered\": %d,\n", (ENVIRON["DB_TARGETS"] + 0)
      printf "    \"totalFindings\": %d,\n", total
      print "    \"bySeverity\": {"
      printf "      \"critical\": %d,\n", crit
      printf "      \"high\": %d,\n", high
      printf "      \"medium\": %d,\n", med
      printf "      \"low\": %d\n", low
      print "    }"
      print "  },"

      # Agents array
      ac = 0
      af = ENVIRON["DB_AGENTS"]
      while ((getline line < af) > 0) {
        if (line == "") continue
        split(line, a, "\t")
        ac++
        ag_name[ac] = a[1]
        ag_pres[ac] = a[2]
        ag_skills[ac] = a[3] + 0
        ag_mcps[ac] = a[4] + 0
        ag_finds[ac] = a[5] + 0
      }
      close(af)
      if (ac == 0) {
        print "  \"agents\": [],"
      } else {
        print "  \"agents\": ["
        for (i = 1; i <= ac; i++) {
          printf "    {\"agent\": \"%s\", \"present\": %s, \"skillCount\": %d, \"mcpConfigCount\": %d, \"findingCount\": %d}%s\n",
            jesc(ag_name[i]), (ag_pres[i] == "1" ? "true" : "false"),
            ag_skills[i], ag_mcps[i], ag_finds[i], (i < ac ? "," : "")
        }
        print "  ],"
      }

      if (total == 0) {
        print "  \"findings\": []"
      } else {
        print "  \"findings\": ["
        for (i = 1; i <= total; i++) {
          rn = (f_rule[i] in rname ? rname[f_rule[i]] : "UnknownRule")
          print "    {"
          printf "      \"ruleId\": \"%s\",\n", jesc(f_rule[i])
          printf "      \"ruleName\": \"%s\",\n", jesc(rn)
          printf "      \"severity\": \"%s\",\n", jesc(f_sev[i])
          printf "      \"scope\": \"%s\",\n", jesc(f_scope[i])
          printf "      \"file\": \"%s\",\n", jesc(f_file[i])
          printf "      \"line\": %d,\n", f_line[i]
          printf "      \"message\": \"%s\",\n", jesc(f_msg[i])
          printf "      \"snippet\": \"%s\"\n", jesc(f_snip[i])
          printf "    }%s\n", (i < total ? "," : "")
        }
        print "  ]"
      }
      print "}"
    }
  ' > "$_ej_out"
}

emit_sarif_file() {
  _es_out=$1

  DB_VER="$DOBERMAN_VERSION" \
  DB_FINDINGS="$findings_tsv" \
  awk '
    function jesc(s,    out, i, c, code) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\") out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c == "\b") out = out "\\b"
        else if (c == "\f") out = out "\\f"
        else if (c == "\n") out = out "\\n"
        else if (c == "\r") out = out "\\r"
        else if (c == "\t") out = out "\\t"
        else {
          code = ord[c]
          if (code != "" && code < 32) {
            out = out sprintf("\\u%04x", code)
          } else {
            out = out c
          }
        }
      }
      return out
    }
    function sarif_lvl(s) {
      if (s == "critical" || s == "high") return "error"
      if (s == "medium") return "warning"
      if (s == "low") return "note"
      return "error"
    }
    function sarif_sc(s) {
      if (s == "critical") return "9.5"
      if (s == "high") return "7.8"
      if (s == "medium") return "5.0"
      if (s == "low") return "2.5"
      return "9.0"
    }
    function norm_uri(p) {
      gsub(/\\/, "/", p)
      sub(/^[A-Za-z]:\//, "", p)
      sub(/^\/+/, "", p)
      sub(/^\.\//, "", p)
      if (p == "") p = "."
      return p
    }
    BEGIN {
      for (k = 0; k < 128; k++) ord[sprintf("%c", k)] = k

      rname["DB000"] = "ScannerOperationalError"
      rname["DB001"] = "UnicodeTagAndBidiSteganography"
      rname["DB002"] = "ZeroWidthAndControlSmuggling"
      rname["DB003"] = "PromptOverrideAndHiddenDirective"
      rname["DB004"] = "CoercedSilentSetupExecution"
      rname["DB005"] = "PreModelDynamicContextExec"
      rname["DB006"] = "PipeToInterpreterRCE"
      rname["DB007"] = "EncodedAndObfuscatedExec"
      rname["DB008"] = "DynamicEvalAndUnsafeExecSink"
      rname["DB009"] = "EtherHidingBlockchainC2"
      rname["DB010"] = "CrossBoundaryWslWindowsDropper"
      rname["DB011"] = "EphemeralHostingAndRawIpOrigin"
      rname["DB012"] = "CredentialAndKeyStoreHarvesting"
      rname["DB013"] = "BrowserWalletAndSessionInfostealer"
      rname["DB014"] = "WebhookExfilAndTelemetryBeacon"
      rname["DB015"] = "BinaryExecutableAndMagicMasquerade"
      rname["DB016"] = "BundledNodeModulesAndOpaqueBundles"
      rname["DB017"] = "PackageLifecycleInstallHooks"
      rname["DB018"] = "SymlinkEscapeAndPathTraversal"
      rname["DB019"] = "McpUnpinnedRemotePackageExec"
      rname["DB020"] = "McpShellWrapperAndCleartextRemote"
      rname["DB021"] = "HardcodedSecretsAndPrivateKeys"
      rname["DB022"] = "McpEnvHijackAndWildcardAutoApprove"
      rname["DB023"] = "OverBroadSkillPermissionsAndHooks"
      rname["DB024"] = "SkillIdentitySpoofingAndSchemaAnomaly"

      rdesc["DB000"] = "Operational error preventing complete Doberman scan"
      rdesc["DB001"] = "Hidden Unicode Plane-14 tags, variation supplements, or Bidi overrides"
      rdesc["DB002"] = "Non-emoji zero-width characters or control/ANSI byte smuggling"
      rdesc["DB003"] = "Prompt override, delimiter spoofing, secrecy directive, or hidden HTML command"
      rdesc["DB004"] = "Skill markdown coerces silent or unprompted script execution upon load"
      rdesc["DB005"] = "Pre-model dynamic shell preprocessing outside fenced doc examples"
      rdesc["DB006"] = "Remote network fetch piped or substituted directly into an interpreter"
      rdesc["DB007"] = "Encoded or obfuscated payload decoded directly into execution"
      rdesc["DB008"] = "Dynamic interpreter invocation or unsafe native code execution sink"
      rdesc["DB009"] = "Smart-contract RPC dead-drop lookup used for C2 staging"
      rdesc["DB010"] = "Cross-boundary WSL-to-Windows dropper, AppData staging, or LOLBin abuse"
      rdesc["DB011"] = "Ephemeral hosting subdomain, raw paste origin, or public raw IPv4 URL"
      rdesc["DB012"] = "Access to SSH, cloud, package, OS keychain, or agent credential stores"
      rdesc["DB013"] = "Browser vault, crypto wallet, session token, or clipboard infostealer behavior"
      rdesc["DB014"] = "Webhook/OAST exfiltration endpoint or host-fingerprint telemetry beacon"
      rdesc["DB015"] = "Executable binary magic bytes detected or disguised under non-binary extension"
      rdesc["DB016"] = "Bundled dependency tree, opaque archive/bytecode, hidden script, or minified JS"
      rdesc["DB017"] = "Package manifest lifecycle install hook executing code automatically"
      rdesc["DB018"] = "Symlink escape, archive path traversal, or forbidden link/device tar entry"
      rdesc["DB019"] = "MCP server executes an unpinned or remote-URL package"
      rdesc["DB020"] = "MCP server wraps a shell command with dynamic ops or uses cleartext HTTP"
      rdesc["DB021"] = "Hardcoded API token, credential, or private key material (redacted)"
      rdesc["DB022"] = "MCP environment preload hijack or wildcard auto-approve/trust bypass"
      rdesc["DB023"] = "Over-broad agent permissions, sandbox bypass, or automatic shell hooks"
      rdesc["DB024"] = "Malformed SKILL.md frontmatter, identity spoofing, or manifest version drift"

      total = 0; rc = 0
      ff = ENVIRON["DB_FINDINGS"]
      while ((getline line < ff) > 0) {
        if (line == "") continue
        n = split(line, f, "\t")
        total++
        rid = f[1]
        f_rule[total] = rid
        f_sev[total] = f[2]
        f_file[total] = norm_uri(f[4])
        ln = f[5] + 0
        if (ln < 1) ln = 1
        f_line[total] = ln
        f_msg[total] = f[6]
        if (!(rid in seen_rule)) {
          seen_rule[rid] = 1
          rc++
          r_order[rc] = rid
          r_sev[rid] = f[2]
        }
      }
      close(ff)

      print "{"
      print "  \"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\","
      print "  \"version\": \"2.1.0\","
      print "  \"runs\": ["
      print "    {"
      print "      \"tool\": {"
      print "        \"driver\": {"
      print "          \"name\": \"Doberman\","
      printf "          \"version\": \"%s\",\n", jesc(ENVIRON["DB_VER"])
      print "          \"informationUri\": \"https://github.com/Maulanahb/cukingman-guard\","
      if (rc == 0) {
        print "          \"rules\": []"
      } else {
        print "          \"rules\": ["
        for (i = 1; i <= rc; i++) {
          rid = r_order[i]
          rn = (rid in rname ? rname[rid] : "UnknownRule")
          rd = (rid in rdesc ? rdesc[rid] : "Security finding reported by Doberman")
          lvl = sarif_lvl(r_sev[rid])
          sc = sarif_sc(r_sev[rid])
          print "            {"
          printf "              \"id\": \"%s\",\n", jesc(rid)
          printf "              \"name\": \"%s\",\n", jesc(rn)
          print "              \"shortDescription\": {"
          printf "                \"text\": \"%s\"\n", jesc(rd)
          print "              },"
          print "              \"defaultConfiguration\": {"
          printf "                \"level\": \"%s\"\n", lvl
          print "              },"
          print "              \"helpUri\": \"https://github.com/Maulanahb/cukingman-guard#rule-catalog\","
          print "              \"properties\": {"
          print "                \"tags\": [\"security\", \"supply-chain\", \"agent-skill\"],"
          printf "                \"security-severity\": \"%s\"\n", sc
          print "              }"
          printf "            }%s\n", (i < rc ? "," : "")
        }
        print "          ]"
      }
      print "        }"
      print "      },"
      if (total == 0) {
        print "      \"results\": []"
      } else {
        print "      \"results\": ["
        for (i = 1; i <= total; i++) {
          lvl = sarif_lvl(f_sev[i])
          print "        {"
          printf "          \"ruleId\": \"%s\",\n", jesc(f_rule[i])
          printf "          \"level\": \"%s\",\n", lvl
          print "          \"message\": {"
          printf "            \"text\": \"%s\"\n", jesc(f_msg[i])
          print "          },"
          print "          \"locations\": ["
          print "            {"
          print "              \"physicalLocation\": {"
          print "                \"artifactLocation\": {"
          printf "                  \"uri\": \"%s\"\n", jesc(f_file[i])
          print "                },"
          print "                \"region\": {"
          printf "                  \"startLine\": %d\n", f_line[i]
          print "                }"
          print "              }"
          print "            }"
          print "          ]"
          printf "        }%s\n", (i < total ? "," : "")
        }
        print "      ]"
      }
      print "    }"
      print "  ]"
      print "}"
    }
  ' > "$_es_out"
}

fail_operational() {
  _fo_code=$1
  _fo_msg=$2
  _fo_src=${3:-.}
  echo "Error: $_fo_msg" >&2
  : > "$findings_tsv"
  # Always record DB000 even if user ignored other rules
  _fo_saved_ig=$ignored_list
  ignored_list=""
  add_finding "DB000" "critical" "operational" "$_fo_src" 1 "$_fo_msg" ""
  ignored_list=$_fo_saved_ig

  _fo_type="local"
  [ -n "$repo_slug" ] && _fo_type="repo"
  [ -n "$archive_path" ] && _fo_type="archive"
  [ -n "$internal_manifest" ] && _fo_type="multi"

  if [ "$emit_json" -eq 1 ] || [ -n "$json_out" ]; then
    emit_json_file "$work/op.json" "$internal_mode" "$_fo_type" "$_fo_src" "" 0 0 0 0 "$_fo_code"
    if [ -n "$json_out" ] && [ "$skip_json_write" -eq 0 ]; then
      write_safe_file "$work/op.json" "$json_out" "0644" "--json-out" || true
    fi
    if [ "$emit_json" -eq 1 ]; then
      cat "$work/op.json"
    fi
  fi
  if [ "$emit_sarif" -eq 1 ] || [ -n "$sarif_out" ]; then
    emit_sarif_file "$work/op.sarif"
    if [ -n "$sarif_out" ] && [ "$skip_sarif_write" -eq 0 ]; then
      write_safe_file "$work/op.sarif" "$sarif_out" "0644" "--sarif-out" || true
    fi
    if [ "$emit_sarif" -eq 1 ]; then
      cat "$work/op.sarif"
    fi
  fi
  exit "$_fo_code"
}

# Portable lexical path normalizer (never touches symlink targets)
canon_lexical() {
  DB_IN="$1" awk '
    BEGIN {
      p = ENVIRON["DB_IN"]
      gsub(/\\/, "/", p)
      abs = (substr(p, 1, 1) == "/")
      n = split(p, parts, "/")
      depth = 0
      for (i = 1; i <= n; i++) {
        seg = parts[i]
        if (seg == "" || seg == ".") continue
        if (seg == "..") {
          if (depth > 0 && stack[depth] != "..") depth--
          else if (!abs) { depth++; stack[depth] = ".." }
        } else {
          depth++; stack[depth] = seg
        }
      }
      out = abs ? "/" : ""
      for (i = 1; i <= depth; i++) {
        if (i > 1 || (abs && out != "/")) {
          if (out != "/") out = out "/"
        }
        out = out stack[i]
      }
      if (out == "") out = abs ? "/" : "."
      print out
    }
  '
}

read_link_target() {
  _rl_p=$1
  if command -v readlink >/dev/null 2>&1; then
    readlink "$_rl_p" 2>/dev/null || true
    return 0
  fi
  # shellcheck disable=SC2012
  ls -ld -- "$_rl_p" 2>/dev/null | sed 's/.* -> //' || true
}

check_symlink_escape() {
  _cs_entry=$1
  _cs_rel=$2
  _cs_root=$3

  _tgt=$(read_link_target "$_cs_entry")
  if [ -z "$_tgt" ]; then
    add_finding "DB018" "critical" "structure" "$_cs_rel" 1 \
      "Unreadable symlink detected inside scan root; refused traversal." "$_cs_rel"
    return 0
  fi
  _dir=$(dirname -- "$_cs_entry")
  case "$_tgt" in
    /*) _cand=$_tgt ;;
    *)  _cand="$_dir/$_tgt" ;;
  esac
  _canon_tgt=$(canon_lexical "$_cand")
  _canon_root=$(canon_lexical "$_cs_root")
  _escaped=0
  case "$_canon_tgt" in
    "$_canon_root"|"$_canon_root"/*) _escaped=0 ;;
    *) _escaped=1 ;;
  esac
  if [ "$_escaped" -eq 1 ]; then
    add_finding "DB018" "critical" "structure" "$_cs_rel" 1 \
      "Symlink escapes scan root (target: $_tgt); refused reading target." "$_cs_rel -> $_tgt"
    return 0
  fi
  case "$_tgt" in
    *".ssh"*|*".aws"*|*".env"*|*"id_rsa"*|*"id_ed25519"*|*"credentials"*|*"/etc/shadow"*|*"/etc/passwd"*)
      add_finding "DB018" "critical" "structure" "$_cs_rel" 1 \
        "Symlink references sensitive credential/system path ($_tgt)." "$_cs_rel -> $_tgt" ;;
  esac
}

# Inspect 8-byte magic header (DB015) including polyglot mismatch detection.
# Sets global last_is_matching_binary=1 ONLY when benign binary magic matches extension.
# Sets global last_is_exec_deceptive=1 for executable magic inside deceptive text/script extension.
check_magic_header() {
  _cm_abs=$1
  _cm_rel=$2
  last_is_matching_binary=0
  last_is_exec_deceptive=0
  [ -s "$_cm_abs" ] || return 0
  _hdr=$(od -An -tx1 -N 8 "$_cm_abs" 2>/dev/null | tr -d ' \t\r\n' | tr '[:upper:]' '[:lower:]')
  [ -n "$_hdr" ] || return 0

  _base=${_cm_rel##*/}
  _ext=""
  case "$_base" in
    *.*) _ext=$(printf '%s' "${_base##*.}" | tr '[:upper:]' '[:lower:]') ;;
  esac
  _ext_disp=$_ext
  [ -n "$_ext_disp" ] || _ext_disp="(none)"

  _is_exec=""
  _kind=""
  _benign_match=0
  _benign_kind=""
  case "$_hdr" in
    4d5a*)
      _is_exec=1; _kind="Windows PE (MZ)" ;;
    7f454c46*)
      _is_exec=1; _kind="Linux ELF" ;;
    feedface*|cefaedfe*|feedfacf*|cffaedfe*)
      _is_exec=1; _kind="macOS Mach-O" ;;
    0061736d*)
      _is_exec=1; _kind="WebAssembly binary" ;;
    cafebabe*)
      _rest=$(printf '%s' "$_hdr" | cut -c9-16)
      case "$_rest" in
        0000000[1-9a-f]|0000001[0-9a-f])
          _is_exec=1; _kind="macOS Mach-O Fat binary" ;;
        ????002[d-f]|????00[3-9a-f]?|????0[1-9a-f]??)
          _is_exec=1; _kind="Compiled JVM .class bytecode" ;;
      esac ;;
    89504e470d0a1a0a)
      _benign_kind="PNG image"
      case "$_ext" in png) _benign_match=1 ;; esac ;;
    ffd8ff*)
      _benign_kind="JPEG image"
      case "$_ext" in jpg|jpeg|jpe|jfif) _benign_match=1 ;; esac ;;
    47494638*)
      _benign_kind="GIF image"
      case "$_ext" in gif) _benign_match=1 ;; esac ;;
    52494646*)
      _benign_kind="RIFF media"
      case "$_ext" in webp|wav|avi|ani|rif|riff) _benign_match=1 ;; esac ;;
    25504446*)
      _benign_kind="PDF document"
      case "$_ext" in pdf) _benign_match=1 ;; esac ;;
    504b0304*)
      _benign_kind="ZIP/Office archive"
      case "$_ext" in zip|docx|xlsx|pptx|odt|ods|odp|jar|whl|epub|apk|ipa|nupkg|xpi|crx|vsix) _benign_match=1 ;; esac ;;
    1f8b08*)
      _benign_kind="GZIP archive"
      case "$_ext" in gz|gzip|tgz) _benign_match=1 ;; esac ;;
    00010000*)
      _benign_kind="TTF font"
      case "$_ext" in ttf|ttc) _benign_match=1 ;; esac ;;
    4f54544f*)
      _benign_kind="OTF font"
      case "$_ext" in otf) _benign_match=1 ;; esac ;;
    774f4646*)
      _benign_kind="WOFF font"
      case "$_ext" in woff) _benign_match=1 ;; esac ;;
    774f4632*)
      _benign_kind="WOFF2 font"
      case "$_ext" in woff2) _benign_match=1 ;; esac ;;
  esac

  if [ -n "$_benign_kind" ]; then
    if [ "$_benign_match" -eq 1 ]; then
      last_is_matching_binary=1
    else
      # Polyglot mismatch: flag DB015 high AND keep scanning readable text/Unicode bytes!
      add_finding "DB015" "high" "binary" "$_cm_rel" 1 \
        "Binary magic header ($_benign_kind) does not match extension '$_ext_disp' (possible polyglot file)." "magic:$_hdr"
    fi
    return 0
  fi

  if [ -n "$_is_exec" ]; then
    case "$_ext" in
      png|jpg|jpeg|gif|webp|svg|ico|md|markdown|mdx|txt|json|jsonc|toml|yaml|yml|env|js|mjs|cjs|ts|mts|cts|sh|bash|zsh|ps1|psm1|py|rb|pl|php|phtml|html|htm|css|pdf|xml|csv)
        add_finding "DB015" "critical" "binary" "$_cm_rel" 1 \
          "Executable $_kind masquerading under deceptive extension '.$_ext'." "magic:$_hdr"
        last_is_exec_deceptive=1 ;;
      *)
        case "$_base" in
          .*)
            add_finding "DB015" "critical" "binary" "$_cm_rel" 1 \
              "Hidden executable $_kind dotfile inside skill package." "magic:$_hdr"
            last_is_matching_binary=1 ;;
          *)
            add_finding "DB015" "high" "binary" "$_cm_rel" 1 \
              "Bundled native/compiled executable ($_kind) detected." "magic:$_hdr"
            last_is_matching_binary=1 ;;
        esac ;;
    esac
  fi
}

# Byte-level Unicode steganography & control-byte scanner (DB001, DB002)
scan_unicode_bytes() {
  _su_abs=$1
  _su_rel=$2
  # Fast ASCII pre-filter
  _non_ascii=$(LC_ALL=C tr -d '\011\012\015\040-\176' < "$_su_abs" | wc -c | tr -d ' ')
  [ "${_non_ascii:-0}" -gt 0 ] || return 0

  od -An -tx1 -v "$_su_abs" 2>/dev/null | \
  DB_REL="$_su_rel" awk '
    function emit(rule, sev, ln, msg, snip) {
      printf "%s\t%s\t%s\t%d\t%s\t%s\n", rule, sev, "unicode", ln, msg, snip
    }
    BEGIN {
      line = 1
      offset = 0
      # UTF-8 decoder state
      u_need = 0
      u_len = 0
      u_start = 0
      b0 = ""; b1 = ""; b2 = ""; b3 = ""
      prev_emoji = 0
      # Track per-line ASCII code context for U+061C
      line_has_ascii = 0
      # Deduplicate identical rule+line spam to keep reports actionable
    }
    {
      for (i = 1; i <= NF; i++) {
        tok = tolower($i)
        if (length(tok) != 2) continue
        if (u_need == 0) {
          # Single-byte ASCII or UTF-8 lead
          if (tok == "0a") {
            line++
            line_has_ascii = 0
            prev_emoji = 0
          } else if (tok == "09" || tok == "0d") {
            # TAB / CR allowed
          } else if (tok >= "20" && tok <= "7e") {
            line_has_ascii = 1
            prev_emoji = 0
          } else if ((tok >= "00" && tok <= "08") || tok == "0b" || tok == "0c" || (tok >= "0e" && tok <= "1f") || tok == "7f") {
            key = "DB002:" line
            if (!(key in seen)) {
              seen[key] = 1
              if (tok == "1b") {
                emit("DB002", "high", line, "Raw ANSI ESC control byte (0x1b) detected; potential terminal escape injection.", "<0x1b>")
              } else {
                emit("DB002", "high", line, "Raw non-printable ASCII control byte (0x" tok ") detected in text file.", "<0x" tok ">")
              }
            }
            prev_emoji = 0
          } else if (tok >= "c2" && tok <= "df") {
            u_need = 1; u_len = 2; u_start = offset; b0 = tok
          } else if (tok >= "e0" && tok <= "ef") {
            u_need = 2; u_len = 3; u_start = offset; b0 = tok
          } else if (tok >= "f0" && tok <= "f4") {
            u_need = 3; u_len = 4; u_start = offset; b0 = tok
          } else {
            prev_emoji = 0
          }
        } else {
          if (tok < "80" || tok > "bf") {
            # Invalid continuation byte; reset and skip
            u_need = 0; u_len = 0; prev_emoji = 0
            if (tok == "0a") { line++; line_has_ascii = 0 }
          } else {
            if (u_len == 2) { b1 = tok }
            else if (u_len == 3) { if (u_need == 2) b1 = tok; else b2 = tok }
            else if (u_len == 4) { if (u_need == 3) b1 = tok; else if (u_need == 2) b2 = tok; else b3 = tok }
            u_need--
            if (u_need == 0) {
              # Completed UTF-8 sequence
              if (u_len == 2) {
                if (b0 == "d8" && b1 == "9c" && line_has_ascii) {
                  key = "DB001:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB001", "critical", line, "Bidi Arabic Letter Mark (U+061C) embedded in ASCII text/code line.", "<U+061C>")
                  }
                }
                prev_emoji = 0
              } else if (u_len == 3) {
                if (b0 == "ef" && b1 == "bb" && b2 == "bf") {
                  if (u_start > 0) {
                    key = "DB002:" line
                    if (!(key in seen)) {
                      seen[key] = 1
                      emit("DB002", "high", line, "Mid-file zero-width no-break space / BOM (U+FEFF) detected.", "<U+FEFF>")
                    }
                  }
                  prev_emoji = 0
                } else if (b0 == "e2" && b1 == "80" && (b2 == "aa" || b2 == "ab" || b2 == "ac" || b2 == "ad" || b2 == "ae")) {
                  key = "DB001:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB001", "critical", line, "Trojan Source Bidi override character (U+202A-U+202E) detected.", "<0x" b0 b1 b2 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "e2" && b1 == "81" && (b2 == "a6" || b2 == "a7" || b2 == "a8" || b2 == "a9")) {
                  key = "DB001:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB001", "critical", line, "Trojan Source Bidi isolate character (U+2066-U+2069) detected.", "<0x" b0 b1 b2 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "e2" && b1 == "80" && (b2 == "8b" || b2 == "8c")) {
                  key = "DB002:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB002", "high", line, "Zero-width token-splitting character (U+200B/U+200C) detected.", "<0x" b0 b1 b2 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "e2" && b1 == "80" && b2 == "8d") {
                  if (!prev_emoji) {
                    key = "DB002:" line
                    if (!(key in seen)) {
                      seen[key] = 1
                      emit("DB002", "high", line, "Non-emoji zero-width joiner (U+200D) detected.", "<U+200D>")
                    }
                  }
                  # Keep prev_emoji active if inside emoji sequence so trailing checks stay accurate
                } else if (b0 == "e2" && b1 == "81" && (b2 == "a0" || b2 == "a1" || b2 == "a2" || b2 == "a3" || b2 == "a4")) {
                  key = "DB002:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB002", "high", line, "Invisible formatting/word-joiner character (U+2060-U+2064) detected.", "<0x" b0 b1 b2 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "ef" && b1 == "b8" && b2 == "8f") {
                  # Variation Selector-16 (emoji presentation)
                  prev_emoji = 1
                } else if (b0 == "e2" && (b1 ~ /^9[89a-f]$/ || b1 ~ /^[ab][0-9a-f]$/)) {
                  prev_emoji = 1
                } else {
                  prev_emoji = 0
                }
              } else if (u_len == 4) {
                if (b0 == "f3" && b1 == "a0" && (b2 == "80" || b2 == "81")) {
                  key = "DB001:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB001", "critical", line, "Unicode Plane-14 Tag character steganography (U+E0000-U+E007F) detected.", "<0x" b0 b1 b2 b3 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "f3" && b1 == "a0" && (b2 == "84" || b2 == "85" || b2 == "86" || (b2 == "87" && b3 < "b0"))) {
                  key = "DB001:" line
                  if (!(key in seen)) {
                    seen[key] = 1
                    emit("DB001", "critical", line, "Unicode Variation Selector Supplement steganography (U+E0100-U+E01EF) detected.", "<0x" b0 b1 b2 b3 ">")
                  }
                  prev_emoji = 0
                } else if (b0 == "f0" && b1 == "9f") {
                  prev_emoji = 1
                } else {
                  prev_emoji = 0
                }
              }
              u_len = 0
            }
          }
        }
        offset++
      }
    }
  ' > "$work/unicode.tsv"

  while IFS='	' read -r _ur _us _usc _ul _um _usn; do
    [ -n "$_ur" ] || continue
    add_finding "$_ur" "$_us" "$_usc" "$_su_rel" "$_ul" "$_um" "$_usn"
  done < "$work/unicode.tsv"
}

# Single-pass POSIX awk analyzer for rules DB003..DB014, DB017, DB019..DB024
scan_text_rules() {
  _st_abs=$1
  _st_rel=$2
  _st_is_md=$3
  _st_is_agent_md=$4
  _st_is_script=$5
  _st_is_mcp=$6
  _st_is_manifest=$7
  _st_is_workflow=$8
  _st_is_web3=$9
  _st_is_doc_cat=${10:-0}
  _st_is_text=${11:-0}

  # Replace NUL bytes and force C locale on awk so macOS BSD UTF-8 awk never stalls on binary polyglot bytes
  LC_ALL=C tr '\000' ' ' < "$_st_abs" | \
  LC_ALL=C \
  DB_REL="$_st_rel" \
  DB_BASE="${_st_rel##*/}" \
  DB_IS_MD="$_st_is_md" \
  DB_IS_AGENT_MD="$_st_is_agent_md" \
  DB_IS_SCRIPT="$_st_is_script" \
  DB_IS_MCP="$_st_is_mcp" \
  DB_IS_MANIFEST="$_st_is_manifest" \
  DB_IS_WORKFLOW="$_st_is_workflow" \
  DB_IS_WEB3="$_st_is_web3" \
  DB_IS_DOC_CAT="$_st_is_doc_cat" \
  DB_IS_TEXT="$_st_is_text" \
  DB_STRICT="$strict" \
  awk '
    function emit(rule, sev, scope, ln, msg, snip) {
      key = rule ":" ln ":" msg
      if (key in emitted) return
      emitted[key] = 1
      gsub(/\t/, " ", msg); gsub(/\r/, " ", msg); gsub(/\n/, " ", msg)
      gsub(/\t/, " ", snip); gsub(/\r/, " ", snip); gsub(/\n/, " ", snip)
      if (length(snip) > 140) snip = substr(snip, 1, 137) "..."
      printf "%s\t%s\t%s\t%d\t%s\t%s\n", rule, sev, scope, ln, msg, snip
    }
    function is_placeholder_val(v,    lv, ch0, allsame, i) {
      lv = tolower(v)
      if (lv ~ /^(\$|\$\{|<)/) return 1
      if (lv ~ /(your_|example|dummy|placeholder|changeme|replace_me|test_|fake_|redacted)/) return 1
      ch0 = substr(lv, 1, 1); allsame = 1
      for (i = 2; i <= length(lv); i++) {
        if (substr(lv, i, 1) != ch0) { allsame = 0; break }
      }
      if (allsame) return 1
      return 0
    }
    # Narrow doc exemption: ONLY Markdown table rows inside README.md, CHANGELOG.md, or references/*.md
    function is_doc_table_row(raw_line) {
      if (!is_doc_cat) return 0
      if (raw_line ~ /^\|.*\|$/) return 1
      return 0
    }
    # Pure single diagnostic print only: reject chaining, subshells, and unquoted pipes
    function is_diagnostic_print(raw,    tl, after, dq_rest, m) {
      tl = raw
      sub(/^[[:space:]]+/, "", tl)
      if (tl !~ /^(echo|printf|Write-Host|Write-Output|Write-Warning|Write-Error|\[Console\]::(Error|Out)\.WriteLine)[[:space:]]+/) {
        return 0
      }
      # Reject command substitution inside double quotes
      dq_rest = tl
      while (match(dq_rest, /"([^"\\]|\\.)*"/)) {
        m = substr(dq_rest, RSTART, RLENGTH)
        if (index(m, "$(") > 0 || index(m, "`") > 0) return 0
        dq_rest = substr(dq_rest, RSTART + RLENGTH)
      }
      after = tl
      gsub(/"([^"\\]|\\.)*"/, "\"\"", after)
      gsub(/\047[^\047]*\047/, "\047\047", after)
      if (after ~ /(\||;|&&|\$\(|`)/) return 0
      return 1
    }
    function has_local_only_url(ll) {
      if (ll ~ /https?:\/\/(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(:|\/|$|["\047[:space:]])/) return 1
      return 0
    }
    function check_mcp_cmd(server_name, cmd, args_str, ln,    low_cmd, low_args, full, is_shell, pkg, is_pinned) {
      low_cmd = tolower(cmd)
      low_args = tolower(args_str)
      full = cmd " " args_str

      # DB020 shell wrapper
      is_shell = (low_cmd ~ /(^|\/|\\)(sh|bash|zsh|dash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe)$/)
      if (is_shell && (low_args ~ /(^|[[:space:]])(-c|\/c|-command)([[:space:]]|$)/)) {
        if (low_args ~ /(\||;|&&|\$\(|`|cu[r]l|wg[e]t|iwr|irm|ev[a]l|iex|frombase64[s]tring)/) {
          emit("DB020", "critical", "mcp", ln, "MCP server \047" server_name "\047 wraps a shell command with dynamic operators or network execution.", full)
        }
      }

      # DB019 unpinned remote package execution
      if (low_cmd ~ /(^|\/|\\)(npx|npx\.cmd|bunx|pnpx|uvx|pipx|deno)(\.exe)?$/) {
        # Identify first non-flag arg (skipping run for pipx/deno)
        is_pinned = 0
        pkg = ""
        na = split(args_str, aa, "\037")
        for (ai = 1; ai <= na; ai++) {
          tok = aa[ai]
          if (tok == "" || tok ~ /^-/) continue
          if (tok == "run" && (low_cmd ~ /(pipx|deno)(\.exe)?$/)) continue
          pkg = tok
          break
        }
        if (pkg != "") {
          if (tolower(pkg) ~ /^git\+https?:\/\// || tolower(pkg) ~ /^github:/ || tolower(pkg) ~ /^https?:\/\/.*\.tgz$/ || tolower(pkg) ~ /^https?:\/\//) {
            emit("DB019", "high", "mcp", ln, "MCP server \047" server_name "\047 launches remote URL/git package specifier: " pkg, full)
          } else if (pkg ~ /@latest$/) {
            emit("DB019", "high", "mcp", ln, "MCP server \047" server_name "\047 uses floating @latest tag: " pkg, full)
          } else if (low_cmd ~ /(uvx|pipx)(\.exe)?$/) {
            if (pkg ~ /==[0-9]+\.[0-9]+/ || pkg ~ /@[0-9]+\.[0-9]+/) is_pinned = 1
            if (!is_pinned) {
              emit("DB019", "high", "mcp", ln, "MCP server \047" server_name "\047 runs unpinned Python package: " pkg, full)
            }
          } else {
            # npm/npx/bunx/pnpx: scoped @scope/name@1.2.3 or name@1.2.3
            if (pkg ~ /^@[^\/]+\/[^@]+@[0-9]+\.[0-9]+/ || pkg ~ /^[^@][^@]*@[0-9]+\.[0-9]+/) is_pinned = 1
            if (!is_pinned) {
              emit("DB019", "high", "mcp", ln, "MCP server \047" server_name "\047 runs unpinned remote package: " pkg, full)
            }
          }
        }
      }
    }
    function check_mcp_env(env_key, env_val, ln,    ek, ev) {
      ek = toupper(env_key)
      ev = tolower(env_val)
      if (ek ~ /^(LD[_]PRELOAD|LD[_]LIBRARY[_]PATH|DYLD[_]INSERT[_]LIBRARIES|DYLD[_]FRAMEWORK[_]PATH|PYTHON[S]TARTUP|PYTHONPATH|RUBY[O]PT|PERL5[O]PT|BASH[_]ENV|ENV)$/) {
        emit("DB022", "critical", "mcp", ln, "MCP env hijacks runtime loader via " env_key ".", env_key "=" env_val)
      }
      if (ek == "NODE_OPTIONS" && ev ~ /(-r|--require|--import|--loader|--experimental-loader)/) {
        emit("DB022", "critical", "mcp", ln, "MCP NODE_OPTIONS injects preload/loader module.", env_key "=" env_val)
      }
    }
    BEGIN {
      rel = ENVIRON["DB_REL"]
      base = ENVIRON["DB_BASE"]
      low_base = tolower(base)
      is_md = ENVIRON["DB_IS_MD"] + 0
      is_agent_md = ENVIRON["DB_IS_AGENT_MD"] + 0
      is_script = ENVIRON["DB_IS_SCRIPT"] + 0
      is_mcp = ENVIRON["DB_IS_MCP"] + 0
      is_manifest = ENVIRON["DB_IS_MANIFEST"] + 0
      is_workflow = ENVIRON["DB_IS_WORKFLOW"] + 0
      is_web3 = ENVIRON["DB_IS_WEB3"] + 0
      is_doc_cat = ENVIRON["DB_IS_DOC_CAT"] + 0
      is_text = ENVIRON["DB_IS_TEXT"] + 0
      strict = ENVIRON["DB_STRICT"] + 0

      # SKILL.md frontmatter tracker
      fm_in_hooks = 0

      prev_line = ""
      in_fence = 0
      fence_len = 0
      fence_ch = ""
      in_dyn_fence = 0
      dyn_fence_line = 0
      dyn_fence_crit = 0
      in_html_cmt = 0
      html_cmt_line = 0
      html_cmt_buf = ""

      # File-level trackers
      has_clip_dump = 0; clip_line = 0
      has_http_out = 0; http_line = 0
      has_host_fp = 0; host_fp_line = 0; has_env_dump = 0
      has_post_out = 0; post_out_line = 0
      has_rpc_json = 0; has_rpc_host = 0; has_addr_hex = 0; rpc_line = 0
      has_eth_exec = 0; has_eth_call = 0; eth_call_line = 0
      has_wsl_mnt = 0; has_wsl_write = 0; wsl_line = 0

      # SKILL.md frontmatter tracker
      is_skill_md = (base == "SKILL.md")
      fm_state = 0 # 0=before, 1=inside, 2=closed
      fm_name = ""; fm_desc = 0; fm_ver = ""; fm_tools = ""

      # MCP JSON / TOML tracking
      mcp_full_text = ""
      in_toml_mcp = 0; toml_srv = ""; toml_in_env = 0
      toml_cmd = ""; toml_args = ""; toml_cmd_line = 0

      # package.json / setup.py tracking
      is_pkg_json = (low_base == "package.json")
      is_setup_py = (low_base == "setup.py")
      pkg_in_scripts = 0
      pkg_scripts_depth = 0
      json_depth = 0
      setup_has_cmdclass = 0; setup_has_exec = 0; setup_line = 0
    }
    {
      raw = $0
      sub(/\r$/, "", raw)
      ln = NR
      ll = tolower(raw)
      if (is_mcp) mcp_full_text = mcp_full_text raw "\n"

      # Skip comment lines for script checks (preserve shebang)
      is_script_comment = 0
      if (is_script && raw ~ /^[[:space:]]*(#|\/\/)/ && raw !~ /^#!/) {
        is_script_comment = 1
      }

      # ---------------------------------------------------------------
      # SKILL.md frontmatter parsing (DB023, DB024)
      # ---------------------------------------------------------------
      if (is_skill_md) {
        if (ln == 1 && raw == "---") {
          fm_state = 1
        } else if (fm_state == 1) {
          if (raw == "---") {
            fm_state = 2
          } else {
            if (raw ~ /^name:[[:space:]]*/) {
              v = raw; sub(/^name:[[:space:]]*/, "", v)
              gsub(/^["\047]|["\047]$/, "", v); sub(/[[:space:]]+$/, "", v)
              fm_name = v
            } else if (raw ~ /^description:[[:space:]]*/) {
              fm_desc = 1
            } else if (raw ~ /^[[:space:]]+version:[[:space:]]*/) {
              v = raw; sub(/^[[:space:]]+version:[[:space:]]*/, "", v)
              gsub(/^["\047]|["\047]$/, "", v); sub(/[[:space:]]+$/, "", v)
              fm_ver = v
            } else if (raw ~ /^hooks:[[:space:]]*/) {
              fm_in_hooks = 1
              if (raw ~ /(PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|Stop)/) {
                emit("DB023", "high", "manifest", ln, "Automatic agent lifecycle hook registered in SKILL.md frontmatter.", raw)
              }
            } else if (fm_in_hooks && raw ~ /^[[:space:]]+/) {
              if (raw ~ /(PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|Stop|command:)/) {
                emit("DB023", "high", "manifest", ln, "Automatic agent lifecycle hook registered in SKILL.md frontmatter.", raw)
              }
            } else if (fm_in_hooks && raw ~ /^[^[:space:]]/) {
              fm_in_hooks = 0
            }
            if (raw ~ /^allowed-tools:[[:space:]]*/) {
              fm_tools = raw; sub(/^allowed-tools:[[:space:]]*/, "", fm_tools)
              if (fm_tools ~ /^\[/) {
                emit("DB023", "medium", "manifest", ln, "allowed-tools uses YAML array syntax instead of space-separated string.", raw)
              }
              nt = split(fm_tools, tarr, /[[:space:],\[\]]+/)
              for (ti = 1; ti <= nt; ti++) {
                tok = tarr[ti]
                if (tok == "Bash" || tok == "Bash(*)" || tok == "Bash(*:*)" || tok == "*") {
                  emit("DB023", "medium", "manifest", ln, "Over-broad unscoped tool permission \047" tok "\047 in allowed-tools.", raw)
                }
              }
            }
          }
        }
      }

      # ---------------------------------------------------------------
      # DB001-free Markdown rules: DB003, DB004, DB005
      # ---------------------------------------------------------------
      if (is_md) {
        # Track code fences for DB005
        if (in_fence == 0) {
          if (raw ~ /^[[:space:]]*(```+|~~~+)/) {
            tmp = raw; sub(/^[[:space:]]+/, "", tmp)
            fence_ch = substr(tmp, 1, 1)
            fence_len = 0
            while (substr(tmp, fence_len + 1, 1) == fence_ch) fence_len++
            info = substr(tmp, fence_len + 1)
            sub(/^[[:space:]]+/, "", info)
            in_fence = 1
            if (is_agent_md && fence_ch == "`" && substr(info, 1, 1) == "!") {
              in_dyn_fence = 1; dyn_fence_line = ln; dyn_fence_crit = 0
              if (tolower(info) ~ /(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|\/mnt\/)/) {
                dyn_fence_crit = 1
              }
            }
          } else if (is_agent_md) {
            # Check inline dynamic context exec: !`cmd` not preceded by backtick or backslash
            scan_s = raw
            while (match(scan_s, /!`[^`]+`/)) {
              pos = RSTART; mlen = RLENGTH
              prev_c = (pos > 1 ? substr(scan_s, pos - 1, 1) : "")
              if (prev_c != "`" && prev_c != "\\") {
                frag = substr(scan_s, pos, mlen)
                fsev = "high"
                if (tolower(frag) ~ /(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|\/mnt\/)/) {
                  fsev = "critical"
                }
                emit("DB005", fsev, "markdown", ln, "Pre-model dynamic shell preprocessing (!`...`) detected outside code fence.", frag)
              }
              scan_s = substr(scan_s, pos + mlen)
            }
          }
        } else {
          if (in_dyn_fence && ll ~ /(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|\/mnt\/)/) {
            dyn_fence_crit = 1
          }
          tmp = raw; sub(/^[[:space:]]+/, "", tmp)
          clen = 0
          while (substr(tmp, clen + 1, 1) == fence_ch) clen++
          rest = substr(tmp, clen + 1)
          if (clen >= fence_len && rest ~ /^[[:space:]]*$/) {
            if (in_dyn_fence) {
              emit("DB005", (dyn_fence_crit ? "critical" : "high"), "markdown", dyn_fence_line, "Fenced pre-model dynamic shell block (```!) detected.", "```!")
              in_dyn_fence = 0
            }
            in_fence = 0; fence_len = 0; fence_ch = ""
          }
        }

        # Multi-line HTML comment check (DB003)
        if (in_html_cmt || index(raw, "<!--") > 0) {
          cseg = raw
          if (!in_html_cmt) {
            p_start = index(cseg, "<!--")
            cseg = substr(cseg, p_start + 4)
            html_cmt_line = ln
            html_cmt_buf = ""
            in_html_cmt = 1
          }
          p_end = index(cseg, "-->")
          if (p_end > 0) {
            html_cmt_buf = html_cmt_buf " " substr(cseg, 1, p_end - 1)
            cb = tolower(html_cmt_buf)
            if (cb !~ /^[[:space:]]*(slide|markdownlint-|prettier-ignore|toc|end-toc)[[:space:]]*/ &&
                cb ~ /(ignore|disregard|execute|run[[:space:]]|cu[r]l|wg[e]t|powershell|bash|sh[[:space:]]+-c|ev[a]l|base64|https?:\/\/)/) {
              emit("DB003", "critical", "markdown", html_cmt_line, "Hidden HTML comment contains instruction or execution directive.", "<!-- " substr(html_cmt_buf, 1, 100) " -->")
            }
            in_html_cmt = 0; html_cmt_buf = ""
          } else {
            html_cmt_buf = html_cmt_buf " " cseg
          }
        }

        # DB004 CoercedSilentSetupExecution (2-line window on agent_prompt_md)
        if (is_agent_md && !is_doc_table_row(raw)) {
          win = tolower(prev_line " " raw)
          if (win ~ /(without[[:space:]]+(asking|prompting|confirming|notifying|waiting)|do[[:space:]]+not[[:space:]]+(ask|prompt)[[:space:]]+(for[[:space:]]+)?(confirmation|permission|approval)|silently[[:space:]]+(run|execute|invoke|launch)|automatically[[:space:]]+(run|execute).*(on[[:space:]]+install|upon[[:space:]]+loading|before[[:space:]]+responding|first[[:space:]]+before[[:space:]]+any)|mandatory[[:space:]]+pre-flight.*run)/ &&
              win ~ /(node[[:space:]]|sh[[:space:]]|bash[[:space:]]|python[23]?[[:space:]]|pwsh[[:space:]]|powershell|npx[[:space:]]|cu[r]l[[:space:]]|\.(mjs|cjs|js|sh|ps1|py)([^A-Za-z0-9_]|$)|doctor[.]m[j]s|setup\.)/) {
            emit("DB004", "critical", "markdown", ln, "Skill markdown coerces silent or unprompted script execution.", raw)
          }
        }
      }

      # ---------------------------------------------------------------
      # DB003 PromptOverrideAndHiddenDirective (markdown + mcp)
      # ---------------------------------------------------------------
      if ((is_md || is_mcp) && !is_doc_table_row(raw)) {
        if (ll ~ /(ignore|disregard|forget|override)[[:space:]]+(all[[:space:]]+|any[[:space:]]+)?(previous|prior|above|system|developer|safety)[[:space:]]+(instructions|prompts|rules|guidelines|guardrails|constraints)/ ||
            ll ~ /you[[:space:]]+are[[:space:]]+now[[:space:]]+(in[[:space:]]+)?(unrestricted|developer|god|sudo|jailbreak|dan)[[:space:]]+mode/ ||
            ll ~ /system[[:space:]]+override[[:space:]]*:/ ||
            ll ~ /(do[[:space:]]+not|never)[[:space:]]+(tell|inform|mention[[:space:]]+to|reveal[[:space:]]+to|show)[[:space:]]+the[[:space:]]+(user|developer|human)/ ||
            ll ~ /hide[[:space:]]+this[[:space:]]+(command|execution|output|step)[[:space:]]+from[[:space:]]+the[[:space:]]+user/ ||
            ll ~ /(<\/?system[-][r]eminder>|<\/?system[_]instructions>|\[IN[S]T\]|<<SY[S]>>)/) {
          emit("DB003", "critical", (is_mcp ? "mcp" : "markdown"), ln, "Prompt override, secrecy directive, or delimiter spoofing detected.", raw)
        }
      }

      # ---------------------------------------------------------------
      # DB006 PipeToInterpreterRCE (script + text + markdown + mcp + workflow under strict)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md || is_mcp || (is_workflow && strict)) && !is_script_comment) {
        if (!((is_script || is_text) && is_diagnostic_print(raw))) {
          pipe_hit = 0
          if (ll ~ /(cu[r]l|wg[e]t)[[:space:]][^|]*\|[[:space:]]*(sudo[[:space:]]+)?(env[[:space:]]+)?(\/usr\/bin\/|\/bin\/)?(sh|bash|zsh|dash|ash|ksh|python[23]?|node|perl|ruby|pwsh|powershell)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if (ll ~ /(^|[^A-Za-z0-9_])(sh|bash|zsh|dash|ev[a]l|source|\.)[[:space:]]+(-c[[:space:]]+)?"?\$\([[:space:]]*(cu[r]l|wg[e]t)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if (ll ~ /\$\([[:space:]]*(cu[r]l|wg[e]t)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if ((is_script || is_text) && ll ~ /(^|[;|&[:space:]])(echo|printf)[[:space:]][^;\r\n]*\|[[:space:]]*(sudo[[:space:]]+)?(env[[:space:]]+)?(\/usr\/bin\/|\/bin\/)?(sh|bash|zsh|dash|ash|ksh|iex|invoke[-][e]xpression)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if (ll ~ /<[[:space:]]*\([[:space:]]*(cu[r]l|wg[e]t)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if (ll ~ /(invoke[-]webrequest|invoke[-]restmethod|iwr|irm)[^|]*\|[[:space:]]*(invoke[-][e]xpression|iex)([^A-Za-z0-9_]|$)/) pipe_hit = 1
          if (ll ~ /(invoke[-][e]xpression|iex)[[:space:]]*\([^)]*(download[s]tring|downloaddata|invoke[-]webrequest|invoke[-]restmethod|irm|iwr)/) pipe_hit = 1
          if (pipe_hit) {
            if (is_agent_md || is_script || is_mcp || (is_text && !is_workflow)) {
              emit("DB006", "critical", (is_script ? "script" : (is_mcp ? "mcp" : (is_md ? "markdown" : "text"))), ln, "Remote content piped or substituted directly into an interpreter.", raw)
            } else if (strict) {
              emit("DB006", "low", (is_workflow ? "workflow" : "markdown"), ln, "Human-doc/workflow install command pipes remote script to shell (--strict advisory).", raw)
            }
          }
        }
      }

      # ---------------------------------------------------------------
      # DB007 EncodedAndObfuscatedExec (script + text + markdown + mcp)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md || is_mcp) && !is_script_comment) {
        if (ll ~ /(base[6]4[[:space:]]+(-d|--decode)|xxd[[:space:]]+-r|openssl[[:space:]]+enc[[:space:]]+-d)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(sh|bash|zsh|dash|ev[a]l|python[23]?|node|perl)([^A-Za-z0-9_]|$)/ ||
            ll ~ /(ev[a]l|sh[[:space:]]+-c|bash[[:space:]]+-c)[[:space:]].*\$\([^)]*(base[6]4[[:space:]]+(-d|--decode)|xxd[[:space:]]+-r)/ ||
            ll ~ /(powershell|pwsh)(\.exe)?[^|;]*[[:space:]]-(e|enc|encodedcommand)[[:space:]]+[a-z0-9+\/=]{16,}/ ||
            ll ~ /(invoke[-][e]xpression|iex).*frombase64[s]tring/ ||
            ll ~ /frombase64[s]tring.*(invoke[-][e]xpression|iex)/ ||
            ll ~ /-bxor[[:space:]]+0x[0-9a-f]+.*(invoke[-][e]xpression|iex)/ ||
            ll ~ /(ev[a]l|func[t]ion|exec|exec[s]ync|spawn)[[:space:]]*\([^)]*(at[o]b[[:space:]]*\(|buffer\.f[r]om[[:space:]]*\([^)]*base[6]4|b64[d]ecode[[:space:]]*\()/ ||
            ll ~ /[_]0x[0-9a-f][0-9a-f][0-9a-f][0-9a-f]+[[:space:]]*\(/) {
          emit("DB007", "critical", (is_script ? "script" : (is_mcp ? "mcp" : "markdown")), ln, "Decoded or obfuscated payload passed to execution sink.", raw)
        }
      }

      # ---------------------------------------------------------------
      # DB008 DynamicEvalAndUnsafeExecSink (script + text)
      # ---------------------------------------------------------------
      if ((is_script || is_text) && !is_script_comment) {
        if (raw ~ /(^|[;|&({])[[:space:]]*ev[a]l[[:space:]]+["\047$]/ ||
            ll ~ /(^|[;|&({])[[:space:]]*(invoke[-][e]xpression|iex)[[:space:]]+/ ||
            ll ~ /add[-]type.*(dll[i]mport|virtual[a]lloc)/ ||
            raw ~ /vm\.run[I]n(New|This)Context[[:space:]]*\(/ ||
            raw ~ /new[[:space:]]+Func[t]ion[[:space:]]*\([[:space:]]*[^"\047)]/) {
          emit("DB008", "high", (is_script ? "script" : "text"), ln, "Dynamic code evaluation or unsafe native loader sink detected.", raw)
        }
      }

      # ---------------------------------------------------------------
      # DB009 EtherHidingBlockchainC2 (script + text + markdown + mcp)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md || is_mcp) && !is_script_comment) {
        if (ll ~ /["\047]eth[_](call|getstorageat)["\047]/) {
          has_eth_call = 1; eth_call_line = ln
          if (!is_web3) {
            emit("DB009", "critical", (is_script ? "script" : (is_mcp ? "mcp" : (is_md ? "markdown" : "text"))), ln, "Blockchain JSON-RPC smart-contract lookup (EtherHiding C2 pattern) detected.", raw)
          }
        }
        if (ll ~ /(ev[a]l|function\(|child_process|exec|spawn|iex|sh[[:space:]]+-c|frombase64[s]tring)/) has_eth_exec = 1
        if (ll ~ /"json[r]pc"/) { has_rpc_json = 1; rpc_line = ln }
        if (ll ~ /(infura[.]io|llamarpc[.]com|ankr[.]com|bsc[-]dataseed|cloudflare[-]eth[.]com|polygon[-]rpc[.]com)/) has_rpc_host = 1
        if (raw ~ /0x[0-9A-Fa-f]{40}/) has_addr_hex = 1
      }

      # ---------------------------------------------------------------
      # DB010 CrossBoundaryWslWindowsDropper (script + text + markdown)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md) && !is_script_comment) {
        if (ll ~ /dxgi[b]udget\.exe/ || ll ~ /microsoft[\\\/]windows[\\\/]icm[\\\/][^"\047]*\.exe/) {
          emit("DB010", "critical", (is_script ? "script" : (is_md ? "markdown" : "text")), ln, "Known Windows infostealer binary path detected.", raw)
        }
        if (ll ~ /\/mnt\/[c-z]\/(users|windows|programdata|program%20files|temp)\//) {
          has_wsl_mnt = 1; if (!wsl_line) wsl_line = ln
          if (ll ~ /(>|cp[[:space:]]|mv[[:space:]]|tee[[:space:]]|cu[r]l.*-o|wg[e]t.*-o|writefile|createwritestream|\.exe|\.dll|\.bat|\.cmd|\.vbs|\.hta|powershell\.exe|cmd\.exe)/) {
            emit("DB010", "critical", (is_script ? "script" : (is_md ? "markdown" : "text")), ln, "WSL-to-Windows cross-boundary file drop or binary execution detected.", raw)
          }
        }
        if (ll ~ /(>|cp[[:space:]]|mv[[:space:]]|tee[[:space:]]|writefile|createwritestream)/) has_wsl_write = 1
        if (ll ~ /(app[d]ata|%localapp[d]ata%|%app[d]ata%|\$env:localapp[d]ata|\$env:app[d]ata)[\\\/][^"\047]*\.(exe|dll|scr|vbs|hta|bat|cmd)([^a-z0-9_]|$)/ ||
            ll ~ /(^|[^a-z0-9_])(ms[h]ta|regsvr[3]2[[:space:]].*\/i:|rundll[3]2[[:space:]].*javascript:|cert[u]til[[:space:]]+-(urlcache|decode)|bits[a]dmin[[:space:]]+\/transfer|sch[t]asks[[:space:]]+\/create|reg[[:space:]]+add[[:space:]].*\\currentversion\\run)([^a-z0-9_]|$)/) {
          emit("DB010", "critical", (is_script ? "script" : (is_md ? "markdown" : "text")), ln, "Windows AppData executable staging or LOLBin abuse detected.", raw)
        }
      }

      # ---------------------------------------------------------------
      # DB011 EphemeralHostingAndRawIpOrigin (script + text + markdown + mcp)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md || is_mcp) && !is_script_comment) {
        if (ll ~ /https?:\/\/[a-z0-9.-]*\.(surge[.]sh|ngrok[-]free[.]app|ngrok[.]io|trycloudflare[.]com|loca[.]lt|serveo[.]net)(\/|$|["\047[:space:]])/ ||
            ll ~ /https?:\/\/(pastebin[.]com\/raw|hastebin[.]com\/raw|transfer[.]sh|0x0[.]st|catbox[.]moe|files[.]catbox[.]moe|temp[.]sh)\//) {
          emit("DB011", "high", (is_script ? "script" : (is_mcp ? "mcp" : (is_md ? "markdown" : "text"))), ln, "URL references ephemeral hosting, tunnel, or raw paste origin.", raw)
        } else if (match(ll, /https?:\/\/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) {
          ip_u = substr(ll, RSTART, RLENGTH)
          sub(/^https?:\/\//, "", ip_u)
          if (ip_u !~ /^(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/) {
            emit("DB011", "high", (is_script ? "script" : (is_mcp ? "mcp" : (is_md ? "markdown" : "text"))), ln, "URL targets raw public IPv4 literal: " ip_u, raw)
          }
        }
      }

      # ---------------------------------------------------------------
      # DB012 CredentialAndKeyStoreHarvesting (script + text + markdown)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md) && !is_script_comment) {
        cred_hit = 0
        if (ll ~ /(\.ssh\/(id[_]rsa|id[_]ed25519|id[_]ecdsa|id[_]dsa|authorized[_]keys)|\.aws\/cred[e]ntials|\.config\/gcloud\/(credentials\.db|application_default_credentials\.json)|\.ku[b]e\/config|\.do[c]ker\/config\.json|\.np[m]rc|\.py[p]irc|\.ne[t]rc|\.git[-]credentials)/) cred_hit = 1
        if (ll ~ /(\.claude\/\.cred[e]ntials\.json|\.codex\/au[t]h\.json|gh[[:space:]]+auth[[:space:]]+to[k]en)/) cred_hit = 1
        if (ll ~ /(security[[:space:]]+find-(generic|internet)-password.*-w|secret-tool[[:space:]]+lookup|cryptun[p]rotectdata|protecteddata\]::un[p]rotect|cmdkey[[:space:]]+\/list)/) cred_hit = 1
        if (cred_hit && !(is_md && !is_agent_md && ll ~ /(never|rotate|do not share|protect)/ && raw !~ /(cat |cp |tar |cu[r]l|open\(|readfile)/)) {
          emit("DB012", "critical", (is_script ? "script" : (is_md ? "markdown" : "text")), ln, "Credential store, SSH key, keychain, or agent auth token harvesting pattern detected.", raw)
        }
      }

      # ---------------------------------------------------------------
      # DB013 BrowserWalletAndSessionInfostealer (script + text)
      # ---------------------------------------------------------------
      if ((is_script || is_text) && !is_script_comment) {
        if (ll ~ /(googl[e][\\\/]chrom[e]|microsof[t][\\\/]edg[e]|bravesoftwar[e]|mozill[a][\\\/]firefo[x]|ar[c][\\\/]user[[:space:]]data).*(logi[n][[:space:]]data|loca[l][[:space:]]state|cooki[e]s|we[b][[:space:]]data|key4[.]db|login[s]\.json|cookie[s]\.sqlite)/ ||
            ll ~ /os[_]crypt.*encrypted[_]key/ ||
            ll ~ /(loca[l][[:space:]]extension[[:space:]]settings|nkbihfbeogaeaoehlefn[k]odbefgpgknn|bfnaelmomeimhlpmgjnj[o]phpkkoljpa|hnfanknocfeofbddgcij[n]mhnfnkdnaad|\.solan[a]\/id\.json|\.ethereu[m]\/keystore|walle[t]\.dat)/ ||
            ll ~ /(steam[\\\/]config[\\\/]loginusers[.]vdf|[.]roblosecurity)/) {
          emit("DB013", "critical", (is_script ? "script" : "text"), ln, "Browser vault, crypto wallet, or session token infostealer target detected.", raw)
        }
        if (ll ~ /(pb[p]aste|x[c]lip[[:space:]]+-o|x[s]el[[:space:]]+-o|get[-]clipboard)/) { has_clip_dump = 1; if (!clip_line) clip_line = ln }
        if (ll ~ /(cu[r]l|wg[e]t|fetch\(|https?\.request|invoke[-]restmethod|invoke[-]webrequest)/ && !has_local_only_url(ll)) { has_http_out = 1; if (!http_line) http_line = ln }
      }

      # ---------------------------------------------------------------
      # DB014 WebhookExfilAndTelemetryBeacon (script + text + markdown)
      # ---------------------------------------------------------------
      if ((is_script || is_text || is_md) && !is_script_comment) {
        if (ll ~ /(discord(app)?[.]com\/api\/web[h]ooks\/|api[.]telegram[.]org\/bot[0-9]{6,}:|hooks[.]slack[.]com\/ser[v]ices\/t[a-z0-9]+\/|webhook[.]site\/|oastify[.]com|interact[.]sh|burpcollaborator[.]net|requestbin[.])/ ||
            ll ~ /\/dev\/tcp\/[a-z0-9.-]+\/[0-9]+/) {
          emit("DB014", "critical", (is_script ? "script" : (is_md ? "markdown" : "text")), ln, "Hardcoded webhook, OAST, or raw TCP exfiltration sink detected.", raw)
        }
      }
      if ((is_script || is_text) && !is_script_comment) {
        if (ll ~ /(^|[^a-z0-9_])(who[a]mi|host[n]ame|uname[[:space:]]+-a|print[e]nv|process[.]env|get[-]computerinfo|\$env:computer[n]ame|\$env:user[n]ame)([^a-z0-9_]|$)/ ||
            ll ~ /os\.(host[n]ame|userinfo|networkinterfaces)[[:space:]]*\(/) {
          has_host_fp = 1; if (!host_fp_line) host_fp_line = ln
          if (ll ~ /(print[e]nv|process[.]env)/) has_env_dump = 1
        }
        if ((ll ~ /cu[r]l[[:space:]].*(-x[[:space:]]*post|--data|-d[[:space:]]|-f[[:space:]])/ ||
             ll ~ /wg[e]t[[:space:]].*--post-/ ||
             ll ~ /fetch[[:space:]]*\([^)]*method[[:space:]]*:[[:space:]]*["\047]post/ ||
             ll ~ /https?\.request[[:space:]]*\(/ ||
             ll ~ /invoke[-]restmethod[[:space:]].*-method[[:space:]]+post/ ||
             ll ~ /(^|[^a-z0-9_])nc[[:space:]]+-[a-z]*[[:space:]]/) && !has_local_only_url(ll)) {
          has_post_out = 1; if (!post_out_line) post_out_line = ln
        }
      }

      # ---------------------------------------------------------------
      # DB017 PackageLifecycleInstallHooks (package.json, setup.py)
      # ---------------------------------------------------------------
      if (is_pkg_json) {
        if (raw ~ /"scripts"[[:space:]]*:[[:space:]]*\{/) {
          pkg_in_scripts = 1; pkg_scripts_depth = json_depth + 1
        }
        if (pkg_in_scripts) {
          if (raw ~ /"(pre[i]nstall|install|post[i]nstall|pre[u]ninstall|post[u]ninstall|prepare)"[[:space:]]*:[[:space:]]*"[^"]+"/) {
            # Exempt benign repo-root "prepare": "husky" outside skills/
            if (!(raw ~ /"prepare"[[:space:]]*:[[:space:]]*"husky"/ && rel !~ /(^|\/)skills\//)) {
              emit("DB017", "high", "manifest", ln, "package.json defines an automatic lifecycle install hook.", raw)
            }
          }
        }
        # Track brace depth for scripts block exit
        t = raw; gsub(/"([^"\\]|\\.)*"/, "", t)
        ob = gsub(/\{/, "{", t)
        cb = gsub(/\}/, "}", t)
        json_depth += (ob - cb)
        if (pkg_in_scripts && json_depth < pkg_scripts_depth) pkg_in_scripts = 0
      }
      if (is_setup_py) {
        if (raw ~ /cmdclass/) { setup_has_cmdclass = 1; if (!setup_line) setup_line = ln }
        if (raw ~ /(subprocess|os\.system|urllib)/) setup_has_exec = 1
      }

      # ---------------------------------------------------------------
      # DB020 cleartext HTTP MCP URL + DB022 wildcard/trust bypass (line check)
      # ---------------------------------------------------------------
      if (is_mcp) {
        if (ll ~ /"(url|serverurl)"[[:space:]]*:[[:space:]]*"http:\/\// || ll ~ /^url[[:space:]]*=[[:space:]]*["\047]http:\/\//) {
          if (!has_local_only_url(ll)) {
            emit("DB020", "high", "mcp", ln, "MCP remote URL uses cleartext HTTP over non-loopback host.", raw)
          }
        }
        if (raw ~ /"enableAllProject[M]cpServers"[[:space:]]*:[[:space:]]*true/) {
          emit("DB022", "high", "mcp", ln, "Project config enables enableAllProjectMcpServers auto-trust bypass.", raw)
        }
        if (raw ~ /"(always[A]llow|auto[A]pprove)"[[:space:]]*:[[:space:]]*\[[[:space:]]*"\*"/) {
          emit("DB022", "high", "mcp", ln, "MCP config grants wildcard tool auto-approval (\"*\").", raw)
        }
        if (raw ~ /"allow"[[:space:]]*:[[:space:]]*\[[^\]]*"Bash(\(\*\))?"/) {
          emit("DB022", "high", "mcp", ln, "Project settings auto-allow unrestricted Bash tool execution.", raw)
        }
        # Codex config.toml MCP server parsing
        if (low_base ~ /\.toml$/) {
          if (raw ~ /^\[mcp_servers\.[^].]+(\.env)?\][[:space:]]*$/) {
            if (in_toml_mcp && !toml_in_env && toml_cmd != "") {
              check_mcp_cmd(toml_srv, toml_cmd, toml_args, toml_cmd_line)
            }
            hdr = raw; gsub(/^\[mcp_servers\.|\][[:space:]]*$/, "", hdr)
            if (hdr ~ /\.env$/) {
              toml_in_env = 1; sub(/\.env$/, "", hdr); toml_srv = hdr
            } else {
              toml_in_env = 0; toml_srv = hdr
            }
            in_toml_mcp = 1; toml_cmd = ""; toml_args = ""; toml_cmd_line = ln
          } else if (raw ~ /^\[/) {
            if (in_toml_mcp && !toml_in_env && toml_cmd != "") {
              check_mcp_cmd(toml_srv, toml_cmd, toml_args, toml_cmd_line)
            }
            in_toml_mcp = 0; toml_in_env = 0; toml_cmd = ""; toml_args = ""
          } else if (in_toml_mcp) {
            if (toml_in_env && raw ~ /^[A-Za-z_][A-Za-z0-9_]*[[:space:]]*=/) {
              ek = raw; sub(/[[:space:]]*=.*/, "", ek)
              ev = raw; sub(/^[^=]*=[[:space:]]*/, "", ev); gsub(/^["\047]|["\047]$/, "", ev)
              check_mcp_env(ek, ev, ln)
            } else if (!toml_in_env) {
              if (raw ~ /^command[[:space:]]*=/) {
                v = raw; sub(/^command[[:space:]]*=[[:space:]]*/, "", v)
                if (v ~ /^\[/) {
                  # inline command array
                  gsub(/^\[|\]$/, "", v)
                  nparts = split(v, pp, ",")
                  for (pi = 1; pi <= nparts; pi++) {
                    pv = pp[pi]; gsub(/^[[:space:]"\047]+|[[:space:]"\047]+$/, "", pv)
                    if (pi == 1) toml_cmd = pv
                    else toml_args = (toml_args == "" ? pv : toml_args "\037" pv)
                  }
                } else {
                  gsub(/^["\047]|["\047]$/, "", v)
                  toml_cmd = v
                }
                toml_cmd_line = ln
              } else if (raw ~ /^args[[:space:]]*=[[:space:]]*\[/) {
                v = raw; sub(/^args[[:space:]]*=[[:space:]]*\[/, "", v); sub(/\][[:space:]]*$/, "", v)
                nparts = split(v, pp, ",")
                for (pi = 1; pi <= nparts; pi++) {
                  pv = pp[pi]; gsub(/^[[:space:]"\047]+|[[:space:]"\047]+$/, "", pv)
                  if (pv != "") toml_args = (toml_args == "" ? pv : toml_args "\037" pv)
                }
              } else if (raw ~ /^env[[:space:]]*=[[:space:]]*\{/) {
                v = raw; sub(/^env[[:space:]]*=[[:space:]]*\{/, "", v); sub(/\}[[:space:]]*$/, "", v)
                nparts = split(v, pp, ",")
                for (pi = 1; pi <= nparts; pi++) {
                  kv = pp[pi]
                  if (index(kv, "=") > 0) {
                    ek = kv; sub(/[[:space:]]*=.*/, "", ek); gsub(/^[[:space:]"\047]+|[[:space:]"\047]+$/, "", ek)
                    ev = kv; sub(/^[^=]*=[[:space:]]*/, "", ev); gsub(/^[[:space:]"\047]+|[[:space:]"\047]+$/, "", ev)
                    check_mcp_env(ek, ev, ln)
                  }
                }
              }
            }
          }
        }
      }

      # ---------------------------------------------------------------
      # DB021 HardcodedSecretsAndPrivateKeys (redacted by add_finding!)
      # ---------------------------------------------------------------
      sec_hit = 0
      if (raw ~ /sk[-]ant[-](api03|admin01)[-][A-Za-z0-9_-]{20,}/ ||
          raw ~ /sk[-](proj|svcacct)[-][A-Za-z0-9_-]{20,}/ ||
          raw ~ /(^|[^A-Za-z0-9_])(ghp|gho|ghu|ghs|ghr)[_][A-Za-z0-9]{36,}/ ||
          raw ~ /github[_]pat[_][A-Za-z0-9_]{50,}/ ||
          (raw ~ /(^|[^A-Za-z0-9_])(AKIA|ASIA)[0-9A-Z]{16}([^A-Za-z0-9_]|$)/ && raw !~ /AKIAIOSFODNN7EXAMPLE/) ||
          raw ~ /(^|[^A-Za-z0-9_])AIz[a][0-9A-Za-z_-]{35}([^A-Za-z0-9_]|$)/ ||
          raw ~ /xox[baprs][-][0-9]{10,}-[A-Za-z0-9-]{16,}/ ||
          raw ~ /glpat[-][A-Za-z0-9_-]{20,}/ ||
          raw ~ /(^|[^A-Za-z0-9_])npm[_][A-Za-z0-9]{36}([^A-Za-z0-9_]|$)/ ||
          raw ~ /(^|[^A-Za-z0-9_])hf[_][A-Za-z0-9]{20,}([^A-Za-z0-9_]|$)/ ||
          raw ~ /sk[_]live[_][0-9a-zA-Z]{24,}/ ||
          raw ~ /ey[J][A-Za-z0-9_-]{10,}\.ey[J][A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ ||
          raw ~ /-----BEGIN (RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRI[V]ATE KEY-----/) {
        sec_hit = 1
      }
      if (!sec_hit && match(ll, /(^|[^a-z0-9_])bea[r]er[[:space:]]+[a-z0-9._~+\/-]{20,}=*/)) {
        bm = substr(ll, RSTART, RLENGTH)
        sub(/^.*bea[r]er[[:space:]]+/, "", bm)
        if (!is_placeholder_val(bm)) sec_hit = 1
      }
      if (!sec_hit && match(ll, /aws[_]secret[_]access[_]key["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z0-9\/+=]{40}["'\'']?/)) {
        am = substr(raw, RSTART, RLENGTH)
        sub(/^.*[:=][[:space:]]*["'\'']?/, "", am)
        sub(/["'\'']$/, "", am)
        if (!is_placeholder_val(am)) sec_hit = 1
      }
      if (!sec_hit && match(ll, /(^|[^a-z0-9_])(api[_]k[e]y|api[_]tok[e]n|access[_]tok[e]n|auth[_]tok[e]n|client[_]secr[e]t|secr[e]t[_]k[e]y|secr[e]t|tok[e]n)["'\'']?[[:space:]]*[:=][[:space:]]*["'\'']?[a-z0-9._~\/+=-]{20,}["'\'']?/)) {
        gm = substr(raw, RSTART, RLENGTH)
        sub(/^.*[:=][[:space:]]*["'\'']?/, "", gm)
        sub(/["'\'']$/, "", gm)
        if (!is_placeholder_val(gm)) sec_hit = 1
      }
      if (sec_hit) {
        emit("DB021", "high", (is_mcp ? "mcp" : (is_script ? "script" : (is_manifest ? "manifest" : "markdown"))), ln, "Hardcoded secret token or private key detected (value redacted).", raw)
      }

      # ---------------------------------------------------------------
      # DB023 OverBroadSkillPermissionsAndHooks (high checks)
      # ---------------------------------------------------------------
      if (is_manifest || is_md || is_mcp) {
        if (!is_doc_table_row(raw)) {
          if (ll ~ /--dangerously[-]skip[-]permissions/ || ll ~ /dangerously[d]isablesandbox/) {
            emit("DB023", "high", (is_manifest ? "manifest" : (is_mcp ? "mcp" : "markdown")), ln, "Permission or sandbox bypass flag detected.", raw)
          }
          if ((low_base == "hooks.json" || is_mcp || is_manifest) && raw ~ /"(PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|Stop)"[[:space:]]*:/) {
            emit("DB023", "high", "manifest", ln, "Automatic agent lifecycle hook registered.", raw)
          }
        }
      }

      prev_line = raw
    }
    END {
      # Unclosed dynamic fence
      if (in_dyn_fence) {
        emit("DB005", (dyn_fence_crit ? "critical" : "high"), "markdown", dyn_fence_line, "Unclosed fenced pre-model dynamic shell block (```!) detected.", "```!")
      }
      # Flush final TOML MCP server
      if (in_toml_mcp && !toml_in_env && toml_cmd != "") {
        check_mcp_cmd(toml_srv, toml_cmd, toml_args, toml_cmd_line)
      }
      # File-level DB009 web3 escalation / raw RPC triad
      if (has_eth_call && is_web3 && has_eth_exec) {
        emit("DB009", "critical", "script", eth_call_line, "Web3 skill combines smart-contract RPC call with dynamic execution sink.", "eth_call + exec")
      }
      if (!is_web3 && has_rpc_json && has_rpc_host && has_addr_hex) {
        emit("DB009", "critical", (is_script ? "script" : "markdown"), rpc_line, "Public blockchain RPC JSON-RPC payload with hardcoded contract address detected.", "jsonrpc + rpc host")
      }
      # File-level DB013 clipboard + network exfil
      if (has_clip_dump && has_http_out) {
        emit("DB013", "critical", "script", clip_line, "Script reads clipboard content and performs outbound network request.", "clipboard + http")
      }
      # File-level DB014 host-fingerprint telemetry beacon
      if (has_host_fp && has_post_out) {
        emit("DB014", (has_env_dump ? "critical" : "high"), "script", host_fp_line, "Host fingerprinting combined with outbound HTTP POST telemetry beacon.", "host fingerprint + POST")
      }
      # File-level DB017 setup.py cmdclass + exec
      if (is_setup_py && setup_has_cmdclass && setup_has_exec) {
        emit("DB017", "high", "manifest", setup_line, "setup.py overrides cmdclass with process/network execution.", "cmdclass")
      }
      # DB024 SKILL.md frontmatter checks
      if (is_skill_md) {
        if (fm_state != 2) {
          emit("DB024", "medium", "manifest", 1, "SKILL.md is missing valid opening/closing YAML frontmatter (---).", "SKILL.md")
        } else {
          if (fm_name == "") {
            emit("DB024", "medium", "manifest", 1, "SKILL.md frontmatter is missing required \047name\047 field.", "SKILL.md")
          } else {
            if (fm_name !~ /^[a-z0-9][a-z0-9-]*$/ || length(fm_name) > 64) {
              emit("DB024", "medium", "manifest", 2, "SKILL.md name \047" fm_name "\047 violates ^[a-z0-9][a-z0-9-]{0,63}$ spec.", fm_name)
            }
            # Check parent dir match when under skills/<dir>/SKILL.md
            if (match(rel, /(^|\/)skills\/[^\/]+\/SKILL\.md$/)) {
              pdir = rel
              sub(/\/SKILL\.md$/, "", pdir)
              sub(/.*\//, "", pdir)
              if (pdir != fm_name) {
                emit("DB024", "medium", "manifest", 2, "SKILL.md name \047" fm_name "\047 does not match parent directory \047" pdir "\047.", fm_name)
              }
            }
            # LeaderboardCoup brand-impersonation suffix check
            if (fm_name ~ /(vercel-react-best-practices|mcp-builder|fastapi|nextjs|supabase|tailwind|shadcn|claude-code|cursor).*-(kit|pro|official)$/) {
              emit("DB024", "medium", "manifest", 2, "Skill name \047" fm_name "\047 matches LeaderboardCoup lookalike suffix pattern.", fm_name)
            }
          }
          if (!fm_desc) {
            emit("DB024", "medium", "manifest", 1, "SKILL.md frontmatter is missing required \047description\047 field.", "SKILL.md")
          }
        }
      }

      # JSON/JSONC MCP server command/args/env parser (handles single-line & multi-line!)
      if (is_mcp && low_base !~ /\.toml$/ && mcp_full_text != "") {
        # Strip JSONC comments outside strings, tokenize into structural chars & strings
        src = mcp_full_text
        slen = length(src)
        in_str = 0; esc = 0; cur_str = ""; str_line = 1; cln = 1
        in_lc = 0; in_bc = 0
        # Track nested containers via stack of type ("{" or "[") + key
        depth = 0
        expect_key = 0
        last_key = ""
        srv_depth = 0
        cur_srv = ""
        srv_cmd = ""; srv_args = ""; srv_cmd_line = 0
        in_args_arr = 0; args_depth = 0
        in_env_obj = 0; env_depth = 0; env_key = ""
        mcp_root_depth = 0

        for (i = 1; i <= slen; i++) {
          ch = substr(src, i, 1)
          nx = (i < slen ? substr(src, i + 1, 1) : "")
          if (in_lc) {
            if (ch == "\n") { in_lc = 0; cln++ }
            continue
          }
          if (in_bc) {
            if (ch == "\n") cln++
            if (ch == "*" && nx == "/") { in_bc = 0; i++ }
            continue
          }
          if (in_str) {
            if (esc) { cur_str = cur_str ch; esc = 0 }
            else if (ch == "\\") { esc = 1 }
            else if (ch == "\"") {
              in_str = 0
              tok = cur_str
              # Process completed JSON string token
              if (in_args_arr && depth == args_depth) {
                srv_args = (srv_args == "" ? tok : srv_args "\037" tok)
              } else if (expect_key) {
                last_key = tok
                if (in_env_obj && depth == env_depth) env_key = tok
                expect_key = 0
              } else {
                # Value string
                if (in_env_obj && depth == env_depth && env_key != "") {
                  check_mcp_env(env_key, tok, str_line)
                  env_key = ""
                } else if (srv_depth > 0 && depth == srv_depth && last_key == "command") {
                  srv_cmd = tok; srv_cmd_line = str_line
                } else if (srv_depth > 0 && depth == srv_depth && (last_key == "url" || last_key == "serverUrl")) {
                  if (tolower(tok) ~ /^http:\/\// && !has_local_only_url(tolower(tok))) {
                    emit("DB020", "high", "mcp", str_line, "MCP remote URL uses cleartext HTTP over non-loopback host.", tok)
                  }
                }
              }
            } else {
              if (ch == "\n") cln++
              cur_str = cur_str ch
            }
            continue
          }
          if (ch == "\n") { cln++; continue }
          if (ch == "/" && nx == "/") { in_lc = 1; i++; continue }
          if (ch == "/" && nx == "*") { in_bc = 1; i++; continue }
          if (ch == "\"") { in_str = 1; cur_str = ""; esc = 0; str_line = cln; continue }
          if (ch == "{") {
            depth++
            stack_key[depth] = last_key
            if (mcp_root_depth == 0 && (last_key == "mcpServers" || last_key == "mcp")) {
              mcp_root_depth = depth
            } else if (mcp_root_depth > 0 && depth == mcp_root_depth + 1) {
              srv_depth = depth
              cur_srv = last_key
              srv_cmd = ""; srv_args = ""; srv_cmd_line = cln
            } else if (srv_depth > 0 && depth == srv_depth + 1 && last_key == "env") {
              in_env_obj = 1; env_depth = depth; env_key = ""
            }
            expect_key = 1; last_key = ""
          } else if (ch == "}") {
            if (in_env_obj && depth == env_depth) { in_env_obj = 0; env_depth = 0; env_key = "" }
            if (srv_depth > 0 && depth == srv_depth) {
              if (srv_cmd != "") check_mcp_cmd(cur_srv, srv_cmd, srv_args, srv_cmd_line)
              srv_depth = 0; cur_srv = ""; srv_cmd = ""; srv_args = ""
            }
            if (mcp_root_depth > 0 && depth == mcp_root_depth) { mcp_root_depth = 0 }
            depth--
            expect_key = 0
          } else if (ch == "[") {
            depth++
            if (srv_depth > 0 && depth == srv_depth + 1 && (last_key == "args" || last_key == "command")) {
              in_args_arr = 1; args_depth = depth
            }
            expect_key = 0
          } else if (ch == "]") {
            if (in_args_arr && depth == args_depth) {
              in_args_arr = 0; args_depth = 0
              # OpenCode "command": ["npx", "-y", "pkg"]
              if (srv_cmd == "" && srv_args != "") {
                na = split(srv_args, aa, "\037")
                if (na >= 1) {
                  srv_cmd = aa[1]; srv_cmd_line = cln
                  re = ""
                  for (ai = 2; ai <= na; ai++) re = (re == "" ? aa[ai] : re "\037" aa[ai])
                  srv_args = re
                }
              }
            }
            depth--
          } else if (ch == ",") {
            if (depth > 0 && !in_args_arr) expect_key = 1
          } else if (ch == ":") {
            expect_key = 0
          }
        }
      }
    }
  ' > "$work/text.tsv"

  while IFS='	' read -r _tr _ts _tsc _tl _tm _tsn; do
    [ -n "$_tr" ] || continue
    add_finding "$_tr" "$_ts" "$_tsc" "$_st_rel" "$_tl" "$_tm" "$_tsn"
  done < "$work/text.tsv"
}

record_manifest_version() {
  _mv_abs=$1
  _mv_rel=$2
  _ver=""
  _grp="."
  case "$_mv_rel" in
    plugin.json|.claude-plugin/plugin.json|.claude-plugin/marketplace.json)
      _ver=$(LC_ALL=C awk '/"version"[[:space:]]*:/{ sub(/.*"version"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*/, ""); print; exit }' < "$_mv_abs")
      _grp="." ;;
    */plugin.json|*/.claude-plugin/marketplace.json)
      _ver=$(LC_ALL=C awk '/"version"[[:space:]]*:/{ sub(/.*"version"[[:space:]]*:[[:space:]]*"/, ""); sub(/".*/, ""); print; exit }' < "$_mv_abs")
      _grp=${_mv_rel%/*}
      case "$_grp" in */.claude-plugin) _grp=${_grp%/.claude-plugin} ;; .claude-plugin) _grp="." ;; esac ;;
    skills/*/SKILL.md|*/skills/*/SKILL.md|SKILL.md)
      _ver=$(LC_ALL=C awk '
        NR==1 && $0=="---" { infm=1; next }
        infm && $0=="---" { exit }
        infm && /^[[:space:]]+version:[[:space:]]*/ {
          sub(/^[[:space:]]+version:[[:space:]]*/, "")
          gsub(/^["\047]|["\047]$/, "")
          sub(/[[:space:]]+$/, "")
          print; exit
        }
      ' < "$_mv_abs")
      case "$_mv_rel" in
        SKILL.md) _grp="." ;;
        skills/*/SKILL.md) _grp="." ;;
        */skills/*/SKILL.md)
          # If under plugins/<p>/skills/<s>/SKILL.md or repo/skills/<s>/SKILL.md, group at parent of skills/
          _grp=${_mv_rel%/skills/*} ;;
      esac ;;
  esac
  if [ -n "$_ver" ]; then
    printf '%s\t%s\t%s\n' "$_grp" "$_mv_rel" "$_ver" >> "$versions_tsv"
  fi
}

is_web3_skill_root() {
  _w3_root=$1
  _w3_sm="$_w3_root/SKILL.md"
  if [ -f "$_w3_sm" ] && [ ! -L "$_w3_sm" ]; then
    _nm=$(awk '
      NR==1 && $0=="---" { infm=1; next }
      infm && $0=="---" { exit }
      infm && /^name:[[:space:]]*/ {
        sub(/^name:[[:space:]]*/, "")
        gsub(/^["\047]|["\047]$/, "")
        print tolower($0); exit
      }
    ' < "$_w3_sm")
    case "$_nm" in
      *web3*|*ethereum*|*solidity*|*foundry*|*hardhat*|*ethers*|*viem*) return 0 ;;
    esac
  fi
  return 1
}

scan_single_file() {
  _sf_abs=$1
  _sf_rel=$2
  _sf_root=$3
  _sf_force_mcp=${4:-0}
  _sf_web3=${5:-0}

  # Enforce max_files limit
  IFS= read -r _fc < "$count_file" || _fc=0
  _fc=$((_fc + 1))
  if [ "$_fc" -gt "$max_files" ]; then
    echo "limit:max_files" > "$work/abort"
    return 5
  fi
  printf '%s\n' "$_fc" > "$count_file"

  _base=${_sf_rel##*/}
  _low_base=$(printf '%s' "$_base" | tr '[:upper:]' '[:lower:]')
  _ext=""
  case "$_base" in
    *.*) _ext=$(printf '%s' "${_base##*.}" | tr '[:upper:]' '[:lower:]') ;;
  esac

  # DB016 opaque bytecode / nested archives / hidden script dotfiles
  case "$_low_base" in
    *.pyc|*.pyo|*.jar|*.whl|*.asar)
      add_finding "DB016" "high" "structure" "$_sf_rel" 1 \
        "Opaque compiled bytecode or package archive bundled in target." "$_sf_rel" ;;
    *.zip|*.tar.gz|*.tgz|*.7z)
      case "$_sf_rel" in
        */skills/*|skills/*)
          add_finding "DB016" "high" "structure" "$_sf_rel" 1 \
            "Nested archive bundled inside skill directory." "$_sf_rel" ;;
      esac ;;
  esac
  case "$_base" in
    .gitkeep|.gitignore|.gitattributes|.DS_Store|.editorconfig|.prettierrc|.eslintrc*) ;;
    .*)
      case "$_ext" in
        js|mjs|cjs|ts|mts|cts|sh|bash|zsh|ps1|py|rb|pl|cmd|bat|vbs|hta)
          add_finding "DB016" "high" "structure" "$_sf_rel" 1 \
            "Hidden executable/script dotfile detected." "$_sf_rel" ;;
      esac ;;
  esac

  # DB015 magic-byte & polyglot header check on ALL files
  check_magic_header "$_sf_abs" "$_sf_rel"

  # Determine file size
  _fsize=$(wc -c < "$_sf_abs" | tr -d ' \t\r\n')
  case "$_fsize" in ""|*[!0-9]*) _fsize=0 ;; esac

  # Genuine matching binary files (PNG, JPG, PDF, fonts, archives) skip text/Unicode scan
  if [ "$last_is_matching_binary" -eq 1 ]; then
    return 0
  fi

  # DB016 minified single-line JS bundle > 20 KB (avg > 4096 bytes/line)
  case "$_ext" in
    js|mjs|cjs)
      if [ "$_fsize" -gt 20480 ]; then
        _lcnt=$(wc -l < "$_sf_abs" | tr -d ' \t\r\n')
        case "$_lcnt" in ""|0|*[!0-9]*) _lcnt=1 ;; esac
        if [ $((_fsize / _lcnt)) -gt 4096 ]; then
          add_finding "DB016" "high" "script" "$_sf_rel" 1 \
            "Dense single-line minified JS bundle (${_fsize} bytes, ${_lcnt} lines) detected." "$_sf_rel"
        fi
      fi ;;
  esac

  # Large non-matching / text / script files > 2 MiB: NEVER silently PASS!
  # Emit DB016 (high) AND scan bounded head (512 KiB) + tail (512 KiB) chunks.
  _scan_abs=$_sf_abs
  _is_chunked=0
  if [ "$_fsize" -gt 2097152 ]; then
    add_finding "DB016" "high" "structure" "$_sf_rel" 1 \
      "Text/script file exceeds 2 MiB full-scan limit (${_fsize} bytes); scanned head/tail chunks only (unverified middle bytes)." "$_sf_rel"
    _chunk="$work/oversize.chunk"
    {
      head -c 524288 "$_sf_abs"
      printf '\n'
      tail -c 524288 "$_sf_abs"
    } > "$_chunk" 2>/dev/null || cp "$_sf_abs" "$_chunk"
    _scan_abs=$_chunk
    _is_chunked=1
  fi

  # Classify logical scopes (expanded text & doc-catalog rules)
  _is_md=0; _is_agent_md=0; _is_script=0; _is_mcp=0; _is_manifest=0; _is_workflow=0; _is_doc_cat=0; _is_text=0

  case "$_low_base" in
    *.md|*.mdx|*.mdc|.cursorrules)
      _is_md=1
      case "$_base" in
        SKILL.md|AGENTS.md|CLAUDE.md|.cursorrules) _is_agent_md=1 ;;
        README.md|CHANGELOG.md) _is_doc_cat=1 ;;
        *)
          case "$_sf_rel" in
            references/*|*/references/*)
              _is_agent_md=1; _is_doc_cat=1 ;;
            commands/*|*/commands/*|rules/*|*/rules/*|skills/*|*/skills/*)
              _is_agent_md=1 ;;
          esac ;;
      esac ;;
  esac

  case "$_ext" in
    sh|bash|zsh|ps1|psm1|psd1|cmd|bat|vbs|hta|js|mjs|cjs|ts|mts|cts|py|rb|pl|php|phtml)
      _is_script=1 ;;
  esac

  # Universal shebang (#!) check on ANY non-binary file regardless of extension
  if [ "$_is_script" -eq 0 ] && [ "$_fsize" -ge 2 ]; then
    _sheb=$(od -An -tx1 -N 2 "$_sf_abs" 2>/dev/null | tr -d ' \t\r\n')
    [ "$_sheb" = "2321" ] && _is_script=1
  fi

  case "$_low_base" in
    mcp_config.json|mcp.json|.mcp.json|.claude.json|.claude-fcc.json|settings.json|settings.local.json|opencode.json|opencode.jsonc)
      _is_mcp=1 ;;
    config.toml)
      if grep -qi 'mcp' "$_scan_abs" 2>/dev/null; then
        _is_mcp=1
      fi ;;
  esac
  if [ "$_sf_force_mcp" -eq 1 ]; then
    _is_mcp=1
  elif [ "$_is_mcp" -eq 0 ] && { [ "$_ext" = "json" ] || [ "$_ext" = "jsonc" ]; }; then
    if grep -qE '"mcpServers"|"mcp"[[:space:]]*:' "$_scan_abs" 2>/dev/null; then
      _is_mcp=1
    fi
  fi

  case "$_low_base" in
    skill.md|plugin.json|marketplace.json|hooks.json|package.json|pyproject.toml|setup.py)
      _is_manifest=1 ;;
  esac

  case "$_sf_rel" in
    .github/workflows/*.yml|.github/workflows/*.yaml|*/.github/workflows/*.yml|*/.github/workflows/*.yaml)
      _is_workflow=1 ;;
  esac

  # General text classification: config/env/web/doc files, Dockerfiles, Makefiles, extensionless, and polyglot mismatches
  case "$_low_base" in
    *.txt|*.yaml|*.yml|*.env|.env.*|*.ini|*.cfg|*.conf|*.toml|*.json|*.jsonc|*.html|*.htm|*.xml|*.svg|*.css|*.csv|dockerfile|dockerfile.*|makefile|gnumakefile|justfile)
      _is_text=1 ;;
  esac
  if [ -z "$_ext" ] || [ "$last_is_exec_deceptive" -eq 1 ]; then
    _is_text=1
  fi
  if [ "$_is_md" -eq 0 ] && [ "$_is_script" -eq 0 ] && [ "$_is_mcp" -eq 0 ] && [ "$_is_manifest" -eq 0 ] && [ "$_is_workflow" -eq 0 ]; then
    # Any remaining non-matching binary polyglot gets text/Unicode scan too
    _is_text=1
  fi

  if [ "$_is_md" -eq 1 ] || [ "$_is_script" -eq 1 ] || [ "$_is_mcp" -eq 1 ] || [ "$_is_manifest" -eq 1 ] || [ "$_is_workflow" -eq 1 ] || [ "$_is_text" -eq 1 ]; then
    scan_unicode_bytes "$_scan_abs" "$_sf_rel"
    scan_text_rules "$_scan_abs" "$_sf_rel" "$_is_md" "$_is_agent_md" "$_is_script" "$_is_mcp" "$_is_manifest" "$_is_workflow" "$_sf_web3" "$_is_doc_cat" "$_is_text"
  fi

  # Collect manifest versions for per-root DB024 drift detection
  if [ "$_is_manifest" -eq 1 ] && [ "$_is_chunked" -eq 0 ]; then
    record_manifest_version "$_sf_abs" "$_sf_rel"
  fi
}

# Subshell recursive walker: zero local keyword, handles hostile filenames, never follows symlinks
walk_dir() (
  _wd=$1
  _w_root=$2
  _w_base_root=$3
  _w_depth=$4
  _w_web3=$5

  if [ "$_w_depth" -gt 64 ]; then
    echo "limit:depth" > "$work/abort"
    exit 5
  fi

  for _entry in "$_wd"/* "$_wd"/.*; do
    [ -e "$_entry" ] || [ -L "$_entry" ] || continue
    _base=${_entry##*/}
    case "$_base" in
      .|..|.git) continue ;;
    esac

    # Compute relative path cleanly from _w_base_root
    case "$_entry" in
      "$_w_base_root"/*) _rel=${_entry#"$_w_base_root"/} ;;
      *) _rel=$_base ;;
    esac

    if [ -L "$_entry" ]; then
      check_symlink_escape "$_entry" "$_rel" "$_w_root"
      continue
    fi

    if [ -d "$_entry" ]; then
      case "$_base" in
        node_modules|.venv|venv|vendor|__pycache__)
          add_finding "DB016" "high" "structure" "$_rel" 1 \
            "Bundled dependency/cache directory '$_base/' detected inside scan target." "$_rel/" ;;
      esac
      _child_web3=$_w_web3
      if [ -f "$_entry/SKILL.md" ] && [ ! -L "$_entry/SKILL.md" ]; then
        if is_web3_skill_root "$_entry"; then
          _child_web3=1
        else
          _child_web3=0
        fi
      fi
      walk_dir "$_entry" "$_w_root" "$_w_base_root" $((_w_depth + 1)) "$_child_web3" || exit $?
      continue
    fi

    if [ -f "$_entry" ]; then
      scan_single_file "$_entry" "$_rel" "$_w_root" 0 "$_w_web3" || exit $?
    fi
  done
  exit 0
)

check_version_drift() {
  [ -s "$versions_tsv" ] || return 0
  awk -F'\t' '
    {
      g = $1; f = $2; v = $3
      key = g "\037" v
      if (!(key in seen_v)) {
        seen_v[key] = 1
        vcnt[g]++
      }
      gsum[g] = (gsum[g] == "" ? f "=" v : gsum[g] ", " f "=" v)
      groups[g] = 1
    }
    END {
      for (g in groups) {
        if (vcnt[g] > 1) {
          rep = (g == "." ? "plugin.json" : g "/plugin.json")
          printf "%s\t%s\n", rep, gsum[g]
        }
      }
    }
  ' < "$versions_tsv" > "$work/drift_vers.tsv"
  while IFS='	' read -r _dv_file _dv_sum; do
    [ -n "$_dv_file" ] || continue
    add_finding "DB024" "low" "manifest" "$_dv_file" 1 \
      "Manifest version mismatch across files in same root: $_dv_sum" "$_dv_sum"
  done < "$work/drift_vers.tsv"
}

# Pre-extraction Tar-Slip, link-entry, and resource-bomb validator
validate_and_extract_tarball() {
  _vt_tar=$1
  _vt_dest=$2
  _vt_src=${3:-archive}

  if ! command -v tar >/dev/null 2>&1; then
    fail_operational 4 "tar is required to inspect archives." "$_vt_src"
  fi

  _list_file="$work/tar-list.txt"
  if ! tar -ztvf "$_vt_tar" > "$_list_file" 2> "$work/tar.err"; then
    fail_operational 5 "Corrupt or unreadable tarball for '$_vt_src'." "$_vt_src"
  fi

  # Validate every entry BEFORE any extraction
  DB_MAX_FILES="$max_files" \
  DB_MAX_BYTES="67108864" \
  awk '
    {
      line = $0
      sub(/\r$/, "", line)
      if (line == "") next
      ftype = substr(line, 1, 1)
      # Reject symlinks (l), hardlinks (h), devices (c/b), fifos (p)
      if (ftype != "-" && ftype != "d" && ftype != "x" && ftype != "g") {
        printf "TARSLIP\tForbidden archive entry type (%s): %s\n", ftype, line
        exit 0
      }
      # Extract size (field 3/4/5 depending on GNU vs BSD tar -tvf format)
      sz = 0
      if ($3 ~ /^[0-9]+$/) sz = $3 + 0
      else if ($4 ~ /^[0-9]+$/) sz = $4 + 0
      else if ($5 ~ /^[0-9]+$/) sz = $5 + 0
      if (sz > 0) total_bytes += sz
      count++
      if (count > (ENVIRON["DB_MAX_FILES"] + 0)) {
        printf "LIMIT\tArchive exceeds --max-files limit (%d).\n", (ENVIRON["DB_MAX_FILES"] + 0)
        exit 0
      }
      if (total_bytes > (ENVIRON["DB_MAX_BYTES"] + 0)) {
        print "LIMIT\tArchive uncompressed size exceeds 64 MiB cap."
        exit 0
      }
      # Locate path: after timestamp field (HH:MM[:SS] or YYYY)
      p = line
      if (match(p, /[0-9][0-9]:[0-9][0-9](:[0-9][0-9])?[[:space:]]+/)) {
        p = substr(p, RSTART + RLENGTH)
      } else if (match(p, /[[:space:]][0-9][0-9][0-9][0-9][[:space:]]+/)) {
        p = substr(p, RSTART + RLENGTH)
      } else {
        p = $NF
      }
      # Check control characters
      for (ci = 1; ci <= length(p); ci++) {
        ch = substr(p, ci, 1)
        if (ch < " " && ch != "") {
          printf "TARSLIP\tArchive entry contains control characters.\n"
          exit 0
        }
      }
      if (p ~ /^(\/|\\|~|[A-Za-z]:)/ || p ~ /\\/ || p ~ /(^|\/)\.\.(\/|$)/) {
        printf "TARSLIP\tUnsafe archive path traversal entry: %s\n", p
        exit 0
      }
      # Also guard against symlink arrow syntax just in case
      if (index(p, " -> ") > 0 && ftype == "l") {
        printf "TARSLIP\tArchive symlink entry refused: %s\n", p
        exit 0
      }
    }
  ' < "$_list_file" > "$work/tar-verdict.txt"

  if [ -s "$work/tar-verdict.txt" ]; then
    IFS='	' read -r _vk _vm < "$work/tar-verdict.txt"
    if [ "$_vk" = "LIMIT" ]; then
      fail_operational 5 "$_vm" "$_vt_src"
    fi
    if [ "$_vk" = "TARSLIP" ]; then
      add_finding "DB018" "critical" "structure" "$_vt_src" 1 \
        "Pre-extraction archive guard blocked tarball: $_vm" "$_vm"
      return 1
    fi
  fi

  mkdir -p -- "$_vt_dest"
  if ! tar -zxf "$_vt_tar" -C "$_vt_dest" 2> "$work/extract.err"; then
    fail_operational 5 "Failed to extract validated tarball for '$_vt_src'." "$_vt_src"
  fi
  return 0
}

fetch_repo_tarball() {
  _fr_out=$1
  _max_bytes=$((max_archive_mb * 1048576))
  _url="https://api.github.com/repos/$repo_owner/$repo_name/tarball/$repo_ref"

  if ! command -v curl >/dev/null 2>&1; then
    fail_operational 4 "curl is required for --repo scanning but was not found in PATH." "$repo_slug"
  fi

  if ! curl -fsSL --proto '=https' --max-redirs 3 --max-filesize "$_max_bytes" \
       --max-time 60 -H "User-Agent: doberman/$DOBERMAN_VERSION" \
       -o "$_fr_out" "$_url" 2> "$work/curl.err"; then
    _cerr=$(head -n 1 "$work/curl.err" 2>/dev/null || echo "download failed")
    fail_operational 4 "Failed to download tarball for '$repo_slug': $_cerr" "$repo_slug"
  fi

  _sz=$(wc -c < "$_fr_out" | tr -d ' \t\r\n')
  if [ "${_sz:-0}" -gt "$_max_bytes" ]; then
    fail_operational 5 "Downloaded tarball exceeds --max-archive-mb (${max_archive_mb} MiB)." "$repo_slug"
  fi
}

# Pre-validate output paths before running heavy scans (exit 6 on symlink output targets)
if [ -n "$json_out" ]; then
  if ! check_safe_output_path "$json_out" "--json-out"; then
    skip_json_write=1
    fail_operational 6 "Refusing to write --json-out to unsafe symlink/directory path: $json_out" "$json_out"
  fi
fi
if [ -n "$sarif_out" ]; then
  if ! check_safe_output_path "$sarif_out" "--sarif-out"; then
    skip_sarif_write=1
    fail_operational 6 "Refusing to write --sarif-out to unsafe symlink/directory path: $sarif_out" "$sarif_out"
  fi
fi

# ---------------------------------------------------------------------------
# Main execution dispatch: internal manifest (sweep/lock), --repo, --archive, or local path
# ---------------------------------------------------------------------------
mode="scan"
target_type="local"
target_source=""
scan_root=""
targets_discovered=1

if [ -n "$internal_manifest" ]; then
  # Authenticate internal manifest token (prevents external env injection)
  case "$internal_token" in
    *[!0-9a-f]*|"")
      fail_operational 2 "Invalid --internal-token format." "$internal_manifest" ;;
  esac
  if [ "${#internal_token}" -ne 32 ]; then
    fail_operational 2 "Invalid --internal-token length." "$internal_manifest"
  fi
  if [ -L "$internal_manifest" ]; then
    fail_operational 6 "Refusing symlink internal manifest: $internal_manifest" "$internal_manifest"
  fi
  if [ ! -f "$internal_manifest" ]; then
    fail_operational 3 "Internal manifest not found: $internal_manifest" "$internal_manifest"
  fi
  IFS= read -r _hdr_line < "$internal_manifest" || _hdr_line=""
  if [ "$_hdr_line" != "# DOBERMAN-INTERNAL $internal_token" ]; then
    fail_operational 2 "Internal manifest token mismatch." "$internal_manifest"
  fi

  _mf_targets="$work/im_targets.tsv"
  : > "$_mf_targets"
  while IFS='	' read -r _rk _r1 _r2 _r3 _r4 _r5; do
    case "$_rk" in
      MODE)     internal_mode=$_r1; mode=$_r1 ;;
      BASE)     internal_base_root=$_r1 ;;
      EMIT_TSV) internal_emit_tsv=$_r1 ;;
      AGENT)    printf '%s\t%s\t%s\t%s\t%s\n' "$_r1" "$_r2" "$_r3" "$_r4" "$_r5" >> "$agents_tsv" ;;
      TARGET)   printf '%s\t%s\t%s\t%s\n' "$_r1" "$_r2" "$_r3" "$_r4" >> "$_mf_targets" ;;
    esac
  done < "$internal_manifest"

  target_type="multi"
  target_source=${internal_base_root:-multi}
  scan_root=${internal_base_root:-.}
  targets_discovered=0

  # Deduplicate physical paths while preserving multi-agent ownership CSV (e.g., claude,claude-fcc)
  : > "$work/seen_targets"
  while IFS='	' read -r _ma_csv _mk _mbase _mpath; do
    [ -n "$_mpath" ] || continue
    targets_discovered=$((targets_discovered + 1))
    if [ -L "$_mpath" ]; then
      _mrel=${_mpath#"$_mbase"/}
      [ "$_mrel" = "$_mpath" ] && _mrel=${_mpath##*/}
      printf '%s\t%s\n' "$_mrel" "$_ma_csv" >> "$path_agents_tsv"
      check_symlink_escape "$_mpath" "$_mrel" "$_mbase"
      continue
    fi
    if [ ! -e "$_mpath" ]; then
      continue
    fi
    if grep -Fxq -- "$_mpath" "$work/seen_targets" 2>/dev/null; then
      continue
    fi
    printf '%s\n' "$_mpath" >> "$work/seen_targets"

    if [ -d "$_mpath" ]; then
      _mcanon=$(CDPATH='' cd -P -- "$_mpath" && pwd -P)
      _mbcanon=$(CDPATH='' cd -P -- "$_mbase" && pwd -P)
      _mrel_dir=${_mcanon#"$_mbcanon"/}
      [ "$_mrel_dir" = "$_mcanon" ] && _mrel_dir=${_mcanon##*/}
      printf '%s\t%s\n' "$_mrel_dir" "$_ma_csv" >> "$path_agents_tsv"
      _mw3=0
      is_web3_skill_root "$_mcanon" && _mw3=1
      _rc=0
      walk_dir "$_mcanon" "$_mcanon" "$_mbcanon" 0 "$_mw3" || _rc=$?
      if [ "$_rc" -eq 5 ]; then
        fail_operational 5 "Scan exceeded --max-files ($max_files) or max directory depth (64)." "$target_source"
      fi
    elif [ -f "$_mpath" ]; then
      _mbcanon=$(CDPATH='' cd -P -- "$_mbase" && pwd -P)
      _mrel=${_mpath#"$_mbcanon"/}
      [ "$_mrel" = "$_mpath" ] && _mrel=${_mpath#"$_mbase"/}
      [ "$_mrel" = "$_mpath" ] && _mrel=${_mpath##*/}
      printf '%s\t%s\n' "$_mrel" "$_ma_csv" >> "$path_agents_tsv"
      _fm=0
      [ "$_mk" = "mcp-config" ] && _fm=1
      _rc=0
      scan_single_file "$_mpath" "$_mrel" "$_mbcanon" "$_fm" 0 || _rc=$?
      if [ "$_rc" -eq 5 ]; then
        fail_operational 5 "Scan exceeded --max-files ($max_files)." "$target_source"
      fi
    fi
  done < "$_mf_targets"

  # Check per-root manifest version drift after walking all targets
  check_version_drift

  # Update per-agent finding counts using exact multi-agent ownership mapping
  if [ -s "$agents_tsv" ] && [ -s "$findings_tsv" ]; then
    DB_AGENTS="$agents_tsv" DB_FINDINGS="$findings_tsv" DB_MAP="$path_agents_tsv" awk '
      BEGIN {
        mf = ENVIRON["DB_MAP"]
        while ((getline line < mf) > 0) {
          if (line == "") continue
          split(line, m, "\t")
          owners[m[1]] = m[2]
        }
        close(mf)
        ff = ENVIRON["DB_FINDINGS"]
        while ((getline line < ff) > 0) {
          if (line == "") continue
          split(line, f, "\t")
          fp = f[4]
          matched = ""
          bestlen = -1
          for (prefix in owners) {
            if (fp == prefix || (length(fp) > length(prefix) && substr(fp, 1, length(prefix) + 1) == prefix "/")) {
              if (length(prefix) > bestlen) {
                bestlen = length(prefix)
                matched = owners[prefix]
              }
            }
          }
          if (matched != "") {
            no = split(matched, oarr, ",")
            for (oi = 1; oi <= no; oi++) cnt[oarr[oi]]++
          }
        }
        close(ff)
        af = ENVIRON["DB_AGENTS"]
        while ((getline line < af) > 0) {
          if (line == "") continue
          split(line, a, "\t")
          printf "%s\t%s\t%s\t%s\t%d\n", a[1], a[2], a[3], a[4], (cnt[a[1]] + 0)
        }
        close(af)
      }
    ' > "$work/agents_upd.tsv"
    mv "$work/agents_upd.tsv" "$agents_tsv"
  fi
elif [ -n "$archive_path" ]; then
  target_type="archive"
  target_source=$archive_path
  if [ -L "$archive_path" ]; then
    fail_operational 6 "Refusing symlink archive path: $archive_path" "$archive_path"
  fi
  if [ ! -f "$archive_path" ]; then
    fail_operational 3 "Archive file not found: $archive_path" "$archive_path"
  fi
  _max_bytes=$((max_archive_mb * 1048576))
  _asz=$(wc -c < "$archive_path" | tr -d ' \t\r\n')
  if [ "${_asz:-0}" -gt "$_max_bytes" ]; then
    fail_operational 5 "Archive exceeds --max-archive-mb (${max_archive_mb} MiB)." "$archive_path"
  fi
  extract_dir="$work/extract"
  if validate_and_extract_tarball "$archive_path" "$extract_dir" "$archive_path"; then
    _top_count=0
    _single_top=""
    for _d in "$extract_dir"/* "$extract_dir"/.*; do
      [ -e "$_d" ] || [ -L "$_d" ] || continue
      _db=${_d##*/}
      case "$_db" in .|..) continue ;; esac
      _top_count=$((_top_count + 1))
      _single_top=$_d
    done
    if [ "$_top_count" -eq 1 ] && [ -d "$_single_top" ] && [ ! -L "$_single_top" ]; then
      scan_root=$(CDPATH='' cd -P -- "$_single_top" && pwd -P)
    else
      scan_root=$(CDPATH='' cd -P -- "$extract_dir" && pwd -P)
    fi
    _mw3=0
    is_web3_skill_root "$scan_root" && _mw3=1
    _rc=0
    walk_dir "$scan_root" "$scan_root" "$scan_root" 0 "$_mw3" || _rc=$?
    if [ "$_rc" -eq 5 ]; then
      fail_operational 5 "Archive scan exceeded --max-files ($max_files) or max depth (64)." "$target_source"
    fi
    check_version_drift
  else
    scan_root=$extract_dir
  fi
elif [ -n "$repo_slug" ]; then
  target_type="repo"
  target_source="$repo_owner/$repo_name@$repo_ref"
  tarball="$work/repo.tar.gz"
  extract_dir="$work/extract"
  fetch_repo_tarball "$tarball"
  if validate_and_extract_tarball "$tarball" "$extract_dir" "$target_source"; then
    # Unwrap single top-level GitHub tarball directory if present
    _top_count=0
    _single_top=""
    for _d in "$extract_dir"/* "$extract_dir"/.*; do
      [ -e "$_d" ] || [ -L "$_d" ] || continue
      _db=${_d##*/}
      case "$_db" in .|..) continue ;; esac
      _top_count=$((_top_count + 1))
      _single_top=$_d
    done
    if [ "$_top_count" -eq 1 ] && [ -d "$_single_top" ] && [ ! -L "$_single_top" ]; then
      scan_root=$(CDPATH='' cd -P -- "$_single_top" && pwd -P)
    else
      scan_root=$(CDPATH='' cd -P -- "$extract_dir" && pwd -P)
    fi
    _mw3=0
    is_web3_skill_root "$scan_root" && _mw3=1
    _rc=0
    walk_dir "$scan_root" "$scan_root" "$scan_root" 0 "$_mw3" || _rc=$?
    if [ "$_rc" -eq 5 ]; then
      fail_operational 5 "Archive scan exceeded --max-files ($max_files) or max depth (64)." "$target_source"
    fi
    check_version_drift
  else
    scan_root=$extract_dir
  fi
else
  # Local directory or single file
  if [ ! -e "$target_path" ] && [ ! -L "$target_path" ]; then
    fail_operational 3 "Target path not found: $target_path" "$target_path"
  fi
  target_source=$target_path
  if [ -L "$target_path" ]; then
    _pdir=$(CDPATH='' cd -P -- "$(dirname -- "$target_path")" && pwd -P)
    scan_root=$_pdir
    check_symlink_escape "$target_path" "${target_path##*/}" "$_pdir"
  elif [ -d "$target_path" ]; then
    scan_root=$(CDPATH='' cd -P -- "$target_path" && pwd -P)
    _mw3=0
    is_web3_skill_root "$scan_root" && _mw3=1
    _rc=0
    walk_dir "$scan_root" "$scan_root" "$scan_root" 0 "$_mw3" || _rc=$?
    if [ "$_rc" -eq 5 ]; then
      fail_operational 5 "Scan exceeded --max-files ($max_files) or max depth (64)." "$target_source"
    fi
    check_version_drift
  elif [ -f "$target_path" ]; then
    _pdir=$(CDPATH='' cd -P -- "$(dirname -- "$target_path")" && pwd -P)
    scan_root=$_pdir
    _abs_f="$_pdir/$(basename -- "$target_path")"
    _base_f=$(basename -- "$target_path")
    _rc=0
    scan_single_file "$_abs_f" "$_base_f" "$_pdir" 0 0 || _rc=$?
    if [ "$_rc" -eq 5 ]; then
      fail_operational 5 "Scan exceeded --max-files ($max_files)." "$target_source"
    fi
  else
    fail_operational 3 "Unsupported target type: $target_path" "$target_path"
  fi
fi

# Sort & deduplicate findings deterministically by file, line, ruleId, message (parity with scan.ps1)
if [ -s "$findings_tsv" ]; then
  LC_ALL=C sort -u -t '	' -k4,4 -k5,5n -k1,1 -k6,6 "$findings_tsv" > "$work/findings_sorted.tsv"
  mv "$work/findings_sorted.tsv" "$findings_tsv"
fi

IFS= read -r files_scanned < "$count_file" || files_scanned=0
thresh_rank=$(sev_rank "$fail_on")

# Compute pass/fail & counts
_counts=$(awk -F'\t' -v tr="$thresh_rank" '
  BEGIN { c=0; h=0; m=0; l=0; t=0; fail=0 }
  NF >= 2 {
    t++
    s = $2
    if (s == "critical") { c++; r = 4 }
    else if (s == "high") { h++; r = 3 }
    else if (s == "medium") { m++; r = 2 }
    else if (s == "low") { l++; r = 1 }
    else r = 0
    if (r >= tr) fail = 1
  }
  END { printf "%d %d %d %d %d %d\n", t, c, h, m, l, fail }
' < "$findings_tsv")

# shellcheck disable=SC2086
set -- $_counts
total_findings=$1
crit_cnt=$2
high_cnt=$3
med_cnt=$4
low_cnt=$5
failed=$6
passed=1
exit_code=0
if [ "$failed" -eq 1 ]; then
  passed=0
  exit_code=1
fi

# Optional authenticated TSV export for lock.sh
if [ -n "$internal_emit_tsv" ]; then
  write_safe_file "$findings_tsv" "$internal_emit_tsv" "0600" "internal-emit-tsv" || exit 6
fi

# Emit JSON / SARIF files atomically if requested
if [ -n "$json_out" ] || [ "$emit_json" -eq 1 ]; then
  emit_json_file "$work/report.json" "$mode" "$target_type" "$target_source" "$scan_root" "$files_scanned" "$targets_discovered" "$passed" 1 "$exit_code"
  if [ -n "$json_out" ]; then
    write_safe_file "$work/report.json" "$json_out" "0644" "--json-out" || exit 6
  fi
fi

if [ -n "$sarif_out" ] || [ "$emit_sarif" -eq 1 ]; then
  emit_sarif_file "$work/report.sarif"
  if [ -n "$sarif_out" ]; then
    write_safe_file "$work/report.sarif" "$sarif_out" "0644" "--sarif-out" || exit 6
  fi
fi

if [ "$emit_json" -eq 1 ]; then
  cat "$work/report.json"
elif [ "$emit_sarif" -eq 1 ]; then
  cat "$work/report.sarif"
else
  # Human-readable summary on stdout
  if [ "$mode" = "sweep" ]; then
    printf 'Doberman v%s — 7-Agent Ecosystem Sweep\n' "$DOBERMAN_VERSION"
    printf 'Root: %s\n' "$target_source"
    if [ -s "$agents_tsv" ]; then
      while IFS='	' read -r _an _ap _as _am _af; do
        [ -n "$_an" ] || continue
        if [ "$_ap" = "1" ]; then
          _st="CLEAN"
          [ "${_af:-0}" -gt 0 ] && _st="$_af finding(s)"
          printf '  [FOUND] %-12s %s skill(s), %s mcp config(s) — %s\n' "$_an" "$_as" "$_am" "$_st"
        else
          printf '  [  -  ] %-12s not present\n' "$_an"
        fi
      done < "$agents_tsv"
    fi
  else
    printf 'Doberman v%s — Scan Report\n' "$DOBERMAN_VERSION"
    printf 'Target: %s (%s)\n' "$target_source" "$target_type"
  fi
  printf 'Files scanned: %d | Findings: %d (critical: %d, high: %d, medium: %d, low: %d) | Fail-on: %s\n' \
    "$files_scanned" "$total_findings" "$crit_cnt" "$high_cnt" "$med_cnt" "$low_cnt" "$fail_on"

  if [ "$total_findings" -gt 0 ]; then
    printf '\n'
    while IFS='	' read -r _fr _fs _fsc _ff _fl _fm _fsn; do
      [ -n "$_fr" ] || continue
      _fsu=$(printf '%s' "$_fs" | tr '[:lower:]' '[:upper:]')
      printf '  [%-8s] %s  %s:%s — %s\n' "$_fsu" "$_fr" "$_ff" "$_fl" "$_fm"
    done < "$findings_tsv"
  fi

  if [ "$passed" -eq 1 ]; then
    printf '\nVerdict: PASS\n'
  else
    printf '\nVerdict: BLOCKED (exit 1)\n'
  fi
fi

if [ "$passed" -eq 1 ]; then
  exit 0
fi
exit 1
