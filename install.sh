#!/bin/sh
# Universal zero-dependency installer for Doberman by Maulanahb v0.1.1 (Linux/macOS/WSL).
# Usage: ./install.sh [--target all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents]
#                     [--project [<dir>]] [--home-root <dir>] [--force|--backup] [--uninstall]
set -eu

usage() {
  cat <<'EOF'
Usage: ./install.sh [--target all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents] [--project [<dir>]] [--home-root <dir>] [--force|--backup] [--uninstall]

Options:
  --target <name>     Agent target (default: all)
  --project [<dir>]   Install into project-local .agents + .claude (or selected agent)
  --home-root <dir>   Override home directory (or DOBERMAN_HOME_ROOT env)
  --force             Overwrite existing installation atomically via staging dir
  --backup            Move existing installation to doberman.bak.<YYYYMMDDHHMMSS> before installing
  --uninstall         Remove installation (refuses symlinks with exit 6)
  -h, --help          Show this help and exit 0
EOF
}

need_arg() {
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

target=all
project=0
project_dir=""
home_root=${DOBERMAN_HOME_ROOT:-${HOME:-}}
uninstall=0
force=0
backup=0

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      need_arg "$#" "${2:-}" "$1"
      target=$2
      shift 2 ;;
    --target=*)
      target=${1#*=}
      if [ -z "$target" ]; then
        echo "Error: option '--target' requires a value." >&2
        usage >&2
        exit 2
      fi
      shift ;;
    --home-root)
      need_arg "$#" "${2:-}" "$1"
      home_root=$2
      shift 2 ;;
    --home-root=*)
      home_root=${1#*=}
      if [ -z "$home_root" ]; then
        echo "Error: option '--home-root' requires a value." >&2
        usage >&2
        exit 2
      fi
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
      if [ -z "$project_dir" ]; then
        echo "Error: option '--project' requires a directory path." >&2
        usage >&2
        exit 2
      fi
      shift ;;
    --force) force=1; shift ;;
    --backup) backup=1; shift ;;
    --uninstall) uninstall=1; shift ;;
    -h|--help)
      usage
      exit 0 ;;
    --) shift; break ;;
    -*)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 2 ;;
    *)
      echo "Error: unexpected argument '$1'" >&2
      usage >&2
      exit 2 ;;
  esac
done

if [ $# -gt 0 ]; then
  echo "Error: unexpected argument '$1'" >&2
  usage >&2
  exit 2
fi

if [ "$force" -eq 1 ] && [ "$backup" -eq 1 ]; then
  echo "Error: --force and --backup are mutually exclusive." >&2
  exit 2
fi

repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
src="$repo_dir/skills/doberman"
if [ "$uninstall" -ne 1 ] && [ ! -f "$src/SKILL.md" ]; then
  echo "Error: missing $src/SKILL.md" >&2
  exit 1
fi

if [ "$project" -eq 0 ] && [ -z "$home_root" ]; then
  echo "Error: HOME is unset; pass --home-root <dir>." >&2
  exit 2
fi

if [ "$project" -eq 1 ]; then
  if [ -z "$project_dir" ]; then
    project_dir=$PWD
  fi
  if [ ! -d "$project_dir" ]; then
    echo "Error: project directory not found: $project_dir" >&2
    exit 3
  fi
  project_dir=$(CDPATH='' cd -P -- "$project_dir" && pwd -P)
  base_anchor=$project_dir
else
  base_anchor=$home_root
fi

# Check every relative path component from base_anchor down to destination — refuse ANY symlink (exit 6)
check_no_symlinks_under_root() {
  _cn_rel=$1
  _cn_acc=$base_anchor
  _old_ifs=$IFS
  IFS='/'
  for _seg in $_cn_rel; do
    [ -n "$_seg" ] || continue
    _cn_acc="$_cn_acc/$_seg"
    if [ -L "$_cn_acc" ]; then
      IFS=$_old_ifs
      echo "Error: refusing symlink path component: $_cn_acc" >&2
      exit 6
    fi
  done
  IFS=$_old_ifs
}

apply_target() {
  _label=$1
  _rel_dest=$2
  _root_check=$3
  _dest="$base_anchor/$_rel_dest"

  if [ "$project" -eq 0 ] && [ "$target" = "all" ] && [ "$_label" != "agents" ] && [ ! -d "$_root_check" ] && [ ! -L "$_root_check" ]; then
    return 0
  fi

  check_no_symlinks_under_root "$_rel_dest"

  if [ "$uninstall" -eq 1 ]; then
    if [ -e "$_dest" ]; then
      rm -rf -- "$_dest"
      echo "Removed [$_label]: $_dest"
    fi
    return 0
  fi

  _parent=$(dirname -- "$_dest")
  if [ -e "$_dest" ]; then
    if [ "$backup" -eq 1 ]; then
      _ts=$(date +%Y%m%d%H%M%S)
      _bak="$_parent/doberman.bak.$_ts"
      if [ -e "$_bak" ] || [ -L "$_bak" ]; then
        _bak="$_parent/doberman.bak.$_ts.$$"
      fi
      if [ -L "$_bak" ]; then
        echo "Error: backup destination is a symlink: $_bak" >&2
        exit 6
      fi
      mv -- "$_dest" "$_bak"
      echo "Backed up [$_label]: $_bak"
    elif [ "$force" -ne 1 ]; then
      echo "Error: destination already exists: $_dest (pass --force to overwrite or --backup to preserve)." >&2
      exit 6
    fi
  fi

  mkdir -p -- "$_parent"
  check_no_symlinks_under_root "$_rel_dest"
  _rand=$(od -An -tx1 -N 6 /dev/urandom 2>/dev/null | tr -d ' \t\r\n')
  [ -n "$_rand" ] || _rand="$$"
  _stage="$_parent/.doberman.tmp.$_rand"
  _old="$_parent/.doberman.old.$_rand"
  rm -rf -- "$_stage"
  if ! cp -R "$src" "$_stage"; then
    rm -rf -- "$_stage"
    echo "Error: failed to stage install into $_stage" >&2
    exit 6
  fi
  chmod +x "$_stage/scripts/"*.sh 2>/dev/null || true

  if [ -e "$_dest" ]; then
    mv -- "$_dest" "$_old"
  fi
  if mv -- "$_stage" "$_dest"; then
    [ -e "$_old" ] && rm -rf -- "$_old"
  else
    [ -e "$_old" ] && mv -- "$_old" "$_dest"
    rm -rf -- "$_stage"
    echo "Error: failed to finalize install at $_dest" >&2
    exit 6
  fi
  echo "Installed [$_label]: $_dest"
}

if [ "$project" -eq 1 ]; then
  case "$target" in
    all)
      apply_target project-agents ".agents/skills/doberman" "$project_dir"
      apply_target project-claude ".claude/skills/doberman" "$project_dir"
      ;;
    antigravity)       apply_target project-antigravity ".gemini/skills/doberman" "$project_dir" ;;
    claude|claude-fcc) apply_target project-claude ".claude/skills/doberman" "$project_dir" ;;
    codex)             apply_target project-codex ".codex/skills/doberman" "$project_dir" ;;
    cursor)            apply_target project-cursor ".cursor/skills/doberman" "$project_dir" ;;
    opencode)          apply_target project-opencode ".opencode/skills/doberman" "$project_dir" ;;
    agents)            apply_target project-agents ".agents/skills/doberman" "$project_dir" ;;
    *) echo "Invalid target: $target" >&2; usage >&2; exit 2 ;;
  esac
  exit 0
fi

case "$target" in
  all)
    apply_target antigravity ".gemini/config/skills/doberman" "$home_root/.gemini/config"
    apply_target claude      ".claude/skills/doberman"        "$home_root/.claude"
    apply_target claude-fcc  ".claude-fcc/skills/doberman"    "$home_root/.claude-fcc"
    apply_target codex       ".codex/skills/doberman"         "$home_root/.codex"
    apply_target cursor      ".cursor/skills/doberman"        "$home_root/.cursor"
    apply_target opencode    ".config/opencode/skills/doberman" "$home_root/.config/opencode"
    apply_target agents      ".agents/skills/doberman"        "$home_root/.agents"
    ;;
  antigravity) apply_target antigravity ".gemini/config/skills/doberman" "$home_root/.gemini/config" ;;
  claude)      apply_target claude      ".claude/skills/doberman"        "$home_root/.claude" ;;
  claude-fcc)  apply_target claude-fcc  ".claude-fcc/skills/doberman"    "$home_root/.claude-fcc" ;;
  codex)       apply_target codex       ".codex/skills/doberman"         "$home_root/.codex" ;;
  cursor)      apply_target cursor      ".cursor/skills/doberman"        "$home_root/.cursor" ;;
  opencode)    apply_target opencode    ".config/opencode/skills/doberman" "$home_root/.config/opencode" ;;
  agents)      apply_target agents      ".agents/skills/doberman"        "$home_root/.agents" ;;
  *) echo "Invalid target: $target" >&2; usage >&2; exit 2 ;;
esac
