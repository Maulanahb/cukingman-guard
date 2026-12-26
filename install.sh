#!/bin/sh
# Universal zero-dependency installer for Doberman (Linux/macOS/WSL).
# Usage: ./install.sh [--target all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents] [--project [<dir>]] [--home-root <dir>] [--uninstall]
set -eu

usage() {
  echo "Usage: ./install.sh [--target all|antigravity|claude|claude-fcc|codex|cursor|opencode|agents] [--project [<dir>]] [--home-root <dir>] [--uninstall]"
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
  project_dir=$(CDPATH='' cd -- "$project_dir" && pwd)
fi

apply_target() {
  _label=$1
  _dest=$2
  _root_check=$3
  if [ "$project" -eq 0 ] && [ "$target" = "all" ] && [ "$_label" != "agents" ] && [ ! -d "$_root_check" ]; then
    return 0
  fi
  if [ "$uninstall" -eq 1 ]; then
    if [ -d "$_dest" ]; then
      rm -rf -- "$_dest"
      echo "Removed [$_label]: $_dest"
    fi
  else
    mkdir -p -- "$(dirname -- "$_dest")"
    rm -rf -- "$_dest"
    cp -R "$src" "$_dest"
    chmod +x "$_dest/scripts/"*.sh 2>/dev/null || true
    echo "Installed [$_label]: $_dest"
  fi
}

if [ "$project" -eq 1 ]; then
  case "$target" in
    all)
      apply_target project-agents "$project_dir/.agents/skills/doberman" "$project_dir"
      apply_target project-claude "$project_dir/.claude/skills/doberman" "$project_dir"
      ;;
    antigravity) apply_target project-antigravity "$project_dir/.gemini/skills/doberman" "$project_dir" ;;
    claude|claude-fcc) apply_target project-claude "$project_dir/.claude/skills/doberman" "$project_dir" ;;
    codex)       apply_target project-codex "$project_dir/.codex/skills/doberman" "$project_dir" ;;
    cursor)      apply_target project-cursor "$project_dir/.cursor/skills/doberman" "$project_dir" ;;
    opencode)    apply_target project-opencode "$project_dir/.opencode/skills/doberman" "$project_dir" ;;
    agents)      apply_target project-agents "$project_dir/.agents/skills/doberman" "$project_dir" ;;
    *) echo "Invalid target: $target" >&2; usage >&2; exit 2 ;;
  esac
  exit 0
fi

case "$target" in
  all)
    apply_target antigravity "$home_root/.gemini/config/skills/doberman" "$home_root/.gemini/config"
    apply_target claude      "$home_root/.claude/skills/doberman"        "$home_root/.claude"
    apply_target claude-fcc  "$home_root/.claude-fcc/skills/doberman"    "$home_root/.claude-fcc"
    apply_target codex       "$home_root/.codex/skills/doberman"         "$home_root/.codex"
    apply_target cursor      "$home_root/.cursor/skills/doberman"        "$home_root/.cursor"
    apply_target opencode    "$home_root/.config/opencode/skills/doberman" "$home_root/.config/opencode"
    apply_target agents      "$home_root/.agents/skills/doberman"        "$home_root/.agents"
    ;;
  antigravity) apply_target antigravity "$home_root/.gemini/config/skills/doberman" "$home_root/.gemini/config" ;;
  claude)      apply_target claude      "$home_root/.claude/skills/doberman"        "$home_root/.claude" ;;
  claude-fcc)  apply_target claude-fcc  "$home_root/.claude-fcc/skills/doberman"    "$home_root/.claude-fcc" ;;
  codex)       apply_target codex       "$home_root/.codex/skills/doberman"         "$home_root/.codex" ;;
  cursor)      apply_target cursor      "$home_root/.cursor/skills/doberman"        "$home_root/.cursor" ;;
  opencode)    apply_target opencode    "$home_root/.config/opencode/skills/doberman" "$home_root/.config/opencode" ;;
  agents)      apply_target agents      "$home_root/.agents/skills/doberman"        "$home_root/.agents" ;;
  *) echo "Invalid target: $target" >&2; usage >&2; exit 2 ;;
esac
