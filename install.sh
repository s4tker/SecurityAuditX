#!/usr/bin/env bash
# Install the security-audit skill for Claude Code.
#
#   ./install.sh --global                 -> ~/.claude/skills/security-audit
#   ./install.sh --project /path/to/repo  -> /path/to/repo/.claude/skills/security-audit
#
# Options:
#   --link     symlink instead of copy (updates when you git pull this repo)
#   --update   replace an existing installation (the old one is kept as a backup)
#
# The script never deletes anything: an existing installation is moved to
# security-audit.bak-<timestamp> when --update is used, and left untouched otherwise.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/skills/security-audit"
MODE=""
PROJECT=""
LINK=0
UPDATE=0

usage() { sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --global) MODE="global" ;;
    --project) MODE="project"; PROJECT="${2:-}"; shift ;;
    --link) LINK=1 ;;
    --update) UPDATE=1 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option: $1" >&2; usage 2 ;;
  esac
  shift
done

[ -f "$SRC/SKILL.md" ] || { echo "error: $SRC/SKILL.md not found (run from the repository)" >&2; exit 2; }
command -v python3 >/dev/null || echo "warning: python3 not found; the skill's scripts need Python 3.10+" >&2

case "$MODE" in
  global) DEST_DIR="$HOME/.claude/skills" ;;
  project)
    [ -n "$PROJECT" ] && [ -d "$PROJECT" ] || { echo "error: --project needs an existing directory" >&2; exit 2; }
    DEST_DIR="$(cd "$PROJECT" && pwd)/.claude/skills" ;;
  *) usage 2 ;;
esac
DEST="$DEST_DIR/security-audit"

if [ -e "$DEST" ] || [ -L "$DEST" ]; then
  if [ "$UPDATE" -ne 1 ]; then
    echo "error: $DEST already exists. Use --update to replace it (a backup is kept)." >&2
    exit 3
  fi
  BACKUP="$DEST.bak-$(date +%Y%m%d%H%M%S)"
  mv "$DEST" "$BACKUP"
  echo "previous installation moved to $BACKUP"
fi

mkdir -p "$DEST_DIR"
if [ "$LINK" -eq 1 ]; then
  ln -s "$SRC" "$DEST"
  echo "linked $DEST -> $SRC"
else
  cp -R "$SRC" "$DEST"
  find "$DEST" -name '__pycache__' -type d -prune -exec rm -r {} + 2>/dev/null || true
  echo "copied skill to $DEST"
fi
echo "done. In Claude Code, run /security-audit (start a new session if it does not appear)."
