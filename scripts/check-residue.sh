#!/usr/bin/env bash
# Repository hygiene gate: fails when tracked files contain personal absolute
# paths, private network addresses, or committed credentials.
#
# Extra project-specific patterns (one ERE per line) are read, if present, from
#   - the RESIDUE_PATTERNS environment variable (e.g. a CI secret), and/or
#   - .git/info/residue-patterns (local, never committed).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

self=':!scripts/check-residue.sh'
status=0

# scan <git-grep-flags> <pattern>: marks the gate failed on a match and aborts
# on a git grep error (exit code > 1) instead of silently passing.
scan() {
  local rc=0
  git grep -nI "$1" -e "$2" -- . "$self" || rc=$?
  case "$rc" in
    0) status=1 ;;
    1) ;;
    *) echo "::error::git grep failed (exit $rc) for pattern: $2" >&2; exit 2 ;;
  esac
}

# Personal home directories.
scan -E '/Users/[a-z][A-Za-z0-9._-]*/|/home/[a-z][a-z0-9._-]*/|C:\\Users\\'
# RFC 1918 private addresses.
scan -E '(^|[^0-9.])(10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3})([^0-9]|$)'
# Committed credentials.
scan -E '-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{32,}'

extra="${RESIDUE_PATTERNS:-}"
if [ -f .git/info/residue-patterns ]; then
  extra="${extra}"$'\n'"$(cat .git/info/residue-patterns)"
fi
while IFS= read -r pat; do
  [ -z "$pat" ] && continue
  case "$pat" in \#*) continue ;; esac
  scan -iE "$pat"
done <<< "$extra"

if [ "$status" -ne 0 ]; then
  echo "::error::hygiene gate failed: remove the matches above before committing" >&2
  exit 1
fi
echo "hygiene gate: clean"
