#!/bin/sh
# Checks that commits follow Conventional Commits (https://www.conventionalcommits.org): ./commits.sh origin/main..HEAD
# With TITLE in the environment, also the title of the pull request. The next version comes from them (release.sh).
# Commits from before this rule do not have this file, and are left out.
set -eu
cd "$(dirname "$0")"
types='feat|fix|perf|refactor|docs|test|build|ci|style|chore|revert'
bad=0
check() {
  printf '%s\n' "$2" | grep -qE "^($types)(\([a-z0-9][a-z0-9._/-]*\))?!?: [^ ]" && return
  printf '%s: %s\n' "$1" "$2" >&2
  bad=1
}
if [ -n "${TITLE+x}" ]; then check "title of the pull request" "$TITLE"; fi
commits=$(git rev-list --no-merges "$1")
for c in $commits; do
  if git cat-file -e "$c:commits.sh" 2> /dev/null; then check "$(git rev-parse --short "$c")" "$(git log -1 --format=%s "$c")"; fi
done
if [ "$bad" = 1 ]; then
  echo "These do not follow Conventional Commits. Write them as \"type: text\" or \"type(scope): text\", with \"!\" before the colon if it breaks something." >&2
  echo "Types: $(echo "$types" | tr '|' ' ')" >&2
  exit 1
fi
