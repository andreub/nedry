#!/bin/sh
# The next version, from the Conventional Commits since the last tag.
#   ./release.sh next            prints it, or nothing if there is nothing to publish
#   ./release.sh prepare 1.2.3   writes it in Cargo.toml, Cargo.lock and CHANGELOG.md
# feat: the second number. fix, perf and revert: the third. Something that breaks ("!" or "BREAKING CHANGE:"): the first,
# or the second while it is 0. A line "Release-As: 1.0.0" at the end of a commit asks for that version.
set -eu
cd "$(dirname "$0")"
is_version() { printf '%s\n' "$1" | grep -qxE '(0|[1-9][0-9]{0,5})(\.(0|[1-9][0-9]{0,5})){2}'; }
last=$(git describe --tags --abbrev=0 --match 'v[0-9]*')
last=${last#v}
is_version "$last" || { echo "the last tag is not a version: $last" >&2; exit 1; }

# What counts as the first line of a commit. In the merge of a pull request, GitHub writes its title in the body.
subject() {
  s=$(git log -1 --format=%s "$1")
  case $s in "Merge pull request #"*) s=$(git log -1 --format=%b "$1" | sed -n '/./{p;q;}') ;; esac
  printf '%s\n' "$s"
}

next() {
  level=0 as=''
  for c in $(git rev-list "v$last..HEAD"); do
    s=$(subject "$c")
    body=$(git log -1 --format=%b "$c")
    new=0
    if printf '%s\n' "$s" | grep -qE '^[a-z]+(\([^)]*\))?!: ' || printf '%s\n' "$body" | grep -qE '^BREAKING[ -]CHANGE: '; then new=3
    elif printf '%s\n' "$s" | grep -qE '^feat(\([^)]*\))?: '; then new=2
    elif printf '%s\n' "$s" | grep -qE '^(fix|perf|revert)(\([^)]*\))?: '; then new=1
    fi
    [ "$new" -le "$level" ] || level=$new
    # The newest one wins: git gives the commits from new to old.
    [ -n "$as" ] || as=$(printf '%s\n' "$body" | sed -n 's/^Release-As: *v\{0,1\}//p' | tail -1)
  done
  if [ -n "$as" ]; then
    is_version "$as" || { echo "Release-As: $as is not a version" >&2; exit 1; }
    if [ "$as" = "$last" ] || [ "$(printf '%s\n' "$as" "$last" | sort -V | tail -1)" != "$as" ]; then
      echo "Release-As: $as is not newer than $last" >&2; exit 1
    fi
    echo "$as"
    return
  fi
  IFS=. read -r major minor patch <<V
$last
V
  [ "$level" != 3 ] || [ "$major" != 0 ] || level=2
  case $level in
    3) echo "$((major + 1)).0.0" ;;
    2) echo "$major.$((minor + 1)).0" ;;
    1) echo "$major.$minor.$((patch + 1))" ;;
  esac
}

# Only for a version where nobody wrote in the changelog: the titles of what was merged.
section() {
  echo '## Not published yet'
  for kind in 'New:feat' 'Fixed:fix|perf|revert'; do
    lines=$(git rev-list --first-parent "v$last..HEAD" | while read -r c; do subject "$c"; done \
      | sed -nE "s/^(${kind#*:})(\([^)]*\))?!?: /- /p")
    [ -z "$lines" ] || printf '\n### %s\n\n%s\n' "${kind%%:*}" "$lines"
  done
  echo
}

prepare() {
  is_version "$1" || { echo "not a version: $1" >&2; exit 1; }
  if grep -qF "## $1 (" CHANGELOG.md; then echo "CHANGELOG.md has $1 already" >&2; exit 1; fi
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  awk -v v="$1" '!done && /^version = "/ { $0 = "version = \"" v "\""; done = 1 } 1' Cargo.toml > "$tmp/toml"
  # The crates of this repository are the ones called nedry or nedry-something.
  awk -v v="$1" 'ours && /^version = "/ { $0 = "version = \"" v "\"" } { ours = /^name = "nedry(-[a-z0-9]+)*"$/ } 1' Cargo.lock > "$tmp/lock"
  section > "$tmp/section"
  grep -qx '## Not published yet' CHANGELOG.md && : > "$tmp/section"
  awk -v title="## $1 ($(date -u +%F))" -v section="$tmp/section" '
    /^## / && !done { while ((getline line < section) > 0) { if (line == "## Not published yet") line = title; print line } done = 1 }
    $0 == "## Not published yet" { $0 = title }
    1' CHANGELOG.md > "$tmp/changelog"
  cat "$tmp/toml" > Cargo.toml
  cat "$tmp/lock" > Cargo.lock
  cat "$tmp/changelog" > CHANGELOG.md
  ./changelog.sh "$1" > /dev/null
}

case ${1:-} in
  next) next ;;
  prepare) prepare "${2:-}" ;;
  *) sed -n '2,6p' "$0" >&2; exit 2 ;;
esac
