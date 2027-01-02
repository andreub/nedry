#!/bin/sh
# Tries commits.sh and release.sh in a small repository of its own: ./release-test.sh
set -eu
cd "$(dirname "$0")"
here=$PWD
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=bot GIT_AUTHOR_EMAIL=bot@example.com GIT_COMMITTER_NAME=bot GIT_COMMITTER_EMAIL=bot@example.com
cd "$dir"
git init -q -b main
fail() { echo "FAILED: $*" >&2; exit 1; }
commit() { git commit -q --allow-empty -m "$1" ${2:+-m "$2"}; }
# is VERSION: what comes next. reset VERSION: starts again after that version.
is() { got=$(./release.sh next); [ "$got" = "$1" ] || fail "next is \"$got\", not \"$1\""; }
reset() { git reset -q --hard base; git tag | xargs git tag -d > /dev/null; git tag "v$1"; }
ok() { ./commits.sh "$1" 2> /dev/null || fail "refused: $2"; }
refused() { if ./commits.sh "$1" 2> /dev/null; then fail "accepted: $2"; fi; }

printf '[workspace.package]\nversion = "0.7.0"\n[workspace.dependencies]\nx = { version = "0.7.0" }\n' > Cargo.toml
printf '[[package]]\nname = "nedry"\nversion = "0.7.0"\n\n[[package]]\nname = "nedry-hub"\nversion = "0.7.0"\n\n[[package]]\nname = "other"\nversion = "0.7.0"\n' > Cargo.lock
printf '# Changelog\n\nText.\n\n## 0.7.0 (2027-01-01)\n\n- Old.\n' > CHANGELOG.md
git add . && commit "Before the rule"
cp "$here/commits.sh" "$here/release.sh" "$here/changelog.sh" .
git add . && commit "ci: the rule"
git branch base

# The names of the commits
ok main~1 "a commit from before the rule"
for m in "feat: a" "fix(hub): a" "feat(nedry-hub)!: a" "chore(release): 1.0.0"; do
  commit "$m"; ok HEAD~1..HEAD "$m"
  TITLE=$m ./commits.sh HEAD..HEAD || fail "refused the title: $m"
done
for m in "Add a thing" "feat:a" "feat a" "feature: a" "Feat: a" "feat(): a" "feat(A b): a" "fixup! feat: a" " feat: a" "feat:  a"; do
  git commit -q --allow-empty --cleanup=verbatim -m "$m"
  # Git drops the space at the start of the subject, so that one can only come in a title.
  [ "$m" = " feat: a" ] || refused HEAD~1..HEAD "$m"
  if TITLE=$m ./commits.sh HEAD..HEAD 2> /dev/null; then fail "accepted the title: $m"; fi
done
if TITLE='' ./commits.sh HEAD..HEAD 2> /dev/null; then fail "accepted an empty title"; fi
if ./commits.sh nothing..HEAD 2> /dev/null; then fail "accepted commits that are not there"; fi

# The next version
reset 0.7.3; is ""
commit "docs: a"; commit "chore!x: a"; commit "Add feat: a"; is ""
commit "fix: a"; is 0.7.4
commit "feat(hub): a"; commit "fix: b"; is 0.8.0
commit "fix!: a"; is 0.8.0
reset 1.2.3; commit "perf: a"; is 1.2.4
commit "feat: a"; is 1.3.0
commit "refactor: a" "BREAKING CHANGE: b"; is 2.0.0
reset 1.2.3; commit "docs(x)!: a"; is 2.0.0
reset 0.9.0; commit "feat: a"; is 0.10.0
commit "chore: a" "Release-As: 1.0.0"; commit "feat: b"; is 1.0.0
for v in 0.8.0 0.9.0 1.0 '1.0.0;id'; do
  reset 0.9.0; commit "chore: a" "Release-As: $v"
  if ./release.sh next > /dev/null 2>&1; then fail "accepted Release-As: $v"; fi
done
# The title of a pull request counts, also if its commits are older than the rule
reset 0.7.0; git checkout -q -b work; commit "Something"; git checkout -q main
git merge -q --no-ff work -m "Merge pull request #9 from x/work" -m "feat: agents read"; is 0.8.0

# What it writes, with and without words in the changelog
./release.sh prepare 0.8.0
[ "$(./changelog.sh 0.8.0)" = "$(printf '\n### New\n\n- agents read')" ] || fail "the section made from the titles"
./changelog.sh 0.7.0 | grep -qx -- '- Old.' || fail "the older section"
[ "$(grep '"0.8.0"' Cargo.toml)" = 'version = "0.8.0"' ] || fail "Cargo.toml"
[ "$(sed -n 's/^version = //p' Cargo.lock | tr '\n' ' ')" = '"0.8.0" "0.8.0" "0.7.0" ' ] || fail "Cargo.lock"
if ./release.sh prepare 0.8.0 2> /dev/null; then fail "the same version twice"; fi
git checkout -q .
awk '/^## 0.7.0/ { print "## Not published yet\n\n- By hand \\1 & more.\n" } 1' CHANGELOG.md > c && mv c CHANGELOG.md
if ./changelog.sh 0.8.0 > /dev/null 2>&1; then fail "a version without its date can be published"; fi
./release.sh prepare 0.8.0
[ "$(./changelog.sh 0.8.0)" = "$(printf '\n- By hand \\1 & more.')" ] || fail "the section written by hand"
if grep -q 'Not published yet' CHANGELOG.md; then fail "the title is still there"; fi
for v in '' 1 1.2 v1.2.3 '1.2.3"'; do
  if ./release.sh prepare "$v" 2> /dev/null; then fail "prepared \"$v\""; fi
done
echo "release: all good"
