#!/bin/sh
# Prints the licences of every library inside the programs, to publish them together: ./licenses.sh TARGET
# It runs where the programs were built, and fails if a library has no licence file.
set -eu
cd "$(dirname "$0")"
list=$(mktemp)
cargo tree --locked --prefix none -e normal --target "$1" -p nedry -p nedry-hub -p nedry-keeper -p nedry-notify --format '{p}|{l}' > "$list"
echo "Nedry is AGPL-3.0-or-later (see LICENSE). Its programs contain these libraries, each under its own licence."
sed 's/ (\*)$//' "$list" | sort -u | while IFS='|' read -r package license; do
  case "$package" in ''|*'(/'*) continue ;; esac # Nedry itself
  name=${package%% v*}; version=${package##* v}; version=${version%% *}
  files=$(find "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"$name-$version" -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'copyright*' -o -iname 'unlicense*' \) ! -name '*.rs' | sort)
  [ -n "$files" ] || { echo "$name $version has no licence file" >&2; exit 1; }
  printf '\n\n======== %s %s (%s)\n' "$name" "$version" "$license"
  echo "$files" | while read -r file; do printf '\n---- %s\n\n' "${file##*/"$name-$version"/}"; cat "$file"; done
done
printf '\n\n======== The page of the hub\n\n'
cat web/dist/licenses.txt
