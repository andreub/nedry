#!/bin/sh
# Builds web/dist, which is committed so that the hub compiles without Node.
#   web/build.sh          build
#   web/build.sh --check  fail if web/dist is not what the sources produce
set -eu
cd "$(dirname "$0")"
out=dist
[ "${1:-}" = --check ] && out=$(mktemp -d)
[ -d node_modules ] || npm ci --silent --ignore-scripts --no-audit --no-fund
npx --no-install esbuild src/app.js --bundle --minify --target=safari18,chrome130,firefox149 --legal-comments=eof --outfile="$out/app.js" --log-level=warning
npx --no-install esbuild src/style.css --minify --outfile="$out/style.css" --log-level=warning
cp src/page.html src/sw.js src/manifest.webmanifest "$out/"
# What esbuild put inside app.js. The images carry it.
for p in post-quantum hashes curves; do printf '@noble/%s %s\n\n' "$p" "$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "node_modules/@noble/$p/package.json")"; cat "node_modules/@noble/$p/LICENSE"; echo; done > "$out/licenses.txt"
[ "$out" = dist ] || for f in app.js style.css page.html sw.js manifest.webmanifest licenses.txt; do cmp "$out/$f" "dist/$f"; done
