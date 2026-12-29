#!/bin/sh
# Prints what CHANGELOG.md says of one version: ./changelog.sh 0.3.0
# It fails if the version is not there, or has no date yet.
set -eu
cd "$(dirname "$0")"
awk -v version="$1" '
  /^## / { on = ($2 == version && $3 ~ /^\([0-9]+-[0-9]+-[0-9]+\)$/); if (on) { found = 1; next } }
  on
  END { if (!found) { print "CHANGELOG.md: no section \"## " version " (YYYY-MM-DD)\"" > "/dev/stderr"; exit 1 } }
' CHANGELOG.md
