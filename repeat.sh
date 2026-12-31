#!/bin/sh
# Runs a test command several times on one processor, and shows only the rounds that fail.
#   ./dev.sh sh -c 'cargo build && ./repeat.sh 5 cargo test -p nedry-e2e'
set -eu
rounds=$1; shift
# Compiled before, with every processor.
"$@" --no-run >/dev/null 2>&1 || true
log=$(mktemp); trap 'rm -f "$log"' EXIT
bad=0 round=0
while [ "$round" -lt "$rounds" ]; do
  round=$((round + 1))
  if taskset -c 0 "$@" >"$log" 2>&1; then
    echo "round $round: passed"
  else
    bad=$((bad + 1))
    echo "round $round: FAILED"
    cat "$log"
  fi
done
echo "$bad of $rounds rounds failed"
[ "$bad" -eq 0 ]
