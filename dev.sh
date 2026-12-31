#!/bin/sh
# Runs a command in the pinned Rust image, with this checkout mounted. Nothing is installed on the machine.
#   ./dev.sh cargo test
#   ./dev.sh --systemd cargo test -p nedry-e2e --test systemd --test install --test git --test gate -- --ignored --test-threads 1
#   ./dev.sh --browser cargo test -p nedry-e2e --test browser -- --ignored
# Another checkout at the same time needs its own build volume: NEDRY_TARGET=nedry-target-2 ./dev.sh ...
set -eu
cd "$(dirname "$0")"
set -- "$PWD" "$@"
src=$1; shift
common="-v nedry-cargo:/usr/local/cargo/registry -v ${NEDRY_TARGET:-nedry-target}:/target -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never -e NEDRY_SHOTS"
if [ "$1" = --systemd ]; then
  shift
  # systemd needs its own control groups, so this container is privileged. It only runs these tests.
  box=$(docker run -d --rm --privileged --cgroupns private --tmpfs /run --tmpfs /tmp:exec -v "$src:/src" $common nedry-systemd)
  trap 'docker rm -f "$box" >/dev/null 2>&1' EXIT INT TERM
  until docker exec "$box" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 0.2; done
  # As on a real host. Without it systemd cannot give credentials to a unit.
  docker exec "$box" mount --make-rshared /
  docker exec -i -w /src "$box" "$@"
  exit
fi
image=nedry-dev
if [ "$1" = --browser ]; then image=nedry-browser; shift; fi
exec docker run --rm -i --init -v "$src:/src" -w /src $common "$image" "$@"
