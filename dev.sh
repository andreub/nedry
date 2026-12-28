#!/bin/sh
# Runs a command in the pinned Rust image, with this checkout mounted. Nothing is installed on the machine.
#   ./dev.sh cargo test
set -eu
cd "$(dirname "$0")"
exec docker run --rm -i --init -v "$PWD:/src" -w /src -v nedry-cargo:/usr/local/cargo/registry -v nedry-target:/target \
  -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never nedry-dev "$@"
