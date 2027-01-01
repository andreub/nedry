#!/bin/sh
# Builds the two images of a release for this machine, and checks what is inside: ./images-test.sh
set -eu
cd "$(dirname "$0")"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out=$(mktemp -d)
bad() { echo "BAD $1"; exit 1; }
for i in host hub; do
  docker build -q --target "$i" -t "nedry-$i-test" . > /dev/null
  id=$(docker create "nedry-$i-test" x); mkdir "$out/$i"
  for f in LICENSE THIRD-PARTY.txt THIRD-PARTY-RUST.html; do docker cp -q "$id:/$f" "$out/$i/"; done
  [ "$i" = hub ] || { docker cp -q "$id:/nedry" "$out/" && docker cp -q "$id:/my-host" "$out/"; }
  docker rm "$id" > /dev/null
  cmp LICENSE "$out/$i/LICENSE"
  for lib in rustls tokio aws-lc-sys @noble/post-quantum; do grep -q "$lib" "$out/$i/THIRD-PARTY.txt" || bad "no licence of $lib in $i"; done
  [ "$(wc -c < "$out/$i/THIRD-PARTY-RUST.html")" -gt 1000 ] || bad "no licences of Rust in $i"
  # Nothing of whoever built it.
  if docker history --no-trunc "nedry-$i-test" | grep -E '/Users/|/home/|TOKEN'; then bad "something private in $i"; fi
done
docker run --rm nedry-hub-test version | grep -F "$version" || bad "version of the hub"
# The module of GitHub, with the limits of the example: both programs start, and the connection can be post-quantum.
for user in 65532 65533; do
  limits="--rm --read-only --cap-drop ALL --network none --security-opt no-new-privileges --user $user:$user"
  # shellcheck disable=SC2086 # they are several options
  docker run $limits --entrypoint /usr/bin/ssh nedry-hub-test -Q kex | grep -qx mlkem768x25519-sha256 || bad "ssh of user $user"
  # shellcheck disable=SC2086
  docker run $limits --tmpfs "/data:uid=$user" --entrypoint /usr/bin/ssh-keygen nedry-hub-test -q -t ed25519 -N '' -f /data/key || bad "ssh-keygen of user $user"
done
docker run --rm --entrypoint /usr/local/bin/nedry-keeper nedry-hub-test version | grep -F "$version" || bad "version of the keeper"
docker run --rm -v "$out:/x:ro" debian:trixie-slim sh -c '/x/nedry version && ls /x/my-host' > "$out/said"
for said in "$version" policy.yaml; do grep -qF "$said" "$out/said" || bad "$said is not in the image of the host"; done
docker rmi "nedry-host-test" "nedry-hub-test" > /dev/null
rm -rf "$out"
echo "images: all good"
