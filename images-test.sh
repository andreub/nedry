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
# The keeper of the example, apart: it starts with those limits, and the hub, another user, can reach it and not its files.
keeper=nedry-keeper-test-$$
gone() { docker rm -f "$keeper" > /dev/null 2>&1 || true; docker volume rm "$keeper" > /dev/null 2>&1 || true; }
trap gone EXIT
docker run -d --name "$keeper" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 64m --user 65533:65533 \
  --tmpfs /data:uid=65533,mode=700 -v "$keeper:/run/nedry-keeper" --entrypoint /usr/local/bin/nedry-keeper nedry-hub-test > /dev/null
reach="docker run --rm --user 65532 -v $keeper:/k:ro debian:trixie-slim test -w /k/socket"
tries=0; until $reach; do tries=$((tries + 1)); [ "$tries" -lt 10 ] || { docker logs "$keeper"; bad "the keeper apart"; }; sleep 1; done
# The script that turns it on asks first, and without a clear answer it changes nothing.
docker run --rm -i -v "$PWD/examples/hub:/from:ro" debian:trixie-slim sh -eu > "$out/said" 2>&1 <<'T' || { cat "$out/said"; bad "github-setup"; }
try() {
  rm -rf /w; cp -r /from /w; cd /w
  code=0; printf "$1" | ./github-setup > /tmp/said 2>&1 || code=$?
  echo "answer '$1': $code"; [ "$code" = "$2" ]
}
for no in '' '3\n' '1\n' '1\nyes\n'; do try "$no" 2; cmp hub.yaml /from/hub.yaml; [ ! -e .env ] && [ ! -e keeper ]; done
try '1\nI accept the risk\n' 0
grep -qx 'keeper: {level: inside, accept_risk: true}' hub.yaml; [ ! -e .env ]
try '2\n' 0
grep -qx 'keeper: {level: apart}' hub.yaml; grep -qx 'COMPOSE_FILE=compose.yaml:compose.keeper.yaml' .env
[ "$(stat -c '%u %a' keeper)" = '65533 700' ]
if printf '2\n' | ./github-setup; then exit 1; fi # twice
T
docker compose --project-directory examples/hub -f examples/hub/compose.yaml -f examples/hub/compose.keeper.yaml config -q || bad "the compose files together"
gone # it uses the image
docker rmi "nedry-host-test" "nedry-hub-test" > /dev/null
rm -rf "$out"
echo "images: all good"
