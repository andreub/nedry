#!/bin/sh
# Tries examples/hub/nedry-hub-update with real containers and small pretend hubs: ./update-test.sh
# The script runs in a container that uses the Docker of this machine. Everything it creates has its own name, and goes away.
set -eu
cd "$(dirname "$0")"
name=nedry-update-test-$$
# The same path here and in the container, because Docker mounts it from this machine.
dir=$(cd "$(mktemp -d /tmp/$name.XXXXXX)" && pwd -P)
clean() {
  OTHER=x docker compose -p "$name" -f "$dir/hub/compose.yaml" down -t 0 --remove-orphans > /dev/null 2>&1 || true
  docker run --rm -v "$dir:/x" "$name/tool" sh -c 'rm -rf /x/* /x/.[!.]*' 2> /dev/null || true
  rmdir "$dir" 2> /dev/null || true
  # shellcheck disable=SC2046
  docker rmi -f $(docker images -q "$name/*" | sort -u) > /dev/null 2>&1 || true
}
trap clean EXIT
mkdir "$dir/build" "$dir/hub" "$dir/bin"
printf 'FROM docker:29-cli\nRUN apk add -q --no-cache coreutils flock findutils grep\n' | docker build -q -t "$name/tool" - > /dev/null

# 1.0.0 and 1.1.0 work. 1.2.0 says its version, spoils the data and ends. 1.3.0 is there and never answers.
# 1.4.0 falls over after a moment. 1.5.0 says that it is another one.
cat > "$dir/build/nedry-hub" <<'H'
#!/bin/sh
v=$(cat /version)
# The keeper: the same image, started in another way. The one of 1.6.0 falls over.
if [ "${1:-}" = keeper ]; then
  echo "$v" > /keeper/runs; [ "$v" != 1.6.0 ] || exit 1
  trap 'exit 0' TERM; while :; do sleep 0.2; done
fi
if [ "${1:-}" = version ]; then [ "$v" = 1.5.0 ] && v=9.9.9; echo "nedry-hub $v"; exit; fi
echo "$v" >> /data/log
case $v in
  1.2.0) echo broken > /data/keys; echo "it cannot start"; exit 1 ;;
  1.4.0) echo "$v" > /data/answers; sleep 4; rm /data/answers; exit 1 ;;
  1.3.0) ;;
  *) grep -q good /data/keys && echo "$v" > /data/answers ;;
esac
trap 'rm -f /data/answers; exit 0' TERM
while :; do sleep 0.2; done
H
for v in 1.0.0 1.1.0 1.2.0 1.3.0 1.4.0 1.5.0 1.6.0; do
  printf 'FROM busybox:1.38\nCOPY --chmod=755 nedry-hub /bin/nedry-hub\nRUN echo %s > /version\nENTRYPOINT ["nedry-hub"]\n' "$v" > "$dir/build/Dockerfile"
  docker build -q -t "$name/hub:$v" "$dir/build" > /dev/null
done
# What `nedry status` would say: only a hub that answers is connected.
cat > "$dir/bin/nedry" <<N
#!/bin/sh
echo "nedry 1.0.0 on host-a"
[ -f "$dir/hub/data/answers" ] && echo "hub: connected, Nedry \$(cat "$dir/hub/data/answers")" || { echo "hub: not connected"; exit 1; }
N
chmod 755 "$dir/bin/nedry"
cat > "$dir/hub/compose.yaml" <<C
name: $name
services:
  hub:
    image: \${NEDRY_HUB_IMAGE:-$name/hub:latest}
    restart: unless-stopped
    network_mode: none
    environment: {OTHER: "\${OTHER:?}"}
    volumes: ["$dir/hub/data:/data"]
C
printf 'DIR=%s/hub\nIMAGE=%s/hub\nENV=%s/hub/vars\nSECONDS_TO_WORK=18\n' "$dir" "$name" "$dir" > "$dir/conf"
echo 'OTHER="a value"' > "$dir/hub/vars"
echo 'KEPT=yes' > "$dir/hub/.env"

tool() { docker run --rm --name "$name-tool" -v /var/run/docker.sock:/var/run/docker.sock -v "$dir:$dir" -v "$dir/conf:/conf:ro" -v "$PWD/examples/hub/nedry-hub-update:/update:ro" "$name/tool" sh -c "cp $dir/bin/nedry /usr/local/bin/ && cp /conf /etc/nedry-hub-update.conf && chmod 600 /etc/nedry-hub-update.conf && $1"; }
bad() { echo "BAD $1"; cat "$dir/said" 2> /dev/null || true; exit 1; }
# A clean start with 1.0.0, as `latest`.
fresh() { tool "docker tag $name/hub:1.0.0 $name/hub:latest; cd $dir/hub && export OTHER=x && docker compose down -t 0 2> /dev/null; rm -rf data data.*; mkdir data; echo good > data/keys; echo KEPT=yes > .env; docker compose up -d 2> /dev/null; sleep 1" > /dev/null; }
# update VERSION EXIT-CODE VERSION-AFTERWARDS WORDS
update() {
  code=0
  tool "/update '$1'" > "$dir/said" 2>&1 || code=$?
  [ "$code" = "$2" ] || bad "$1: it ended with $code and not $2"
  [ "$(cat "$dir/hub/data/answers" 2> /dev/null)" = "$3" ] || bad "$1: the hub is not $3"
  grep -q good "$dir/hub/data/keys" || bad "$1: the data is not the one from before"
  grep -qF "$4" "$dir/said" || bad "$1: it does not say: $4"
  grep -q '^KEPT=yes' "$dir/hub/.env" || bad "$1: it lost a line of .env"
  echo "ok $1: $4"
}
fresh
for wrong in latest '1.1' '1.1.0; id' '../x:1.1.0' '1.1.0@sha256:12' ''; do update "$wrong" 2 1.0.0 'Nothing was changed'; done
update 7.7.7 2 1.0.0 'cannot be downloaded'
update 1.5.0 2 1.0.0 "says that it is '9.9.9'"
[ "$(wc -l < "$dir/hub/data/log")" -eq 1 ] || bad "the hub stopped for nothing"
update 1.2.0 1 1.0.0 '1.0.0 works again'
grep -q broken "$dir/hub/data.failed/keys" || bad "what the new hub wrote is not there to look at it"
update 1.3.0 1 1.0.0 '1.0.0 works again'
# `latest` is another one since the hub started: it goes back to the one that ran.
fresh
docker tag "$name/hub:1.3.0" "$name/hub:latest"
update 1.2.0 1 1.0.0 '1.0.0 works again'
update 1.4.0 1 1.0.0 '1.0.0 works again'
update 1.1.0 0 1.1.0 'the hub has Nedry 1.1.0'
# Whoever starts it by hand later gets the same one.
tool "cd $dir/hub && export OTHER=x && docker compose up -d 2> /dev/null; sleep 1" > /dev/null
[ "$(cat "$dir/hub/data/answers")" = 1.1.0 ] || bad "docker compose up went back to another version"
# From one that was updated already, and stopped in the middle.
# The copy of the data is there once the hub has stopped: from then on, it has to go back.
tool "rm -rf $dir/hub/data.before; /update 1.3.0 & p=\$!; i=0; until [ -d $dir/hub/data.before ] || [ \$i -ge 600 ]; do sleep 0.1; i=\$((i + 1)); done; sleep 1; kill \$p; wait \$p" > "$dir/said" 2>&1 && bad "it was stopped, and says that it went well"
grep -q 'it was interrupted' "$dir/said" && grep -q '1.1.0 works again' "$dir/said" || bad "it does not say that it was stopped and went back"
[ "$(cat "$dir/hub/data/answers" 2> /dev/null)" = 1.1.0 ] || bad "stopped in the middle, it did not go back"
echo "ok stopped in the middle"
# With the keeper apart, both change together, and both go back. What the keeper has is not touched.
cat > "$dir/hub/keeper.yaml" <<C
services:
  keeper:
    image: \${NEDRY_HUB_IMAGE:-$name/hub:latest}
    command: [keeper]
    restart: unless-stopped
    network_mode: none
    volumes: ["$dir/hub/keeper:/keeper"]
C
fresh
tool "cd $dir/hub && mkdir keeper && echo used > keeper/used && echo COMPOSE_FILE=compose.yaml:keeper.yaml >> .env && export OTHER=x && docker compose up -d 2> /dev/null" > /dev/null
for _ in 1 2 3 4 5 6 7 8 9 10; do [ "$(cat "$dir/hub/keeper/runs" 2> /dev/null)" = 1.0.0 ] && break; sleep 1; done
keeper_is() { [ "$(cat "$dir/hub/keeper/runs")" = "$1" ] && grep -q used "$dir/hub/keeper/used" || bad "the keeper is not $1"; }
keeper_is 1.0.0
update 1.6.0 1 1.0.0 '1.0.0 works again'; keeper_is 1.0.0
update 1.1.0 0 1.1.0 'the hub has Nedry 1.1.0'; keeper_is 1.1.0
tool "cd $dir/hub && OTHER=x docker compose rm -sf keeper 2> /dev/null; sed -i /COMPOSE_FILE/d .env; rm -r keeper keeper.yaml" > /dev/null
# A program that fails once, in front of the real one.
broken() { tool "mkdir -p /usr/local/sbin; printf '#!/bin/sh\n[ \"\$1\" = $2 ] && exit 1\nexec $3 \"\$@\"\n' > /usr/local/sbin/$1; chmod 755 /usr/local/sbin/$1; /update 1.0.0" > "$dir/said" 2>&1; }
before=$(wc -l < "$dir/hub/data/log")
broken docker exec /usr/local/bin/docker && bad "it does not know the version of now, and goes on"
grep -q 'does not say its version. Nothing was changed' "$dir/said" && [ "$(wc -l < "$dir/hub/data/log")" -eq "$before" ] || bad "the version of now"
echo "ok the hub does not say its version"
broken cp -a /bin/cp && bad "there is no copy of the data, and it goes on"
grep -q '1.1.0 works again' "$dir/said" && ! tail -n +"$((before + 1))" "$dir/hub/data/log" | grep -q '1.0.0' || bad "the new hub started without a copy of the data"
echo "ok the copy fails"
# The settings are a script that root runs.
tool "chmod 666 /etc/nedry-hub-update.conf; /update 1.0.0" > "$dir/said" 2>&1 && bad "anybody could change the settings"
grep -q 'only root may change' "$dir/said" || bad "settings"
echo "update: all good"
