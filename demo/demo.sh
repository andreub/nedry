#!/bin/sh
# Demo of Nedry with your own phone. Everything runs in containers on this machine, and `down` removes them.
#   demo/demo.sh tour           start, add your passkey and approve a first command, step by step
#   demo/demo.sh tour 0.7       what is new in 0.7: agents use GitHub, and each push waits for you
#   demo/demo.sh tour 0.6       what is new in 0.6: Nedry asks for its own updates
#   demo/demo.sh tour 0.5       what is new in 0.5: the new pages, and a history that stays
#   demo/demo.sh tour 0.4       what is new in 0.4: ask on one host for another, updates that go back
#   demo/demo.sh tour 0.3       what is new in 0.3: policy from the phone, status, lock…
#   demo/demo.sh up             only start or update it, keeping the hosts and the passkeys
#   demo/demo.sh ask HOST CMD…  ask as the user "bot" on host-a or host-b
#   demo/demo.sh new HOST       a new host, that you add from the phone with the passkey
#   demo/demo.sh telegram       also get the links in Telegram, with a bot of yours
#   demo/demo.sh down           remove everything here, and sign the Tailscale node out (you delete it from your list)
set -eu
cd "$(dirname "$0")/.."
ts() { docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock "$@"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

run_host() {
  host=$1
  old=nedry-demo-old-$host
  # One that never started has nothing to keep, and there is nothing to copy from it.
  for c in "nedry-demo-$host" "$old"; do
    case $(docker cp "$c:/etc/nedry" - 2>&1 >/dev/null) in *"Could not find the file"*) docker rm -f "$c" >/dev/null ;; esac
  done
  if docker inspect "$old" >/dev/null 2>&1; then
    # An update that was cut: the old one still has the passkeys, and the new one has nothing yet.
    docker rm -f "nedry-demo-$host" >/dev/null 2>&1 || true
  elif docker inspect "nedry-demo-$host" >/dev/null 2>&1; then
    docker stop -t 1 "nedry-demo-$host" >/dev/null; docker rename "nedry-demo-$host" "$old"
  else
    old=
  fi
  docker create --name "nedry-demo-$host" --hostname "$host" --network nedry-demo --memory 256m -v nedry-demo-view:/view -e NAME="$name" -e HOST="$host" nedry-demo sh -c '
    umask 077; mkdir -p /etc/nedry; cd /etc/nedry
    printf "host: %s\nrun_dir: /run/nedry\nhub_name: %s\nhub_address: nedry-demo-ts:443\norigin: https://%s\nhub_ca: /etc/ssl/certs/ca-certificates.crt\nnotify_socket: /run/nedry-notify/notify.sock\nrunner: direct\npolicy: signed\nview_dir: /view/%s\nview_url: https://%s:8443/%s\n" "$HOST" "$NAME" "$NAME" "$HOST" "$NAME" "$HOST" > nedryd.yaml
    # What a tour adds for a while.
    test ! -s more.yaml || cat more.yaml >> nedryd.yaml
    # The rest stays as it was when the demo is updated.
    test -s policy.yaml || printf "version: 1\nrequesters:\n  bot:\n    user: bot\nrules:\n  - id: bot-any\n    who: bot\n    can: any\n    run_as: [root, www-data]\n    approval: required\n    approvers: [admin]\n" > policy.yaml
    test -s approvers.yaml || echo "{}" > approvers.yaml
    # A demo made before 0.4 has its requesters in a file of their own: now there is only one.
    if [ -s requesters.yaml ] && ! grep -q "^requesters:" policy.yaml && grep -qx "version: 1" policy.yaml && grep -qx "rules:" policy.yaml && ! grep -qE "^(---|[.][.][.]|%)" requesters.yaml; then
      { grep "^version:" policy.yaml; echo "requesters:"; sed "s/^/  /" requesters.yaml; echo; grep -vE "^(version:|---)" policy.yaml; } > policy.new
      mv policy.new policy.yaml; rm requesters.yaml
    fi
    umask 022; exec nedry daemon' >/dev/null
  # Its passkeys, its policy and its token go to the new container.
  if [ -n "$old" ]; then
    kept=$(mktemp)
    if docker cp -q "$old:/etc/nedry" - > "$kept" && docker cp -q - "nedry-demo-$host:/etc" < "$kept"; then rm -f "$kept"; else
      rm -f "$kept"; echo "The passkeys of $host could not be copied. Nothing is lost: run it again."; exit 1
    fi
  fi
  docker start "nedry-demo-$host" >/dev/null
  [ -z "$old" ] || docker rm -f "$old" >/dev/null
}

ready() {
  tries=0
  until docker logs "nedry-demo-$1" 2>&1 | grep -q ready; do
    tries=$((tries + 1)); [ $tries -lt 20 ] || { docker logs "nedry-demo-$1"; exit 1; }
    sleep 0.5
  done
}

# With more options of docker, if something else has to be in it.
run_hub() {
  docker run -d --name nedry-demo-hub --network container:nedry-demo-ts --user 65532 --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 64m -v nedry-demo-config:/config:ro \
    -v nedry-demo-data:/data -v nedry-demo-sock:/var/run/tailscale:ro -e NEDRY_HUB_CONFIG=/config/hub.yaml "$@" nedry-demo nedry-hub >/dev/null
  tries=0
  until docker logs nedry-demo-hub 2>&1 | grep -q ready; do
    tries=$((tries + 1)); [ $tries -lt 240 ] || { docker logs nedry-demo-hub; exit 1; }
    sleep 0.5
  done
}

start() {
  say "1/4  Building and starting"
  docker build -q -t nedry-demo -f demo/Dockerfile . >/dev/null
  docker network inspect nedry-demo >/dev/null 2>&1 || docker network create nedry-demo >/dev/null
  # An older demo did not let the hub ask for the certificate. The node keeps its state in a volume.
  docker inspect nedry-demo-ts 2>/dev/null | grep -q TS_PERMIT_CERT_UID || docker rm -f nedry-demo-hub nedry-demo-ts >/dev/null 2>&1 || true
  if ! docker inspect nedry-demo-ts >/dev/null 2>&1; then
    # Its own DNS: a new node may not use the DNS server of the tailnet.
    docker run -d --name nedry-demo-ts --hostname nedry-demo --network nedry-demo --dns 9.9.9.9 --dns 1.1.1.1 \
      --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun -e TS_DEBUG_FIREWALL_MODE=nftables \
      -e TS_PERMIT_CERT_UID=65532 \
      -v nedry-demo-state:/var/lib/tailscale -v nedry-demo-sock:/var/run/tailscale --entrypoint tailscaled tailscale/tailscale:latest \
      --socket=/var/run/tailscale/tailscaled.sock --statedir=/var/lib/tailscale >/dev/null
    sleep 2
  fi
  if ! ts status >/dev/null 2>&1; then
    docker exec -d nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock up --hostname=nedry-demo --accept-dns=false
    url=
    while [ -z "$url" ]; do sleep 1; url=$(ts status 2>&1 | grep -o 'https://login[^ ]*' || true); done
    say "Allow the demo in your tailnet: open this link and press Connect"
    echo "$url"
    until ts status >/dev/null 2>&1; do sleep 2; done
  fi
  name=$(ts status --json --peers=false | sed -n 's/.*"DNSName": "\(.*\)\.",*/\1/p' | head -1)
  say "2/4  Starting the hub, with a certificate for $name (up to a minute)"
  docker rm -f nedry-demo-hub nedry-demo-view >/dev/null 2>&1 || true
  docker volume rm nedry-demo-cert >/dev/null 2>&1 || true # from an older demo
  # Every device of the person who allowed this node may see the list of requests.
  viewers=$(ts status --json | awk -F'"' '/^ *"(ID|UserID)":/ {
    if ($2 == "ID" && $4 != "") id = $4
    else if ($2 == "UserID") { gsub(/[^0-9]/, "", $3); if (me == "") me = $3; else if ($3 == me && id != "") printf "%s\"%s\"", (n++ ? ", " : ""), id }
  }')
  printf 'listen: 0.0.0.0:443\ncertificate: {provider: tailscale, socket: /var/run/tailscale/tailscaled.sock}\ndata: /data\nidentity: {provider: tailscale, socket: /var/run/tailscale/tailscaled.sock}\nviewers: [%s]\npush: {}\n' "$viewers" |
    docker run --rm -i -v nedry-demo-config:/config -v nedry-demo-data:/data nedry-demo sh -c 'cat > /config/hub.yaml && chmod 444 /config/hub.yaml && chown 65532 /data'
  run_hub
  # The page that each host writes for itself, on another port. Nobody can list the folder.
  docker run -d --name nedry-demo-view --network container:nedry-demo-ts --user 65534 --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 32m -v nedry-demo-view:/view:ro nedry-demo busybox httpd -f -p 127.0.0.1:8081 -h /view >/dev/null
  ts serve --bg --https=8443 http://127.0.0.1:8081 >/dev/null
  # Also the hosts that were added with `new`.
  hosts=$(docker ps -a --filter name=^nedry-demo-host- --format '{{.Names}}' | sed 's/^nedry-demo-//' | grep -vx host-git || true)
  for host in $(printf 'host-a\nhost-b\n%s\n' "$hosts" | sort -u); do run_host "$host"; ready "$host"; done
  # These two are accepted by hand. `new` does it from the phone, like a real installation.
  for host in host-a host-b; do accept "$host" "$(docker exec "nedry-demo-$host" nedry host)"; done
  # A host that was refused before waits a little until it tries again.
  for host in host-a host-b; do
    tries=0
    until docker exec -u bot "nedry-demo-$host" nedry status | grep -q "^hub: connected"; do
      tries=$((tries + 1)); [ $tries -lt 80 ] || { docker logs "nedry-demo-$host"; exit 1; }
      sleep 0.5
    done
  done
}

accept() {
  tries=0
  until docker exec nedry-demo-hub nedry-hub host list | grep -q "^accepted  $1 " ||
    docker exec nedry-demo-hub nedry-hub host accept "$1" "$2" 2>/dev/null; do
    tries=$((tries + 1)); [ $tries -lt 20 ] || { docker logs "nedry-demo-$1"; exit 1; }
    sleep 0.5
  done
}

new() {
  case "$1" in "" | *[!a-z0-9-]*) echo "Names use lowercase letters, digits and hyphens"; exit 2 ;; esac
  # If it is there already, it only shows another QR code.
  if ! docker inspect "nedry-demo-$1" >/dev/null 2>&1; then
    name=$(ts status --json --peers=false | sed -n 's/.*"DNSName": "\(.*\)\.",*/\1/p' | head -1)
    run_host "$1"
    ready "$1"
  fi
  # With a terminal, so that Ctrl+C reaches the program and not only the docker client.
  if [ -t 0 ] && [ -t 1 ]; then tty=-it; else tty=-i; fi
  docker exec "$tty" -u root "nedry-demo-$1" nedry approver add admin
  echo "Now try: demo/demo.sh ask $1 -- id"
}

ask() {
  host=$1; shift
  # With a terminal, Ctrl+C reaches the program inside, which cancels the request.
  tty=; if [ -t 0 ] && [ -t 1 ]; then tty=-it; fi
  # shellcheck disable=SC2086 # empty means no option
  docker exec $tty -u bot -w / "nedry-demo-$host" nedry run "$@"
}

telegram() {
  echo "You need a bot (create one with @BotFather) and the id of your chat with it."
  printf "Bot token (it is not shown): "; stty -echo; read -r bot; stty echo; echo
  printf "Chat id: "; read -r chat
  printf "Topic id, only for groups with topics (or Enter): "; read -r topic
  printf "Language, en or es: "; read -r language
  case "$chat$topic" in *[!0-9-]* | "") echo "The ids are numbers"; exit 1 ;; esac
  [ "$language" = es ] || language=en
  for host in host-a host-b; do
    # The token goes in through standard input, so it does not appear in any command line.
    printf '%s' "$bot" | docker exec -i "nedry-demo-$host" sh -c 'umask 027
      mkdir -p /etc/nedry-notify /run/nedry-notify; cat > /etc/nedry-notify/telegram-token
      printf "version: 1\nchannels:\n  - id: telegram\n    type: telegram\n    language: %s\n    chat_id: %s\n%s    secret_file: telegram-token\n" "$1" "$2" "${3:+    thread_id: $3
}" > /etc/nedry-notify/channels.yaml
      chgrp -R nedry-notify /etc/nedry-notify; chown nedry-notify /run/nedry-notify' - "$language" "$chat" "$topic"
    docker exec "nedry-demo-$host" pkill -x nedry-notify 2>/dev/null || true
    docker exec -d -u nedry-notify "nedry-demo-$host" nedry-notify /etc/nedry-notify /run/nedry-notify/notify.sock
  done
  sleep 1
  docker exec nedry-demo-host-a nedry notify test
  echo "Now try: demo/demo.sh ask host-a -- id"
}

case "${1:-}" in
  tour)
    # shellcheck disable=SC1090
    case "${2:-}" in 0.3 | 0.4 | 0.5 | 0.6 | 0.7) . "demo/tour-$2.sh"; exit ;; esac
    start
    say "3/4  Your passkey"
    if [ -n "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
      echo "It was added before."
    else
      docker exec -it -u root nedry-demo-host-a nedry approver add admin
    fi
    # A shortcut for host-b: its files are copied.
    docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | docker exec -i nedry-demo-host-b sh -c 'cat > /etc/nedry/approvers.yaml'
    say "4/4  First request. Open the link on the phone"
    ask host-a --reason "First test of Nedry" -- sh -c 'echo "Hello from $(hostname), I am $(whoami)"' || echo "exit code $?"
    say "Your list of requests: https://$name"
    echo "For notifications: turn them on in the settings of that page. On an iPhone, first Share, Add to Home Screen, and open it from the icon."
    say "Try more, for example:"
    echo "  demo/demo.sh tour 0.7"
    echo "  demo/demo.sh ask host-b --reason 'Refresh the package list' -- apt-get update"
    echo "  demo/demo.sh down" ;;
  up) start; say "Ready: https://$name" ;;
  telegram) telegram ;;
  new) new "${2:-}" ;;
  ask) shift; ask "$@" ;;
  down)
    docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock logout 2>/dev/null || true
    docker ps -aq --filter name=^nedry-demo- | xargs docker rm -f >/dev/null 2>&1 || true
    docker volume rm nedry-demo-state nedry-demo-config nedry-demo-sock nedry-demo-data nedry-demo-view nedry-demo-keeper nedry-demo-keeper-sock >/dev/null 2>&1 || true
    docker network rm nedry-demo >/dev/null 2>&1 || true
    docker image rm nedry-demo nedry-demo-git >/dev/null 2>&1 || true
    echo "Removed from this machine. Two things are left for you:"
    echo "  1. Delete the node nedry-demo in https://login.tailscale.com/admin/machines"
    echo "     It is signed out and cannot connect, but it stays in the list and keeps the name."
    echo "  2. Delete the passkey for nedry-demo from your phone." ;;
  *) sed -n '2,11s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
