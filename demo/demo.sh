#!/bin/sh
# Demo of Nedry with your own phone. Everything runs in containers on this machine, and `down` removes it.
#   demo/demo.sh tour           start, add your passkey and approve a first command, step by step
#   demo/demo.sh up             only start or update it, keeping the passkey
#   demo/demo.sh ask HOST CMD…  ask as the user "bot" on host-a or host-b
#   demo/demo.sh telegram       also get the links in Telegram, with a bot of yours
#   demo/demo.sh down           remove everything, including the Tailscale node
set -eu
cd "$(dirname "$0")/.."
ts() { docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock "$@"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

start() {
  say "1/4  Building and starting"
  docker build -q -t nedry-demo -f demo/Dockerfile . >/dev/null
  docker network inspect nedry-demo >/dev/null 2>&1 || docker network create nedry-demo >/dev/null
  # An older demo did not share this socket with the hub.
  docker volume inspect nedry-demo-sock >/dev/null 2>&1 || docker rm -f nedry-demo-ts >/dev/null 2>&1 || true
  if ! docker inspect nedry-demo-ts >/dev/null 2>&1; then
    # Its own DNS: a new node may not use the DNS server of the tailnet.
    docker run -d --name nedry-demo-ts --hostname nedry-demo --network nedry-demo --dns 9.9.9.9 --dns 1.1.1.1 \
      --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun -e TS_DEBUG_FIREWALL_MODE=nftables \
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
  say "2/4  Certificate for $name (up to a minute)"
  ts cert --cert-file /var/lib/tailscale/demo-cert.pem --key-file /var/lib/tailscale/demo-key.pem "$name" >/dev/null
  # The Tailscale container has no right to change owners, so another one hands the files to the hub's user.
  docker run --rm -v nedry-demo-state:/state:ro -v nedry-demo-cert:/cert nedry-demo sh -c '
    rm -f /cert/*.pem; cp /state/demo-cert.pem /cert/cert.pem; cp /state/demo-key.pem /cert/key.pem
    chown -R 65532 /cert; chmod 400 /cert/*.pem'

  # A passkey added earlier is kept.
  keys=$(docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml 2>/dev/null || true)
  docker rm -f nedry-demo-hub nedry-demo-host-a nedry-demo-host-b >/dev/null 2>&1 || true
  # Every device of the person who allowed this node may see the list of requests.
  viewers=$(ts status --json | awk -F'"' '/^ *"(ID|UserID)":/ {
    if ($2 == "ID" && $4 != "") id = $4
    else if ($2 == "UserID") { gsub(/[^0-9]/, "", $3); if (me == "") me = $3; else if ($3 == me && id != "") printf "%s\"%s\"", (n++ ? ", " : ""), id }
  }')
  printf 'listen: 0.0.0.0:443\ncertificate: /cert/cert.pem\nprivate_key: /cert/key.pem\ndata: /data\nidentity: {provider: tailscale, socket: /var/run/tailscale/tailscaled.sock}\nviewers: [%s]\npush: {}\n' "$viewers" |
    docker run --rm -i -v nedry-demo-cert:/cert -v nedry-demo-data:/data nedry-demo sh -c 'cat > /cert/hub.yaml && rm -f /data/hosts.json && chown 65532 /data && chown 65532 /cert/hub.yaml && chmod 400 /cert/hub.yaml'
  docker run -d --name nedry-demo-hub --network container:nedry-demo-ts --user 65532 --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 64m -v nedry-demo-cert:/cert:ro \
    -v nedry-demo-data:/data -v nedry-demo-sock:/var/run/tailscale:ro -e NEDRY_HUB_CONFIG=/cert/hub.yaml nedry-demo nedry-hub >/dev/null
  for host in host-a host-b; do
    docker run -d --name "nedry-demo-$host" --hostname "$host" --network nedry-demo --memory 256m -e NAME="$name" -e HOST="$host" nedry-demo sh -c '
      umask 077; mkdir -p /etc/nedry; cd /etc/nedry
      printf "host: %s\nrun_dir: /run/nedry\nhub_name: %s\nhub_address: nedry-demo-ts:443\norigin: https://%s\nhub_ca: /etc/ssl/certs/ca-certificates.crt\nnotify_socket: /run/nedry-notify/notify.sock\nrunner: direct\n" "$HOST" "$NAME" "$NAME" > nedryd.yaml
      printf "version: 1\nrules:\n  - id: bot-any\n    who: bot\n    can: any\n    run_as: [root, www-data]\n    approval: required\n    approvers: [admin]\n" > policy.yaml
      printf "bot:\n  user: bot\n" > requesters.yaml
      echo "{}" > approvers.yaml
      umask 022; exec nedry daemon' >/dev/null
  done
  for host in host-a host-b; do
    tries=0
    until docker logs "nedry-demo-$host" 2>&1 | grep -q ready; do
      tries=$((tries + 1)); [ $tries -lt 20 ] || { docker logs "nedry-demo-$host"; exit 1; }
      sleep 0.5
    done
    # A real installation compares the two codes by eye; here the same machine runs both sides.
    code=$(docker exec "nedry-demo-$host" nedry host)
    tries=0
    until docker exec nedry-demo-hub nedry-hub host accept "$host" "$code" 2>/dev/null; do
      tries=$((tries + 1)); [ $tries -lt 20 ] || { docker logs "nedry-demo-$host"; exit 1; }
      sleep 0.5
    done
    case "$keys" in *credential_id*) printf '%s\n' "$keys" | docker exec -i "nedry-demo-$host" sh -c 'cat > /etc/nedry/approvers.yaml' ;; esac
  done
}

ask() {
  host=$1; shift
  docker exec -u bot -w /home/bot "nedry-demo-$host" nedry run "$@"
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
    start
    say "3/4  Your passkey"
    if [ -n "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
      echo "It was added before."
    else
      docker exec -it -u root nedry-demo-host-a nedry approver add admin phone
    fi
    # The same passkey for host-b: its public keys are copied, never through the hub.
    docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | docker exec -i nedry-demo-host-b sh -c 'cat > /etc/nedry/approvers.yaml'
    say "4/4  First request. Open the link on the phone"
    ask host-a --reason "First test of Nedry" -- sh -c 'echo "Hello from $(hostname), I am $(whoami)"' || echo "exit code $?"
    say "Your list of requests: https://$name"
    echo "On the iPhone: Share, Add to Home Screen, open it from the icon and turn on notifications."
    say "Try more, for example:"
    echo "  demo/demo.sh ask host-b --reason 'Refresh the package list' -- apt-get update"
    echo "  demo/demo.sh down" ;;
  up) start; say "Ready: https://$name" ;;
  telegram) telegram ;;
  ask) shift; ask "$@" ;;
  down)
    docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock logout 2>/dev/null || true
    docker rm -f nedry-demo-hub nedry-demo-host-a nedry-demo-host-b nedry-demo-ts >/dev/null 2>&1 || true
    docker volume rm nedry-demo-state nedry-demo-cert nedry-demo-sock nedry-demo-data >/dev/null 2>&1 || true
    docker network rm nedry-demo >/dev/null 2>&1 || true
    docker image rm nedry-demo >/dev/null 2>&1 || true
    echo "Removed. Delete the passkey for nedry-demo from your phone." ;;
  *) sed -n '2,7s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
