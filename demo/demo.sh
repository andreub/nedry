#!/bin/sh
# Demo of Nedry with your own phone. Everything runs in containers on this machine, and `down` removes it.
#   demo/demo.sh tour           start, add your passkey and approve a first command, step by step
#   demo/demo.sh ask HOST CMD…  ask as the user "bot" on host-a or host-b
#   demo/demo.sh down           remove everything, including the Tailscale node
set -eu
cd "$(dirname "$0")/.."
ts() { docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock "$@"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

start() {
  say "1/4  Building and starting"
  docker build -q -t nedry-demo -f demo/Dockerfile . >/dev/null
  docker network inspect nedry-demo >/dev/null 2>&1 || docker network create nedry-demo >/dev/null
  if ! docker inspect nedry-demo-ts >/dev/null 2>&1; then
    # Its own DNS: a new node may not use the DNS server of the tailnet.
    docker run -d --name nedry-demo-ts --hostname nedry-demo --network nedry-demo --dns 9.9.9.9 --dns 1.1.1.1 \
      --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun -e TS_DEBUG_FIREWALL_MODE=nftables \
      -v nedry-demo-state:/var/lib/tailscale --entrypoint tailscaled tailscale/tailscale:latest \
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

  a=$(openssl rand -hex 32); b=$(openssl rand -hex 32)
  hash() { printf %s "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
  docker rm -f nedry-demo-hub nedry-demo-host-a nedry-demo-host-b >/dev/null 2>&1 || true
  printf 'listen: 0.0.0.0:443\ncertificate: /cert/cert.pem\nprivate_key: /cert/key.pem\nhosts:\n  host-a: %s\n  host-b: %s\n' "$(hash "$a")" "$(hash "$b")" |
    docker run --rm -i -v nedry-demo-cert:/cert nedry-demo sh -c 'cat > /cert/hub.yaml && chown 65532 /cert/hub.yaml && chmod 400 /cert/hub.yaml'
  docker run -d --name nedry-demo-hub --network container:nedry-demo-ts --user 65532 --read-only --cap-drop ALL \
    --security-opt no-new-privileges --memory 64m -v nedry-demo-cert:/cert:ro nedry-demo nedry-hub /cert/hub.yaml >/dev/null
  for host in host-a host-b; do
    [ "$host" = host-a ] && token=$a || token=$b
    docker run -d --name "nedry-demo-$host" --hostname "$host" --network nedry-demo --memory 256m -e TOKEN="$token" -e NAME="$name" -e HOST="$host" nedry-demo sh -c '
      umask 077; mkdir -p /etc/nedry; cd /etc/nedry
      printf %s "$TOKEN" > hub-token
      printf "host: %s\nrun_dir: /run/nedry\nhub_name: %s\nhub_address: nedry-demo-ts:443\norigin: https://%s\nhub_ca: /etc/ssl/certs/ca-certificates.crt\n" "$HOST" "$NAME" "$NAME" > nedryd.yaml
      printf "version: 1\nrules:\n  - id: bot-any\n    who: bot\n    can: any\n    run_as: [root]\n    approval: required\n    approvers: [admin]\n" > policy.yaml
      printf "bot:\n  user: bot\n" > requesters.yaml
      echo "{}" > approvers.yaml
      umask 022; unset TOKEN; exec nedry daemon' >/dev/null
  done
  for host in host-a host-b; do
    tries=0
    until docker logs "nedry-demo-$host" 2>&1 | grep -q ready; do
      tries=$((tries + 1)); [ $tries -lt 20 ] || { docker logs "nedry-demo-$host"; exit 1; }
      sleep 0.5
    done
  done
}

ask() {
  host=$1; shift
  docker exec -u bot -w /home/bot "nedry-demo-$host" nedry run "$@"
}

case "${1:-}" in
  tour)
    start
    say "3/4  Your passkey"
    docker exec -it -u root nedry-demo-host-a nedry approver add admin phone
    # The same passkey for host-b: its public keys are copied, never through the hub.
    docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | docker exec -i nedry-demo-host-b sh -c 'cat > /etc/nedry/approvers.yaml'
    say "4/4  First request. Open the link on the phone"
    ask host-a --reason "First test of Nedry" -- sh -c 'echo "Hello from $(hostname), I am $(whoami)"' || echo "exit code $?"
    say "Try more, for example:"
    echo "  demo/demo.sh ask host-b --reason 'Refresh the package list' -- apt-get update"
    echo "  demo/demo.sh down" ;;
  ask) shift; ask "$@" ;;
  down)
    docker exec nedry-demo-ts tailscale --socket=/var/run/tailscale/tailscaled.sock logout 2>/dev/null || true
    docker rm -f nedry-demo-hub nedry-demo-host-a nedry-demo-host-b nedry-demo-ts >/dev/null 2>&1 || true
    docker volume rm nedry-demo-state nedry-demo-cert >/dev/null 2>&1 || true
    docker network rm nedry-demo >/dev/null 2>&1 || true
    docker image rm nedry-demo >/dev/null 2>&1 || true
    echo "Removed. Delete the passkey for nedry-demo from your phone." ;;
  *) sed -n '2,5s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
