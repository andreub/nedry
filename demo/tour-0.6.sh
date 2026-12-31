# What is new in 0.6, step by step. demo.sh reads this file: demo/demo.sh tour 0.6
# shellcheck shell=sh disable=SC2154 # $name comes from demo.sh
step() { say "$*"; }
# The name is needed: a POSIX `read` has to put it somewhere.
enter() {
  printf '\n%s ' "${1:-Press Enter to go on.}"; read -r _ || true
  mine || { echo "Another tour started after this one, which ends here. Go on in the other one."; exit 0; }
}
# Two tours would use the same host: the last one that started has it. The mark is in that host, whoever starts them, and
# whoever reads it to write something does it with the lock that changes it.
turn=$$-$(date +%s)
take() { in_a flock /run/tour.lock sh -c 'echo "$1" > /etc/nedry/tour' - "$turn"; }
leave() { in_a flock /run/tour.lock rm -f /etc/nedry/tour; }
mine() { [ "$(in_a cat /etc/nedry/tour 2>/dev/null </dev/null)" = "$turn" ]; }
in_a() { docker exec -i -u root nedry-demo-host-a "$@"; }
updates() { docker exec -i -u nedry-updates -e NEDRY_SOCKET=/run/nedry/r/nedry-updates.sock -e STATE_DIRECTORY=/var/lib/nedry-updates nedry-demo-host-a "$@"; }
# GitHub says that this is the newest version. The rest of the checker is the real one.
newest() { in_a flock /run/tour.lock sh -c '[ "$(cat /etc/nedry/tour)" != "$2" ] || echo "https://github.com/andreub/nedry/releases/tag/v$1" > /srv/pretend/newest' - "$1" "$turn"; }
look() { updates nedry-updates || echo "(it stopped)"; }
# As before the tour, also if it is cut in the middle.
clean() {
  in_a pkill -u nedry-updates >/dev/null 2>&1 || true
  in_a sh -c 'cd /etc/nedry; [ ! -d /srv/before ] || { cp -p /srv/before/* .; rm -r /srv/before; }
    rm -rf /etc/nedry/more.yaml /srv/pretend /srv/config /var/lib/nedry-updates /etc/nedry-updates.conf /usr/local/bin/curl /usr/local/bin/nedry-updates /usr/local/sbin/nedry-update' >/dev/null 2>&1 || true
}

news=
trap '[ -z "$news" ] || { kill "$news" && wait "$news"; } 2>/dev/null || true; ! mine || { leave; clean; docker restart nedry-demo-host-a >/dev/null; }' EXIT
trap 'exit 1' INT TERM HUP
take 2>/dev/null || true
clean
start
take
if [ -z "$(in_a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi

step "1/5  A user that may only ask for updates"
in_a sh -c 'id nedry-updates >/dev/null 2>&1 || useradd --system --no-create-home nedry-updates
  mkdir -p /srv/before /srv/pretend /srv/config /var/lib/nedry-updates; cp -p /etc/nedry/policy.yaml /srv/before/
  chown nedry-updates /var/lib/nedry-updates
  sed "s/^rules:/  nedry-updates:\n    user: nedry-updates\nrules:/" /etc/nedry/policy.yaml > /srv/config/policy.yaml
  echo "  - {id: updates, who: nedry-updates, can: updates, wait_hours: 24, run_as: [root], approval: required, approvers: [admin]}" >> /srv/config/policy.yaml
  printf "LOOK_AGAIN=6 SECONDS_TO_WORK=6\n" > /etc/nedry-updates.conf
  cat > /usr/local/bin/curl; chmod 755 /usr/local/bin/curl' <<'R'
#!/bin/sh
for url; do :; done
case $url in
  *token*) echo '{"token":"pretend"}' ;;
  *manifests*) echo "docker-content-digest: sha256:$(printf %064d 6)" ;;
  *) cat /srv/pretend/newest ;;
esac
R
in_a sh -c 'cat > /usr/local/bin/nedry-updates; chmod 755 /usr/local/bin/nedry-updates' < systemd/nedry-updates
in_a sh -c 'cat > /usr/local/sbin/nedry-update; chmod 755 /usr/local/sbin/nedry-update' <<'R'
#!/bin/sh
echo "pretend update to $1: nothing changed"
R
echo "This is what the policy of host-a gains:"
echo yes | in_a nedry policy set /srv/config
until updates nedry whoami >/dev/null 2>&1; do sleep 0.5; done
echo "It asks for another command, and the host refuses at once. Your phone does not ring:"
echo "\$ nedry run -- id"
updates nedry run --dir / -- id || echo "(exit code $?)"
enter

step "2/5  Nedry asks for its own update"
echo "The checker is the real one; GitHub and the update are pretend. The request says how long it waits: a day."
echo "Do NOT answer it yet. In a few seconds an even newer version comes out."
newest 9.1.0
(sleep 25; newest 9.2.0) &
news=$!
echo "When the one of 9.2.0 arrives, look at the list: the one of 9.1.0 is cancelled. Then DENY the one of 9.2.0."
look
enter

step "3/5  A version that you denied is not asked for again"
look
enter

step "4/5  An update that does not work"
echo "Approve this one. The pretend update changes nothing, so the checker sees it and stops there."
newest 9.3.0
look
enter

step "5/5  A policy that is not the one of its folder"
echo "In a real host that folder is your repository. Here the notification comes at once; the usual wait is an hour."
in_a sh -c 'echo "policy_folder: {path: /srv/config, after_minutes: 0}" > /etc/nedry/more.yaml; echo "# a change that nobody installed" >> /srv/config/policy.yaml'
docker restart nedry-demo-host-a >/dev/null
ready host-a
echo "Open the notification: it goes to host-a and shows the line that is different. The same page: https://$name/policy/host-a"
until in_a nedry status 2>/dev/null | grep NOTE; do sleep 0.5; done
enter

say "That is all. If something was not right, it is not ready to be published."
echo "host-a goes back to how it was. To remove the demo: demo/demo.sh down"
