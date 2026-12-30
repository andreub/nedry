# What is new in 0.5, step by step. demo.sh reads this file: demo/demo.sh tour 0.5
# shellcheck shell=sh disable=SC2154,SC2016 # $name comes from demo.sh; the rest is for the shell inside
step() { say "$*"; }
# The name is needed: a POSIX `read` has to put it somewhere.
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r _ || true; }
try() { echo "\$ nedry run $*"; ask host-a "$@" || echo "(exit code $?)"; }

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi

step "1/5  A command"
echo "Open it on the phone. Who, where, why and what are there without scrolling. Open the details too, and approve it."
try --reason "See the new page" -- sh -c 'echo "I am $(whoami) on $(hostname)"'
enter

step "2/5  An update of Nedry"
echo "It has another icon and colour, and says from which version to which one. It is a pretend one, which updates nothing."
docker exec -i -u root nedry-demo-host-a sh -c 'cat > /usr/local/sbin/nedry-update && chmod 755 /usr/local/sbin/nedry-update' <<'R'
#!/bin/sh
echo "pretend update to $1: nothing changed"
R
try --reason "Update Nedry" -- /usr/local/sbin/nedry-update 9.9.9
docker exec -u root nedry-demo-host-a rm /usr/local/sbin/nedry-update
enter

step "3/5  A warning out of sight"
echo "This command is long, so its warning is below the screen, and the buttons say so. Deny it."
long=$(printf 'word %.0s' $(seq 1 150))
try --reason "Deny this one" -- sh -c "echo $long"
enter

step "4/5  Red only when it matters"
echo "Both run in the same folder, which the bot can change. The first one does not read it: no warning, only a detail."
echo "The second one runs a file from there: red. Approve or deny them as you like."
docker exec -u bot nedry-demo-host-a sh -c 'mkdir -p /tmp/tour && echo "echo built" > /tmp/tour/build.sh'
try --dir /tmp/tour --reason "It does not read the folder" -- id
try --dir /tmp/tour --reason "It runs a file of the folder" -- env sh ./build.sh
docker exec -u bot nedry-demo-host-a rm -r /tmp/tour
enter

step "5/5  The history stays"
echo "Look at the list: https://$name"
echo "Press the numbers above the history to filter it, and open an old request."
enter "Then press Enter here to restart the hub."
docker restart nedry-demo-hub >/dev/null
until docker exec -u bot nedry-demo-host-a nedry status | grep -q "^hub: connected"; do sleep 0.5; done
echo "The hub is back. Load the list again: everything is still there."
enter

say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
