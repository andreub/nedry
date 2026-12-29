# What is new in 0.3, step by step. demo.sh reads this file: demo/demo.sh tour 0.3
# shellcheck shell=sh disable=SC2154 # $name comes from demo.sh
step() { say "$*"; }
# The name is needed: a POSIX `read` has to put it somewhere.
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r _ || true; }
bot() { echo "\$ $*"; docker exec -u bot -w / nedry-demo-host-a "$@" || echo "(exit code $?)"; }
root() { echo "# $*"; docker exec -u root nedry-demo-host-a "$@"; }

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi

step "1/5  Who am I, and does it work?"
bot nedry version
bot nedry status
bot nedry whoami
echo
echo "The settings show the version of each host too: https://$name/settings"
enter

step "2/5  An agent learns how to ask"
bot sh -c 'nedry skill show | head -12'
echo "…"
echo "With \"nedry skill setup\", Claude Code or Codex read that guide when they need it."
enter

step "3/5  The host shows its own page of each request"
echo "Open both pages and compare them. If they were different, the hub would be lying."
echo "It runs as root, so press and hold the button for a second to approve it. The settings let you change that."
(
  tries=0
  while [ $tries -lt 100 ]; do
    page=$(docker exec nedry-demo-host-a sh -c 'cd /view/host-a && ls *.html 2>/dev/null' | head -1)
    [ -z "$page" ] || { printf '\nPage of the host: https://%s:8443/host-a/%s\n' "$name" "$page"; break; }
    tries=$((tries + 1)); sleep 0.2
  done
) &
ask host-a --reason "Compare the two pages" -- sh -c 'echo "Done as $(whoami)"' || echo "(exit code $?)"
wait
enter

step "4/5  Change the policy from the phone"
echo "First root lets your passkeys sign policies for host-a. The phone cannot give itself that permission."
docker exec nedry-demo-host-a nedry approver list | cut -f2 | while read -r device; do
  docker exec -u root nedry-demo-host-a nedry approver policy admin "$device" on </dev/null
done
bot nedry whoami
cat <<T

  1. Open https://$name/settings, and there host-a, Policy.
  2. Change  run_as: [root, www-data]  to  run_as: [www-data]
  3. Propose it, look at what the bot would lose, compare with the page of the host, and sign.
T
enter "Press Enter when the page says that it is done."
bot nedry whoami
echo "A command as root is now refused without asking you:"
bot nedry run -- id
echo "To go back: on the same page, load the earlier policy and sign it."
enter

step "5/5  Stop everything at once"
root nedry lock
bot nedry run --as www-data -- id
root nedry unlock
enter

say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
