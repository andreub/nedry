# What is new in 0.3, step by step. demo.sh reads this file: demo/demo.sh tour 0.3
# shellcheck shell=sh disable=SC2154 # $name comes from demo.sh
step() { say "$*"; }
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r answer || answer=; }
bot() { echo "\$ $*"; docker exec -u bot -w / nedry-demo-host-a "$@" || echo "(exit code $?)"; }
root() { echo "# $*"; docker exec -u root nedry-demo-host-a "$@"; }

# A host with a real systemd, because the key of a repository goes to a unit without privileges.
git_host() {
  docker build -q -t nedry-demo-git --target git -f demo/Dockerfile . >/dev/null
  docker rm -f nedry-demo-host-git >/dev/null 2>&1 || true
  ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "nedry-demo").IPAddress}}' nedry-demo-ts)
  # systemd needs its own control groups, so this container is privileged.
  docker run -d --name nedry-demo-host-git --hostname host-git --network nedry-demo --add-host "$name:$ip" \
    --privileged --cgroupns private --tmpfs /run --tmpfs /tmp:exec nedry-demo-git >/dev/null
  until docker exec nedry-demo-host-git systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 0.5; done
  docker exec nedry-demo-host-git mount --make-rshared /
  docker exec -i nedry-demo-host-git sh -c 'umask 077; mkdir -p /root/host-git /root/new; cp /usr/local/bin/nedry /root/new/
    printf "bot:\n  user: bot\n" > /root/host-git/requesters.yaml; cat > /root/host-git/policy.yaml
    /root/new/nedry install --name host-git --hub "$1" --config /root/host-git' - "$name" <<Y >/dev/null
version: 1
rules:
  - id: bot-read
    who: bot
    can: git-read
    repos: ["$1"]
    approval: never
Y
}

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi

step "1/6  Who am I, and does it work?"
bot nedry version
bot nedry status
bot nedry whoami
echo
echo "The settings show the version of each host too: https://$name/settings"
enter

step "2/6  An agent learns how to ask"
bot sh -c 'nedry skill show | head -12'
echo "…"
echo "With \"nedry skill setup\", Claude Code or Codex read that guide when they need it."
enter

step "3/6  The host shows its own page of each request"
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

step "4/6  Change the policy from the phone"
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

step "5/6  Stop everything at once"
root nedry lock
bot nedry run --as www-data -- id
root nedry unlock
enter

step "6/6  Read a private repository of GitHub without asking (optional)"
echo "The agent never sees the key, and with it nothing can be pushed."
# As people write it: owner/name, with github: or the address of the page.
while :; do
  enter "Repository as owner/name, or Enter to skip:"
  repo=$(printf '%s' "$answer" | sed -E 's#^(https://github\.com/|git@github\.com:|github:)##; s#(\.git)?/*$##')
  [ -n "$repo" ] || break
  if printf '%s' "$repo" | grep -qE '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'; then repo=github:$repo; break; fi
  echo "That is not a repository. For example: owner/name"
done
if [ -n "$repo" ]; then
  git_host "$repo"
  docker exec -u root nedry-demo-host-git nedry key add bot "$repo"
  enter "Register that key, and press Enter."
  docker exec -u bot -w /home/bot -e HOME=/home/bot nedry-demo-host-git sh -c '
    nedry git setup && git clone "git@github.com:${1#github:}.git" repo && git -C repo log --oneline -3 &&
    echo "Now a push, which has to fail:" && ! git -C repo push origin HEAD:refs/heads/nedry-demo-test' - "$repo" || echo "(exit code $?)"
  echo "When you finish, delete the key in the settings of the repository."
fi

say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
