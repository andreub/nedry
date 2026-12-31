# What is new in 0.7, step by step. demo.sh reads this file: demo/demo.sh tour 0.7
# shellcheck shell=sh disable=SC2154,SC2016,SC2034 # $name comes from demo.sh; the rest is for the shell inside
step() { say "$*"; }
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r answer || answer=; }
root() { docker exec -i -u root nedry-demo-host-git "$@"; }
# What the agent writes. With a terminal, Ctrl+C reaches it.
agent() {
  echo "\$ $1"
  tty=-i; if [ -t 0 ] && [ -t 1 ]; then tty=-it; fi
  docker exec "$tty" -u bot -w /home/bot/web -e HOME=/home/bot nedry-demo-host-git sh -c "$1" || echo "(exit code $?)"
}
rules() {
  printf 'version: 1\nrequesters:\n  bot:\n    user: bot\nrules:\n  - id: bot-read\n    who: bot\n    can: git-read\n    repos: ["%s"]\n    approval: never\n  - id: bot-push\n    who: bot\n    can: git-push\n    repos: ["%s"]\n    branches: ["bot/*"]\n    tags: ["v*"]\n    approval: required\n    approvers: [admin]\n' "$1" "$1"
}
connected() {
  tries=0
  until docker exec -u bot nedry-demo-host-git nedry status 2>/dev/null | grep -q "^hub: connected"; do
    tries=$((tries + 1)); [ $tries -lt 80 ] || { root journalctl -u nedryd -n 20 --no-pager; exit 1; }
    sleep 0.5
  done
}
hub_config() { printf '%s\n' "$2" | docker run --rm -i -v nedry-demo-config:/config nedry-demo sh -c "$1"; }
# A host with a real systemd, because the keys of a repository only go to units without privileges.
git_host() {
  docker build -q -t nedry-demo-git --target git -f demo/Dockerfile . >/dev/null
  docker rm -f nedry-demo-host-git >/dev/null 2>&1 || true
  docker exec nedry-demo-hub nedry-hub host remove host-git >/dev/null 2>&1 || true
  ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "nedry-demo").IPAddress}}' nedry-demo-ts)
  # systemd needs its own control groups, so this container is privileged.
  docker run -d --name nedry-demo-host-git --hostname host-git --network nedry-demo --add-host "$name:$ip" \
    --privileged --cgroupns private --tmpfs /run --tmpfs /tmp:exec nedry-demo-git >/dev/null
  until root systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 0.5; done
  root mount --make-rshared /
  rules github:example/web | root sh -c 'umask 077; mkdir -p /root/host-git /root/new; cp /usr/local/bin/nedry /usr/local/bin/nedry-notify /root/new/
    cat > /root/host-git/policy.yaml; /root/new/nedry install --name host-git --hub "$1" --config /root/host-git' - "$name" >/dev/null
  # A shortcut: the passkey of host-a is copied, so nothing has to be scanned.
  docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | root sh -c 'cat > /etc/nedry/approvers.yaml'
  root github.sh start
  accept host-git "$(root nedry host)"
  root nedry key add bot github:example/web | root github.sh key
  # In place of a GitHub App of yours: the hub gets its key, which starts the gate and cannot write code.
  hub_config 'grep -v "^github: " /config/hub.yaml > /tmp/hub; cat /tmp/hub > /config/hub.yaml; cat >> /config/hub.yaml' "github: {app_id: 1, key: /config/app.pem, api: \"https://nedry-demo-host-git:8444\", ca: /config/github.pem}"
  hub_config 'cat > /config/app.pem; chmod 444 /config/app.pem' "$(root cat /srv/github/api/app.pem)"
  hub_config 'cat > /config/github.pem; chmod 444 /config/github.pem' "$(root cat /srv/github/api/ca.pem)"
  docker restart -t 2 nedry-demo-hub >/dev/null
  connected
  docker exec -u bot -w /home/bot -e HOME=/home/bot nedry-demo-host-git sh -c 'mkdir -p web; nedry git setup >/dev/null; git config --global user.name Bot; git config --global user.email bot@example.com'
}

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi
say "One more host, with a pretend GitHub inside: nothing leaves this machine"
git_host

step "1/6  Reading does not ask"
echo "The policy says which repositories the agent may read. It has no key: Nedry uses it for the agent."
agent 'git clone -q git@github.com:example/web.git . && git log --oneline'
enter

step "2/6  A push asks, and opens its pull request"
echo "Open it on the phone: the repository, the branch, the commits and the files, as the host saw them, and that it opens a pull request. Approve it."
agent 'git switch -qc bot/title && echo "<h1>Hello</h1>" > index.html && git commit -qam "A better title" && nedry push --reason "The title you asked for" --pr origin bot/title'
echo "What is there now:"; root github.sh log bot/title
enter

step "3/6  Nobody here can write by themselves"
echo "The push was made by a workflow of the repository, after it checked your signature. This host only has a key that reads."
echo "This is what somebody who is root on this host, and takes that key, gets:"
root github.sh steal
echo "And with Nedry, main is not in the policy, so this one is refused at once and your phone does not ring."
agent 'nedry push --reason "Straight to main" origin HEAD:main'
enter

step "4/6  Red when it matters"
echo "This one replaces a commit that is already there, and adds a workflow, which can run with the secrets of the repository."
echo "It is red, and Approve has to be held. Deny it."
agent 'mkdir -p .github/workflows && echo "on: push" > .github/workflows/ci.yml && git add . && git commit -q --amend -m "Another title" && nedry push --reason "Deny this one" --force origin bot/title'
echo "Nothing changed there:"; root github.sh log bot/title
enter

step "5/6  A tag"
echo "A new tag, of what main has now. Approve it."
agent 'git tag -a v1.0.0 -m "First version" origin/main && nedry push --reason "The first version" origin v1.0.0'
enter

step "6/6  A branch that goes away"
echo "The branch is not needed any more. It is always red, and shows what it had. Approve it, holding the button."
agent 'nedry push --reason "It was only a trial" origin --delete bot/title'
echo "What is there now, main and the tag:"; root github.sh log --all

echo
echo "Not in this tour: nedry access, with which an agent asks for a repository and you approve once. It needs your own GitHub (see the README)."
say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
