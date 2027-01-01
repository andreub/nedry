# What is new in 0.7, step by step. demo.sh reads this file: demo/demo.sh tour 0.7
# shellcheck shell=sh disable=SC2154,SC2016,SC2034 # $name comes from demo.sh; the rest is for the shell inside
step() { say "$*"; }
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r answer || answer=; }
root() { docker exec -i -u root nedry-demo-host-git "$@"; }
# What the agent writes, in a folder of its own. With a terminal, Ctrl+C reaches it.
agent() {
  echo "\$ $2"
  tty=-i; if [ -t 0 ] && [ -t 1 ]; then tty=-it; fi
  docker exec "$tty" -u bot -w "/home/bot/$1" -e HOME=/home/bot nedry-demo-host-git sh -c "$2" || echo "(exit code $?)"
}
connected() {
  tries=0
  until docker exec -u bot nedry-demo-host-git nedry status 2>/dev/null | grep -q "^hub: connected"; do
    tries=$((tries + 1)); [ $tries -lt 80 ] || { root journalctl -u nedryd -n 20 --no-pager; exit 1; }
    sleep 0.5
  done
}
in_volume() { printf '%s\n' "$3" | docker run --rm -i -u root -v "$1:/at" nedry-demo-git sh -c "$2"; }
# A host with a real systemd, because the keys of a repository only go to units without privileges.
git_host() {
  docker build -q -t nedry-demo-git --target git -f demo/Dockerfile . >/dev/null
  docker rm -f nedry-demo-host-git nedry-demo-keeper >/dev/null 2>&1 || true
  docker volume rm nedry-demo-keeper nedry-demo-keeper-sock >/dev/null 2>&1 || true
  docker exec nedry-demo-hub nedry-hub host remove host-git >/dev/null 2>&1 || true
  ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "nedry-demo").IPAddress}}' nedry-demo-ts)
  # systemd needs its own control groups, so this container is privileged.
  docker run -d --name nedry-demo-host-git --hostname host-git --network nedry-demo --add-host "$name:$ip" \
    --privileged --cgroupns private --tmpfs /run --tmpfs /tmp:exec -v nedry-demo-view:/view nedry-demo-git >/dev/null
  until root systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'; do sleep 0.5; done
  root mount --make-rshared /
  root sh -c 'umask 077; mkdir -p /root/host-git /root/new; cp /usr/local/bin/nedry /usr/local/bin/nedry-notify /root/new/
    printf "version: 1\nrequesters:\n  bot:\n    user: bot\nrules: []\n" > /root/host-git/policy.yaml
    /root/new/nedry install --name host-git --hub "$1" --config /root/host-git
    mkdir -p /view/host-git /etc/systemd/system/nedryd.service.d; chmod 755 /view/host-git
    printf "[Service]\nReadWritePaths=/view/host-git\n" > /etc/systemd/system/nedryd.service.d/view.conf
    printf "policy: signed\nview_dir: /view/host-git\nview_url: https://%s:8443/host-git\n" "$1" >> /etc/nedry/nedryd.yaml' - "$name" >/dev/null
  # A shortcut: the passkey of host-a is copied, so nothing has to be scanned. Here it may change the policy too.
  docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | root sh -c 'cat > /etc/nedry/approvers.yaml
    nedry approver list | while IFS="$(printf "\t")" read -r who device rest; do nedry approver policy "$who" "$device" on >/dev/null; done'
  server=$(root github.sh start nedry-demo-host-git)
  echo "github: $server" | root sh -c 'cat >> /etc/nedry/nedryd.yaml; systemctl daemon-reload; systemctl restart nedryd'
  accept host-git "$(root nedry host)"
}
# Level 2: the keeper in a container of its own, without ports.
keeper() {
  in_volume nedry-demo-keeper 'cat > /at/keeper.yaml; chown -R 65533 /at; chmod 700 /at' \
    "{data: /data, api: \"https://nedry-demo-host-git:8444\", ca: /data/ca.pem, ssh: $server}"
  in_volume nedry-demo-keeper 'cat > /at/ca.pem; chown 65533 /at/ca.pem' "$(root cat /srv/github/api/ca.pem)"
  in_volume nedry-demo-keeper-sock 'cat > /dev/null; chown 65533 /at' ''
  docker run -d --name nedry-demo-keeper --network nedry-demo --user 65533 --read-only --cap-drop ALL --security-opt no-new-privileges \
    --memory 64m -v nedry-demo-keeper:/data -v nedry-demo-keeper-sock:/run/nedry-keeper -e NEDRY_KEEPER_CONFIG=/data/keeper.yaml \
    nedry-demo-git nedry-keeper >/dev/null
  tries=0
  until docker exec nedry-demo-keeper test -S /run/nedry-keeper/socket; do
    tries=$((tries + 1)); [ $tries -lt 40 ] || { docker logs nedry-demo-keeper; exit 1; }
    sleep 0.25
  done
  # In place of the GitHub App that you make on the phone: the pretend GitHub has one ready.
  docker exec nedry-demo-keeper pretend-github app /run/nedry-keeper/socket
  # The hub of the demo again, with the module on.
  in_volume nedry-demo-config 'grep -v "^keeper: " /at/hub.yaml > /tmp/hub; cat /tmp/hub - > /at/hub.yaml' 'keeper: {level: apart}'
  docker rm -f nedry-demo-hub >/dev/null
  run_hub -v nedry-demo-keeper-sock:/run/nedry-keeper:ro
  connected
  docker exec -u bot -w /home/bot -e HOME=/home/bot nedry-demo-host-git sh -c 'mkdir -p web notes; git config --global user.name Bot; git config --global user.email bot@example.com'
}

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi
say "One more host, with a pretend GitHub inside: nothing leaves this machine"
git_host
keeper

step "1/8  The module is on, and the keeper believes one host"
echo "The keeper is the only part that can write to GitHub. It takes nothing from a host until you give it its public keys, in the terminal:"
echo '$ sudo nedry keeper trust | docker exec -i keeper nedry-keeper trust'
root nedry keeper trust | docker exec -i nedry-demo-keeper nedry-keeper trust
echo "On the phone, the settings say the level, its risk, and that host: https://$name/settings"
echo "Only look: GitHub and its App are pretend here, so the button that chooses repositories goes to a page that does not exist. One is ready."
enter

step "2/8  The agent asks for a repository"
echo "It has none yet. Open the request: what it gets, and that it never includes main. Approve it."
agent . 'nedry access --reason "To fix the title, as you asked" github:example/web'
enter

step "3/8  Reading does not ask"
agent web 'nedry git setup && git clone -q git@github.com:example/web.git . && git log --oneline'
enter

step "4/8  A push asks, and opens its pull request"
echo "Open it: the repository, the branch, the commits and the files, as the host saw them. Approve it."
agent web 'git switch -qc bot/title && echo "<h1>Hello</h1>" > index.html && git commit -qam "A better title" && nedry push --reason "The title you asked for" --pr origin bot/title'
echo "What is there now:"; root github.sh log bot/title
enter

step "5/8  Nobody here can write without you"
echo "This is what somebody who is root on this host, and takes its key, gets:"
root github.sh steal
echo "And with Nedry, main is refused at once. Your phone does not ring."
agent web 'nedry push --reason "Straight to main" origin HEAD:main'
enter

step "6/8  Red when it matters"
echo "This one replaces a commit that is already there, and adds a workflow, which can run with the secrets of the repository."
echo "It is red, and Approve has to be held. Deny it."
agent web 'mkdir -p .github/workflows && echo "on: push" > .github/workflows/ci.yml && git add . && git commit -q --amend -m "Another title" && nedry push --reason "Deny this one" --force origin bot/title'
echo "Nothing changed there:"; root github.sh log bot/title
enter

step "7/8  A new repository"
echo "It is private. Approve it, and the agent can use it."
agent notes 'nedry access --new --reason "A place for the notes" github:example/notes && git clone -q git@github.com:example/notes.git . && git log --oneline'
enter

step "8/8  A branch that goes away"
echo "It is not needed any more. It is always red, and shows what it had. Approve it, holding the button."
agent web 'nedry push --reason "It was only a trial" origin --delete bot/title'
echo "What is there now:"; root github.sh log --all

say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
