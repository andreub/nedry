# What is new in 0.4, step by step. demo.sh reads this file: demo/demo.sh tour 0.4
# shellcheck shell=sh disable=SC2154,SC2016 # $name comes from demo.sh; the rest is sed
step() { say "$*"; }
# The name is needed: a POSIX `read` has to put it somewhere.
enter() { printf '\n%s ' "${1:-Press Enter to go on.}"; read -r _ || true; }
in_a() { docker exec -u bot -w / nedry-demo-host-a "$@" || echo "(exit code $?)"; }
root_b() { docker exec -i -u root nedry-demo-host-b "$@"; }
far() { echo "\$ nedry run --on host-b $*"; ask host-a --on host-b "$@" || echo "(exit code $?)"; }

start
if [ -z "$(docker exec nedry-demo-host-a nedry approver list)" ]; then
  say "First, your passkey on host-a"
  docker exec -it -u root nedry-demo-host-a nedry approver add admin
fi
# A shortcut for host-b: its files are copied.
if [ -z "$(docker exec nedry-demo-host-b nedry approver list)" ]; then
  docker exec nedry-demo-host-a cat /etc/nedry/approvers.yaml | root_b sh -c 'cat > /etc/nedry/approvers.yaml'
fi

step "1/5  Without a rule, host-b says no"
root_b sed -i '/^  - id: tour-from-host-a$/,$d' /etc/nedry/policy.yaml
echo "The bot of host-a asks for host-b. Nothing reaches your phone:"
echo "\$ nedry run --on host-b -- id"
in_a nedry run --on host-b -- id
enter

step "2/5  With a rule, you decide on the phone"
root_b sh -c 'cat >> /etc/nedry/policy.yaml' <<'R'
  - id: tour-from-host-a
    who: bot
    from: host-a
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
R
echo "host-b has a new rule, with \"from: host-a\". Look at the phone: host-b is the big name, and below, who asks."
far --reason "Where does this run?" -- sh -c 'echo "I am $(whoami) on $(hostname)"'
echo "It ran on host-b, and what it said came back here."
enter

step "3/5  Deny one, and cancel another"
echo "Deny this one on the phone:"
far --reason "Deny this one" -- id
printf '\nThe next one: do not touch the phone, and press Ctrl+C here. It goes away from the phone too.\n'
trap : INT
far --reason "Cancel this one with Ctrl+C" -- id
trap - INT
enter

step "4/5  The output can stay on its host"
root_b sh -c 'echo "    return_output: false" >> /etc/nedry/policy.yaml'
echo "The output passes through the hub, which could read it. With \"return_output: false\" only the exit code comes back:"
far --reason "The output stays there" -- sh -c 'echo secret; exit 3'
echo "It has to say 3, and not \"secret\"."
root_b sed -i '/^  - id: tour-from-host-a$/,$d' /etc/nedry/policy.yaml
enter

step "5/5  Updates that go back by themselves"
echo "The real ones need systemd and a compose file, which this demo does not have. This tries the script that updates the"
echo "hub, with pretend hubs that do not start, never answer, or fall over. It takes about two minutes."
printf 'Type yes to see it, or press Enter to skip it: '; read -r answer || answer=
[ "$answer" != yes ] || ./update-test.sh

say "That is all. If something was not right, it is not ready to be published."
echo "To remove the demo: demo/demo.sh down"
