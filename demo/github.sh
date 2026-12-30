#!/bin/sh
# A pretend GitHub inside the demo's host: an SSH server with one repository, example/web. Each key opens one command.
#   github.sh start              make it, start it and tell Nedry to use it
#   github.sh key READ_OR_WRITE  register the key that `nedry key add` printed on standard input
#   github.sh log BRANCH         the last commits that it has
#   github.sh stop               Nedry goes back to the real GitHub
set -eu
at=/srv/github
case "$1" in
  start)
    useradd --system --no-create-home --home-dir / --shell /bin/sh git; usermod -p '*' git
    mkdir -p /run/sshd "$at/example" "$at/work"; cd "$at"
    ssh-keygen -q -t ed25519 -N '' -f host
    git init -q --bare -b main example/web.git; git init -q -b main work
    printf '<h1>Example</h1>\n' > work/index.html
    git -C work add .; git -C work -c user.name=Ana -c user.email=ana@example.com commit -qm "First version"
    git -C work push -q "$at/example/web.git" main; chown -R git example; touch keys
    printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s/host\nPidFile none\nAuthorizedKeysFile %s/keys\nStrictModes no\nUsePAM no\nAcceptEnv GIT_PROTOCOL\nPasswordAuthentication no\n' "$at" "$at" > sshd_config
    /usr/sbin/sshd -f "$at/sshd_config" -E "$at/log"
    printf 'github: {host: 127.0.0.1, port: 2222, host_key: "%s"}\n' "$(cut -d' ' -f1,2 host.pub)" >> /etc/nedry/nedryd.yaml
    systemctl restart nedryd ;;
  key)
    program=git-upload-pack; [ "$2" = read ] || program=git-receive-pack
    # shellcheck disable=SC2016 # the variable is for the shell of that server
    printf 'command="case $SSH_ORIGINAL_COMMAND in %s*) cd %s && exec git-shell -c \\"$SSH_ORIGINAL_COMMAND\\";; esac; exit 9",restrict %s\n' "$program" "$at" "$(sed -n 's/^ *Key: *//p')" >> "$at/keys" ;;
  log) git -c safe.directory='*' -C "$at/example/web.git" log --oneline --decorate=short -3 "$2" ;;
  stop) sed -i '/^github: /d' /etc/nedry/nedryd.yaml; systemctl restart nedryd ;;
esac
