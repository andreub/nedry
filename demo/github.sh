#!/bin/sh
# A pretend GitHub inside the demo's host: an SSH server with one repository, example/web, and the part of the API that the
# keeper uses. Nothing leaves this machine.
#   github.sh start NAME    make it, start it and print how to reach it, for the host and for the keeper
#   github.sh steal         push to main with the key of this host, without Nedry
#   github.sh log BRANCH    the last commits of example/web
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
    printf 'Port 2222\nListenAddress 0.0.0.0\nHostKey %s/host\nPidFile none\nAuthorizedKeysFile %s/keys\nStrictModes no\nUsePAM no\nAcceptEnv GIT_PROTOCOL\nPasswordAuthentication no\n' "$at" "$at" > sshd_config
    /usr/sbin/sshd -f "$at/sshd_config" -E "$at/log"
    # A unit, so that it stays when this ends.
    systemd-run -q --unit=pretend-github pretend-github "$at/api" "$at" "$2" 8444
    tries=0; until [ -s "$at/api/ca.pem" ]; do tries=$((tries + 1)); [ $tries -lt 60 ] || { journalctl -u pretend-github >&2; exit 1; }; sleep 0.5; done
    printf '{host: %s, port: 2222, host_key: "%s"}\n' "$2" "$(cut -d' ' -f1,2 host.pub)" ;;
  log) git -c safe.directory='*' -C "$at/example/web.git" log --oneline --decorate=short -3 "$2" ;;
  steal)
    export GIT_SSH_COMMAND="ssh -i /etc/nedry/keys/bot/github/example/web.read -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
    echo '$ git push git@github.com:example/web.git main'
    git -C "$at/work" push git@127.0.0.1:example/web.git main 2>&1 | head -2 ;;
esac
