# Nedry

[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)

<img src="docs/assets/nedry-logo.svg" alt="Nedry logo: a smirking operator with glasses, a headset and a microphone" width="140">

**Approve privileged commands from your phone.** A program without privileges, such as an AI assistant, asks to run something that it is not allowed to do alone, such as a command as root. You see exactly what will run, approve it with your face, fingerprint or PIN, and
only then does the machine run it.

**[See how it works](https://andreub.github.io/nedry/)**, with a simulation in the browser ([en español](https://andreub.github.io/nedry/es/)).

> Status: prototype. You can approve commands on throwaway containers from a phone (see the demo). Installing it on real machines is starting, with the images of each release.

```
assistant ──► nedry run -- apt-get install -y jq
                 │
              nedryd (root, on that machine) ──► hub ──► your phone: read it, approve
                 ▲                                            │
                 └──────── verifies your signature ◄──────────┘   …and only then runs it
```

What makes it different from an "Approve" button in a chat:

- **The machine checks your signature itself.** Taking over the hub, the notification channel or the network is not enough to run anything.
- **You approve exact bytes.** Scripts are shown in full, and the approved copy is the one that runs.
- **Post-quantum.** Every approval has two signatures from one confirmation (ES256 and ML-DSA-65), and Nedry's connections require X25519MLKEM768.
- **Many machines, one passkey.** Each machine keeps its own rules and its own list of accepted keys.

## Read more

- [Roadmap](ROADMAP.md): what is done and what comes next.
- [Technical design](docs/design.md). Short on time: sections 1 (summary), 4 (life of a request) and 10 (security).
- For your assistant: [llms.txt](https://andreub.github.io/nedry/llms.txt) says where everything is, and which steps are only for you.

To see which version is installed: `nedry version` on a host, and `docker compose exec hub nedry-hub version` in the folder of its `compose.yaml`. `nedry status` says if the two work together, and `nedry --help` lists every command.

## Try it with your phone

Needs Docker, a [Tailscale](https://tailscale.com) account with HTTPS certificates enabled, and Tailscale on the phone. Everything runs in containers on your computer.

```bash
demo/demo.sh tour      # about 5 minutes: it guides you step by step
demo/demo.sh tour 0.6  # what is new in 0.6, step by step
demo/demo.sh up        # update it later, keeping your hosts and passkeys
demo/demo.sh telegram  # optional: get the links in Telegram, with a bot of yours
demo/demo.sh down      # removes everything here, and says what to delete in Tailscale and on your phone
```

The address without a path (`https://nedry-demo…`) lists every request, live, and the history: finished requests, and hosts and passkeys that came in or left. The hub keeps the last 200 requests in its `data` folder, with their variables and attached files, so protect the backups of that folder. Add it to the home screen and turn on notifications in its settings (the button at the top right): Telegram is not needed. The settings also say how to approve dangerous commands (as root, or with a serious warning): hold the button for a second (the default), press it twice, or once.

Save the passkey in the phone's own password manager (Apple Passwords, Google Password Manager). Some others cannot make the post-quantum signature.

### An Android phone only offers NFC, USB or another device

Then the phone has nowhere to save the passkey. Check this in its settings, and try again with Chrome:

1. It has a screen lock: PIN, pattern or password.
2. In "Passwords, passkeys and accounts", the password manager of Google is on. Some phones call it something else: search for "passkey" or "autofill". On a Xiaomi, choosing Google as the password service was what fixed it.
3. Chrome, Google Play services and the system are up to date.

If it is still the same, [open an issue](https://github.com/andreub/nedry/issues) with the model, the version of Android and the one of the maker's system (HyperOS or MIUI, for example).

## Try the tests

You only need Docker: nothing is installed on your machine. GitHub runs all of them on every pull request, and `main` only takes the ones that pass and have an approval from a maintainer other than the author (the owner can merge without one).

```bash
docker build -t nedry-dev -f dev.Dockerfile .
./dev.sh sh -c 'cargo build && cargo test --workspace'

# The page, in a real browser
docker build -t nedry-browser -f browser.Dockerfile .
(cd web && npm ci --ignore-scripts)
./dev.sh --browser sh -c 'cargo build && cargo test -p nedry-e2e --test browser -- --ignored'

# Real systemd units, with the service files installed. This container is privileged
docker build -t nedry-systemd -f systemd.Dockerfile .
./dev.sh --systemd sh -c 'cargo build && cargo test -p nedry-e2e --test systemd --test install --test update --test git -- --ignored --test-threads 1'

# The two images of a release, and updating a hub. They use the Docker of this machine, with names of their own
./images-test.sh
./update-test.sh
```

Every night GitHub repeats the end-to-end tests five times on one processor, to find the ones that fail only on a slow machine. The same here: `./dev.sh sh -c 'cargo build && ./repeat.sh 5 cargo test -p nedry-e2e'`. A test that fails shows what the hub and the hosts said.

The builds are kept in the Docker volume `nedry-target`. If you work in several checkouts (Git worktrees, for example), give each one its own volume, so that they do not wait for each other or reuse each other's builds:

```bash
NEDRY_TARGET=nedry-target-2 ./dev.sh cargo test
```

`crates/nedry-e2e/tests/e2e.rs` starts a hub and two hosts, and then attacks them. It is the quickest way to see what Nedry protects against.

| Folder | What it is |
|---|---|
| `crates/nedry` | The command, and the root daemon that runs what was approved |
| `crates/nedry-hub` | The web service that relays requests and answers |
| `crates/nedry-approval` | Verifies the two signatures. The only code that can authorize a request |
| `crates/nedry-policy` | Who may ask for what, and warnings |
| `crates/nedry-core`, `nedry-http` | The request format; post-quantum TLS and a small HTTP client |
| `crates/nedry-notify` | Optional notifications (Telegram, webhook), in a process without privileges |
| `systemd` | Service files for a host, with their sandbox |
| `examples` | A hub and the files of a host, ready to copy |
| `site` | The [project page](https://andreub.github.io/nedry/), in English and Spanish |
| `web` | The approval page. `web/dist` is committed: run `web/build.sh` after changing `web/src` |
| `crates/nedry-testkey`, `nedry-e2e` | Software passkey and end-to-end tests |

## Run a hub

One hub is enough for all your hosts. It needs Docker on a machine that is always on, preferably not one of the hosts it protects, and [Tailscale](https://tailscale.com) with HTTPS certificates enabled. It holds nothing that can approve a request.

```bash
git clone https://github.com/andreub/nedry && cd nedry/examples/hub
mkdir data && sudo chown 65532 data
docker compose up -d tailscale
docker compose exec tailscale tailscale up --hostname=nedry --accept-dns=false   # prints a link: open it and allow the node
docker compose exec tailscale tailscale status --json | grep -E '"(ID|HostName)":'  # each device has its ID above its name
nano hub.yaml                 # the ID of your phone goes in viewers
docker compose up -d
```

The address of the hub is `https://nedry.YOUR-TAILNET.ts.net`, and it is the `--hub` of every host. The name must never change, because passkeys are bound to it. The first page takes up to a minute, while the certificate arrives. [`hub.yaml`](examples/hub/hub.yaml) and [`compose.yaml`](examples/hub/compose.yaml) are the whole configuration; after a change in `hub.yaml`, `docker compose restart hub`. Every host has to be in the same tailnet ([install Tailscale](https://tailscale.com/download/linux) on it, also on the machine of the hub if it is a host), and your tailnet must let them reach the hub on port 443.

**To update the hub from the phone** (0.4.0), its machine has to be a host too ([below](#install-on-a-host)). The [script](examples/hub/nedry-hub-update) and its [settings](examples/hub/nedry-hub-update.conf) are in the same folder, `examples/hub`. Install them once:

```bash
sudo install -m 755 nedry-hub-update /usr/local/sbin/
sudo install -m 600 nedry-hub-update.conf /etc/ && sudo nano /etc/nedry-hub-update.conf   # the folder of compose.yaml
```

Then anybody who may ask on that host asks for the version, and you approve it: `nedry run --reason "Update the hub" -- nedry-hub-update VERSION`, with `--on HOST` from another one. If the new hub does not work, the one before comes back by itself, with its data. The [notes of the last release](https://github.com/andreub/nedry/releases/latest) have the command ready to copy, with the digest (`VERSION@sha256:…`): the phone shows exactly which image it is. It takes a version, never `latest`, so that you know what you approve. The version stays in `.env`, as `NEDRY_HUB_IMAGE`, which wins over `compose.yaml`. Do not update with `docker compose pull` or a tool such as Watchtower instead: nobody approves that, and it does not go back. Going back takes up to about four minutes. Whoever can write in that folder decides what the hub runs, so it must belong to root or to the admin. The output of the command says how it ended; if neither version works, repair it on that machine: `docker compose logs hub`.

## Install on a host

It needs systemd, a C library as new as the one of Debian 13, Tailscale, Docker to get the program (or build it elsewhere and copy it), and the hub running. Use a folder that no other user can write to, because root is going to run that file:

```bash
id=$(docker create --pull always ghcr.io/andreub/nedry-host:latest x)
docker cp "$id":/nedry . && docker cp "$id":/my-host . && docker rm "$id"
nano my-host/policy.yaml      # who may ask, and what for: read it and change it
id bot                        # that user must exist already: sudo useradd --create-home --shell /bin/bash bot
sudo ./nedry install --name my-host --hub nedry.example.com --config my-host/
sudo nedry verify
```

`--name` is how the hub and the other hosts will know this one, and `--hub` is the name of the hub, without `https://`.

The installer shows a QR code: scan it with your phone and add the host with your passkey. The first time, the page helps you to create it; the same one is good for every host. To show the code again: `sudo nedry approver add admin`. Once it is added, that says so and changes nothing; for a second, different passkey: `sudo nedry approver add admin --another`. The settings show where nobody can approve, and there you can change the passkey on every host, or remove a host.

`sudo nedry verify` changes nothing, and you can run it as often as you want. It ends with an error if a line starts with `FAIL`. The usual ones:

| It says | What to do |
|---|---|
| the hub has not accepted this host | `sudo nedry approver add admin`, scan the code and add it from the phone |
| no passkey yet | The same: that also makes this host trust your passkey |
| the user of a requester is in `docker`, or has `sudo` without a password | It is root without asking. Take it out (`sudo gpasswd -d bot docker`) and close its sessions (`sudo loginctl terminate-user bot`) |
| the policy is not valid | It says the line. Until then, this host refuses everything |

**To check that an image is the one that this repository made**, before you use it, with the [GitHub CLI](https://cli.github.com) signed in. It works for `nedry-hub` too:

```bash
image=ghcr.io/andreub/nedry-host:latest
docker pull $image
gh attestation verify "oci://$(docker inspect --format '{{index .RepoDigests 0}}' $image)" -R andreub/nedry
```

To build it yourself instead: `docker build --target host -t ghcr.io/andreub/nedry-host:latest .` in a clone of this repository, at the tag of the [last release](https://github.com/andreub/nedry/releases/latest), and leave out `--pull always` above. The registry `ghcr.io` has no post-quantum key exchange, and that signature is not post-quantum either: building it, from a clone that you trust, avoids both. The licences of the libraries are in the images, in `/THIRD-PARTY.txt`.

**Changing the policy from the phone** is off until you turn it on, on the host:

1. Serve `/run/nedry/view` over HTTPS with your own web server, on a name that is not the hub's. It is the page of the host that you compare with the hub's before signing.
2. In `/etc/nedry/nedryd.yaml`, add these lines and restart `nedryd`:

   ```yaml
   policy: signed
   view_dir: /run/nedry/view
   view_url: https://view.host.example.com
   ```

3. Give the permission to your passkey: `sudo nedry approver list`, then `sudo nedry approver policy admin DEVICE on`.

After that, **Settings → the host → Policy** on the hub's page.

`my-host/` has [`policy.yaml`](examples/host/policy.yaml): what each requester may ask for, and in its `requesters` section which Unix user is behind each name. An older host with a `requesters.yaml` next to it still works; a policy with the section must not have that file. Without `--config` the host refuses everything. To update, get the new program and run `sudo ./nedry install`; add `--config` when the policy changes. `sudo nedry uninstall` removes it.

By hand, on the host:

```bash
sudo nedry lock                  # refuse everything now, also what was waiting; add a requester's name for only one
sudo nedry unlock
sudo nedry policy show
sudo nedry policy check my-host  # what each requester would gain and lose
sudo nedry policy set my-host    # the same, asks, and changes it without a restart
```

**To let a requester use repositories of GitHub** (0.7.0) without giving it a key. It asks for one, you approve once, and from then on it reads without asking and each push waits for your approval:

```bash
nedry access --reason "To fix the login" github:example/web   # as the user of the requester
nedry access --new --reason "A place for the notes" github:example/notes   # one that does not exist yet: private
nedry git setup                                          # once: git clone, pull and push work as always
nedry push --reason "Fixes the login" origin bot/login   # a git push that says why
nedry push --reason "Fixes the login" --pr origin bot/login   # and opens a pull request
nedry push --reason "It is merged" origin --delete bot/login
```

No host has a key that can write. A workflow in the repository does the push, after it checks the signature of the approver, and never to the main branch: that one only changes through a pull request.

GitHub does not start `on: push` after those pushes. The tests of a pull request run as always if every push to it has `--pr`. For anything else, such as a release when there is a new tag, add this to that workflow and take the branch or the tag from `github.event.client_payload.ref`:

```yaml
on:
  repository_dispatch:
    types: [nedry-push]
```

To set it up, once:

1. **Serve the page that gives access** on an HTTPS address only for it: not the one of the hub, not a host that has Nedry, and not a site that others can change. A static host is enough. Whoever can change that page can write to your repositories the next time that you approve one.

   ```bash
   docker run --rm --pull always ghcr.io/andreub/nedry-hub:latest access-page > index.html
   ```

2. On each host, turn on the policy from the phone (above), add the address of that page to `/etc/nedry/nedryd.yaml`, without the last `/`, and restart `nedryd`:

   ```yaml
   access_page: https://access.example.com
   ```

3. `sudo nedry approver access admin` shows a QR code. Scan it with your phone: it makes a passkey for that page, and the two Apps of GitHub, where you only say yes. The first one, which can write, is kept encrypted, and only that passkey opens it. The second one starts the pushes and is in the hub: it cannot write code. Install the first in the repositories that you choose, and the second in all.

<details>
<summary>By hand, without that page</summary>

Add the rules to the policy of the host:

```yaml
  - id: bot-read
    who: bot
    can: git-read
    repos: ["github:example/web"]
    approval: never
  - id: bot-push
    who: bot
    can: git-push
    repos: ["github:example/web"]
    branches: ["bot/*"]   # to make, move or delete them
    tags: ["v*"]          # only new ones: nobody moves or deletes a tag
    approval: required
    approvers: [admin]
```

```bash
sudo nedry key add bot github:example/web   # says where to register the key, without write access
sudo nedry key gate github:example/web      # the workflow for .github/workflows/nedry.yml in the main branch of that repository
nedry push --reason "New version" origin v1.2.0   # a tag, of a commit that GitHub already has
```

The hub needs its App: **Settings → Pushes to GitHub** on its page makes it. If you have one already, put `github: {app_id: 123456, key: /etc/nedry-hub/github-app.pem}` in `hub.yaml`; it has permission to write actions, deployments and pull requests, not contents.

</details>

**To ask on one host for another** (0.4.0), so that nobody needs SSH keys between them, add a rule on the host that will run it:

```yaml
  - id: bot-from-host-a
    who: bot
    from: host-a          # the --name of the other host
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
```

`bot` is a requester of `host-a`: it needs no user here, and it does not go in the `requesters` of this host. If nobody on this host may ask, write `requesters: {}`; without that line the policy is not valid.

Then, on `host-a`: `nedry run --on my-host --reason "Update it" -- apt-get -y upgrade`. Commands run as root unless you say `--as USER`. The phone shows both names, and the output comes back through the hub, which could read it. With `return_output: false` in the rule, only the exit code comes back, and nobody keeps the output: use it for commands that may print secrets. The hub and both hosts need 0.4.0 or newer.

**To update a host from the phone** (0.4.0): `nedry run --reason "Update Nedry" -- nedry-update VERSION`, with `--on HOST` from another one. It needs Docker on that host, to get the image. The command checks the new version and ends; a minute later `nedry status` says which one runs. If it does not work, the one before comes back by itself (`journalctl -u nedryd-update`). A host with 0.3.1 or older has no `nedry-update` yet: install the new version by hand, once.

**To be asked on the phone when there is a new version** (0.6.0), choose one host that is always on. It looks once a day, and asks first for the hub, then for each host, and for itself at the end. Nothing is installed without your approval, and it stops at the first one that does not work.

1. Copy [`updates.conf.example`](examples/host/updates.conf.example) to `my-host/updates.conf`. `HUB_HOST` is the host where the hub runs, if it has `nedry-hub-update`.
2. In the policy of that host, add its requester and a rule that allows updates and nothing else:

   ```yaml
   requesters:
     nedry-updates:
       user: nedry-updates   # `nedry install` creates it
   rules:
     - id: updates
       who: nedry-updates
       can: updates          # only nedry-update and nedry-hub-update, with an exact version
       wait_hours: 24        # instead of 5 minutes
       run_as: [root]
       approval: required
       approvers: [admin]
   ```

   In the policy of every other host, the hub's too, add the same rule with `from:` and the name of that host. There it needs no requester.
3. Install it: `sudo ./nedry install --config my-host`. It needs `curl`.

A host whose policy has no such rule is left out. A newer version cancels the request of the one before and takes its place. One that you deny, or that did not work, is not asked for again. `journalctl -u nedryd-updates` says what it did, and `sudo systemctl start nedryd-updates` looks now. To turn it off: `sudo systemctl disable --now nedryd-updates.timer`.

**To hear when a policy is not the one of your repository** (0.6.0), add this to `/etc/nedry/nedryd.yaml` on the host, and restart `nedryd`:

```yaml
policy_folder: {path: /srv/config/nedry, after_minutes: 60}
```

It only compares `policy.yaml` and `requesters.yaml`: it never applies them. If they are different for an hour, the phone gets a notification. It opens the page of that host, with the lines that are different. With `policy: signed`, you can also load the one of the folder there and sign it. The hub gets what the folder has only if it is a valid policy; otherwise, `sudo nedry status` says what is wrong.

To teach an AI agent how to ask for approval, run this as the agent's user, not as root:

```bash
nedry skill setup      # Claude Code, Codex or ~/.agents, whichever it finds
nedry skill status     # current, outdated, missing or foreign
nedry skill remove
```

It installs a small file that sends the agent to `nedry skill show`, so the guide always matches the installed version. It is help, not protection: the policy is what limits the agent.

For notifications sent by the host, such as Telegram, copy `/nedry-notify` next to `nedry` before installing, write `/etc/nedry-notify/channels.yaml`, and add `notify_socket: /run/nedry-notify/notify.sock` to `/etc/nedry/nedryd.yaml`.

For a second view of each pending request, add `view_dir: /run/nedry/view` to `nedryd.yaml` (in memory, and the service can write nowhere else outside `/etc/nedry`). The host writes a plain HTML page there while the request waits, and removes it when it is answered. Serve that folder only to the people who compare: it has no buttons and no script.

## Publish a version

Set `version` in `Cargo.toml` and the date in `CHANGELOG.md`, merge, and push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`. The `release` workflow runs the tests and publishes `nedry-hub` and `nedry-host` on GHCR, also as `latest`, signed as made by it, and the section of the changelog as a release.

To try the amd64 program on an Apple silicon Mac, in a container with systemd: `nedryd` ends with `signal=TRAP`, because Rosetta cannot run anything under `MemoryDenyWriteExecute` (not even `/bin/true`). Turn it off in a
drop-in, only in that container. A real amd64 host does not need it.

## License

Copyright (C) 2026 [andreub](https://github.com/andreub)

Nedry is free software: you can redistribute it and modify it under the terms of the [GNU Affero General Public License](LICENSE), version 3 or any later version. It comes without any warranty. If others use your modified version over a network, you have to offer them its source code.
