# Roadmap

What is done and what comes next. The [technical design](docs/design.md) says how each part works; a phase is finished only when its "done when" is true.

| | Phase | State |
|---|---|---|
| 0 | Prototype | ✅ Done |
| 1 | First version | 🔶 In use on a real host, first real package pending |
| 2 | Push and live list | ✅ Done |
| 3 | Central policy | 🔶 Built, not used on a real host yet |
| 4 | External services | 🔶 Built in part, no trial with a real repository yet |
| 5 | Timed permissions | ⬜ |
| 6 | More hosts and people | ⬜ Partly built |
| 7 | Native app | ⬜ Only if push falls short |
| – | Automatic approval | ⬜ No date, on purpose |

## Done: 0.5.0

A clearer page for the phone, for the list with its history and for one request:

1. ✅ **Who, where, why and what** seen at once, with an icon and few colours, and compact names such as `user@host`.
2. ✅ The details below, each kind in its own area, and what only helps to look into a problem, such as the code, at the end.
3. ✅ Every page says clearly which one it is, and each kind of request has its own icon and colour.
4. ✅ The history stays after the hub restarts.
5. ✅ The folder of the requester is a warning only when the command reads it.

On the servers of the owner since 2026-12-30: the hub and both hosts were updated from the phone, for the first time, and the last two requests were approved with the new page.

## Done: 0.5.1

Small things ([#45](https://github.com/andreub/nedry/pull/45)):

1. ✅ An iPhone removes the notification of what was answered ([#46](https://github.com/andreub/nedry/issues/46)). Tried on a real one.
2. ✅ A notification that the browser drops is told again ([#43](https://github.com/andreub/nedry/issues/43)).
3. ✅ The settings show the version of the hub.
4. ✅ "There is more below" never skips a part.

On the servers of the owner since 2026-12-31, updated from the phone.

## Done: 0.6.0, Updates

New versions ask by themselves, optional, so that nobody has to look for them ([#51](https://github.com/andreub/nedry/pull/51)):

1. Once a day, one host looks if there is a new version of Nedry. It asks for the hub first, then for each host, and stops if one does not work. The phone shows the version and its digest, and nothing is installed without an approval.
2. **A rule only for updates**: whoever asks can ask for nothing else. Today a rule for commands is for any command.
3. **A rule can give its requests more time**, up to 24 hours; the others stay at 5 minutes. The host decides it, not the hub. The push lasts as long, and the request is asked again if the host restarts while it waits.
4. **Only one at a time for each host.** A newer version cancels the request of the older one and takes the place of its notification; an approval of the old one that comes later does nothing. The same version is not asked twice while it waits, nor after a denial.
5. Each version has the tag `latest` too, for new installations. An update always says the version and the digest.
6. It says when the policy of a host is not the one of a folder, such as a Git repository with the configuration.

GitHub and its registry do not accept post-quantum TLS. What goes over it is public, and the digest that was approved is the one that is installed.

On the servers of the owner since 2026-12-31. What is still to be seen there: the next version arriving without anybody asking for it.

## Done: 0.7.0, Git

The daily work with Git and GitHub, without credentials that write in the hands of the requesters (phase 4). Tried with the real GitHub and a phone ([#47](https://github.com/andreub/nedry/pull/47)):

1. **An optional module**, off by default in the hub and in each host.
2. **Read without asking**, only the repositories in the policy.
3. **Push with approval**, with the commits on the page, to the allowed branches and never to `main`. Deleting branches, new tags and opening a pull request go the same way.
4. **Access to a repository, with one approval.** Nobody makes keys by hand.
5. **Levels**: the keeper, which has the credentials, inside the hub (1) or on its own (2).

How it works and what it protects from: [the design](docs/design.md#writing-to-github-the-keeper).

**Done when** a requester reads a private repository, pushes a branch and opens its pull request, each write after an approval, and it has no other way to do it.

## Now: 0.8.0, pull requests

What agents do with `gh` today, without its credentials:

1. **Read without asking**, in the repositories that the requester can read already
   - [x] The keeper reads pull requests, comments, checks and logs, with a token that can only read
   - [x] The host signs each question, and the hub only carries it
   - [x] `nedry pr list`, `view`, `checks` and `log`
   - [x] Tests, and the guides for people and agents
2. **Write with approval**
   - [x] Comment, review, edit, close and open again
   - [x] The page of the phone for each of them
   - [x] Tests, and the guides
3. **On real servers**
   - [ ] The owner gives the App its new permissions, which only read: checks, statuses and Actions
   - [ ] Tried with the real GitHub and a phone
   - [ ] Released

Merging always asks a person, and no automatic rule will change that.

**Done when** a requester follows a pull request from its push to the last comment without `gh`.

## After it

- **Create a repository** with one approval, also in a personal account, where the App has to act for its owner.
- **Hosts with macOS.** Two steps: first a guide to run the agents of a Mac in a Linux virtual machine, where Nedry works as it is; then `nedryd` on macOS itself, for agents that build for Apple. It needs another way to start, to run each command apart and to close in Git (today systemd does the three), an installer, and its tests on a Mac. The agents need a user of their own, without `sudo` and without your credentials: with yours they do not need to ask.
- **Level 3**: the credentials in a private control repository, so that breaking into the servers is not enough.
- **The Docker socket behind the policies of Nedry** (an idea, not decided): whoever reaches that socket is root on the host.
- **Automatic rules**: some agents push to some branches without asking each time, after you sign that rule once. Never `main`.

## 1. First version

**Done when** a requester installs a package after Face ID on a real host, and every denied case fails.

- [x] Hub, `nedryd`, both signatures, policy, limits against tired approvals
- [x] `nedry install`, `verify`, `uninstall`, and a new host added from the phone with a QR code
- [x] One passkey for every host, created, replaced and removed from the settings
- [x] Telegram and webhook notifications, optional
- [x] Release 0.2.0
- [x] First approval on a real host (2026-12-29)
- [x] First denial on a real host (2026-12-29)
- [ ] First package installed that way
- [x] `nedry skill`: agents know how to ask ([#16](https://github.com/andreub/nedry/issues/16))

## 3. Central policy

The policy of every host is edited in one place, also from the phone, and a host only takes one that carries the approver's signature. [Design](docs/design.md#central-policy).

**Done when** a host installed without files gets its policy from the phone, and a hub that lies cannot change one.

- [x] Second view: the host writes its own page of each request ([#11](https://github.com/andreub/nedry/pull/11))
- [x] Differences between two policies, and the signature of a policy ([#11](https://github.com/andreub/nedry/pull/11))
- [x] The host turns a proposal into its own request and applies it
- [x] The page: edit, history, what each requester gains and loses
- [ ] The second view served on a real host, and the first policy signed there
- [x] `nedry policy show`, `check` and `set`, to do the same by hand
- [x] `nedry lock`, to refuse everything at once, or one requester

## 4. External services

Nedry keeps the credentials, so a requester has none of its own. [Design](docs/design.md#external-services).

**Done when** `git pull` of a private repository works without asking, a push only after Face ID, and the requester has no other way to push.

- [x] Reads that never ask, only from the repositories in the policy
- [ ] The first `git pull` of a real private repository, on a real host
- [x] `git-push`, with the commits on the page
- [x] New tags, and deleting a branch
- [x] The first approved push to a real repository
- [x] The keeper, the only part that can write
- [x] Access to a repository, with one approval
- [ ] Create a repository. In a personal account GitHub refuses it to an App that acts for itself (tried 2027-01-01, `403`): it needs one that acts for its owner
- [x] Keys created on demand from the phone, one for each requester
- [ ] `ssh` to machines without Nedry
- [ ] The old credentials removed and revoked

## 5. Timed permissions

"For 1 hour", for one exact operation. [Design](docs/design.md#timed-permissions-future).

**Done when** a service is restarted three times with one Face ID, and a changed argument asks again.

- [ ] Signature with an end time, in its own context
- [ ] Open permissions on the home page, with "End now"

## 6. More hosts and people

**Done when** a second host is added with the steps of the design, without touching the first.

- [x] Several hosts with one hub and one list
- [x] A second real host
- [x] A request from one host to another (`--on`)
- [ ] Named actions with checked parameters, such as `restart-service`
- [x] The hub and the hosts know if their versions work together
- [x] `nedry status`, and `nedry whoami` for a requester to see its own permissions
- [ ] History of requests on disk, `nedry logs` and `nedry cancel`
- [ ] More approvers, and OIDC if there are more people
- [ ] Optional: a Tailscale node for each requester

## 7. Native app

Approve from the notification itself, with the ML-DSA key inside the Secure Enclave. Only if push in the browser falls short: it needs a paid developer account.

## Automatic approval

Everything that needs approval asks a person. Before that changes it needs named actions, some months of audit log to choose which ones are worth it, and its own security review. [Design](docs/design.md#automatic-approval-future).

## Smaller things, in no order

- `nedry completion`, for the shell
- A `sudo` shim that calls `nedry run`
- Channels without post-quantum TLS behind an explicit `allow_classical`, and more platforms than Telegram
- Fuzzing of the request and signature parsers
- An independent review of the code that runs as root
