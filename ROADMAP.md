# Roadmap

What is done and what comes next. The [technical design](docs/design.md) says how each part works; a phase is finished only when its "done when" is true.

| | Phase | State |
|---|---|---|
| 0 | Prototype | ✅ Done |
| 1 | First version | 🔶 In use on a real host, first real package pending |
| 2 | Push and live list | ✅ Done |
| 3 | Central policy | 🔶 Built, not used on a real host yet |
| 4 | External services | ⬜ Next |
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

## Next: 0.6.0, Updates

New versions ask by themselves, optional, so that nobody has to look for them:

1. Once a day, one host looks if there is a new version of Nedry. It asks for the hub first, then for each host, and stops if one does not work. The phone shows the version and its digest, and nothing is installed without an approval.
2. **A rule only for updates**: whoever asks can ask for nothing else. Today a rule for commands is for any command.
3. **A rule can give its requests more time**, up to 24 hours; the others stay at 5 minutes. The host decides it, not the hub. The push lasts as long, and the request is asked again if the host restarts while it waits.
4. **Only one at a time for each host.** A newer version cancels the request of the older one and takes the place of its notification; an approval of the old one that comes later does nothing. The same version is not asked twice while it waits, nor after a denial.
5. Each version has the tag `latest` too, for new installations. An update always says the version and the digest.
6. It says when the policy of a host is not the one of a folder, such as a Git repository with the configuration.

GitHub and its registry do not accept post-quantum TLS. What goes over it is public, and the digest that was approved is the one that is installed.

**Done when** a new version arrives on the servers of the owner without anybody asking for it: only by approving on the phone.

## Then: 0.7.0, Git

All the daily work with Git and GitHub, without credentials in the hands of the requesters (phase 4):

1. **Read private repositories without asking**, only the ones in the policy. Written, in [#47](https://github.com/andreub/nedry/pull/47): it needs a trial with a real private repository.
2. **`git push` with approval**, with the commits on the page. Written, in the same pull request.
3. **Branches and tags**: create, move and delete branches, and create tags, with approval. Rewriting or deleting a branch is a red warning, and nobody moves or deletes a tag. Written, in the same pull request.
4. **Create a repository**, with approval: its owner, name and whether it is public are on the page. Then it can be read and pushed to by the same rules.
5. **Nedry creates the key of each repository**, so nobody makes them by hand.

**To decide first**: which credential creates the repositories. Reading and pushing go over SSH with keys that open only one repository, one to read and another one to write, for each requester. SSH to GitHub is post-quantum.

| | Creates repositories | Adds their keys | If somebody steals it |
|---|---|---|---|
| **A GitHub App of the owner, only for selected repositories** (proposed) | Yes. GitHub gives it access to the ones that it creates | Yes, only there | They can delete or publish those repositories, and create more. The others are safe |
| A token that can only create | Yes | No, by hand on GitHub | They can create repositories |
| A token for the whole account | Yes | Yes | They can delete or publish everything |

- The API of GitHub does not accept post-quantum TLS (tested on 2026-12-30), and there is no other way to create a repository. What goes over it is short-lived tokens, names and public keys; never code, nor the private key of the app.
- To try before building it: that an app can create a repository in a personal account and add a key to it.

**Done when** a requester creates a private repository, pushes a branch and reads it back, each write after an approval, and it has no other way to do it.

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

- [ ] Reads that never ask, only from the repositories in the policy
- [ ] `git-push`, with the commits on the page
- [ ] Branches and tags, and a red warning for what rewrites or deletes
- [ ] Create a repository, with approval
- [ ] Keys created on demand from the phone, one for each requester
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
