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

## Next: 0.4.0

In this order:

1. **Ask from one host for another** (`nedry run --on`), so that nobody needs a laptop with SSH keys to update a server. [Design](docs/design.md#asking-for-another-host).
2. **Update the hub that way**, with a fixed script on its host that goes back to the last version if the new hub does not answer.
3. **`nedryd` updates itself** with an approved request. Today `nedry install` refuses while an approved command runs, and here that command is the update. [Design](docs/design.md#asking-for-another-host).
4. **Read private GitHub repositories without asking**, only the ones in the policy (phase 4). It is written, in its own branch: it needs a trial with a real private repository.
5. **`git push` with approval** (phase 4).
6. **One file for the policy**: `requesters.yaml`, which only says which Unix user is behind each name, becomes a `requesters:` section of `policy.yaml`. Hosts with the two files keep working, `nedry policy set` accepts either form, and a host with both the section and the file refuses to load them instead of choosing one. It goes before the skill, which teaches how to write it.
7. **A skill for the assistant of the admin**: run a hub, install and update hosts, write a policy and check it, and understand what `nedry verify` says. It is apart from `nedry skill`, which only teaches how to ask, and it is never installed for a requester: whoever Nedry controls has no reason to know how to change it. Creating a passkey and adding a host stay on the phone.

**Done when** the hub and a `nedryd` are updated with an approval from the phone, asked from another host, a version that does not start is undone without anybody, a host with the two old files updates without touching them, and an assistant with that skill sets up a hub and a host from nothing.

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
- [ ] A request from one host to another (`--on`). First in 0.4.0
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
