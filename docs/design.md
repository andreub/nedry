# Nedry: technical design

<img src="assets/nedry-logo.svg" alt="Nedry logo: a smirking operator with glasses, a headset and a microphone" width="160">

Status: **in use, not audited**. [Section 15](#15-phases) says what the prototype already does. Items marked **[verify]** are assumptions still to confirm.

Nedry is a gatekeeper for privileged commands. A program without privileges works freely with its own files, but has to ask to run a command as root, or to change something on an external service; a person sees exactly what
will run, on their phone, and approves it with their face, fingerprint or PIN; only then does the machine run it. One hub serves any number of machines.

### Terms

| Term | Meaning |
|---|---|
| **Host** | A machine where approved commands run. There can be many |
| **Hub** | The one central service that shows requests and relays answers |
| **Requester** | An unprivileged user on a host that asks for commands, such as an AI assistant or a deployment bot |
| **Approver** | A person who decides, with a passkey |

The document uses only these terms.

## 1. Summary

- **Requester**: an assistant or service with its own isolated user on a host. It has no `sudo` and gets none.
- **`nedryd`**: the broker, a small root daemon **on every host**. One is enough for all the requesters of that host, each with its own identity, permissions and credentials. It takes requests on a Unix socket, verifies the approval and runs the command.
- **`nedry-hub`**: a single web service. It shows the pending requests of all hosts and relays the signed answers. It can refuse, never approve.
- **Approval**: a **hybrid signature** over the exact request, from one confirmation (face, fingerprint or PIN): the passkey's ES256 and a post-quantum ML-DSA-65. `nedryd` verifies both against
  public keys pinned on that host.
- **Access**: who may reach the hub and see requests comes from a replaceable identity module, Tailscale at first. It never approves anything ([section 9](#identity-and-access)).
- **Post-quantum everywhere Nedry decides**: connections without ML-KEM are refused, and there is no fallback to a classical signature ([section 10](#post-quantum)).
- **Notification**: pluggable channels, sent by `nedry-notify`, a separate process without privileges. Telegram at first; Slack, web push or others later. A notification can never approve anything.

The property everything else serves:

> Nothing runs **with elevated privileges**, or **changes anything on an external service**, unless a pinned approver signed that exact operation, for that host, once, before it expired.

### What needs approval

| Operation | Approval | What enforces it |
|---|---|---|
| Work as the requester's own user: edit its files, build, test, `git commit`, run local programs | **Never.** It does not go through Nedry | Normal user permissions |
| Download from the internet without an account (packages, documentation, public repositories) | Never | Nothing to enforce: no credential is involved |
| Anything as root or as another user | **Always** | The requester has no `sudo` |
| Read from an external service with an account: `git pull` or `git clone` of a private repository, reading issues | Never, for what the [policy](#11-policy-and-enrollment) allows that requester to read. The rest is refused | Nedry reads with a **read-only** credential that the requester never sees ([section 7](#external-services)) |
| Change something shared on an external service: `git push`, merge, delete, publish, `ssh` to another machine | **Always** | Only Nedry has the credential that can write |

The requester asks only for the rows marked **Always**, and only if the policy lets it: approval never adds permissions. Nedry does not watch or filter what it does as its own user.

For operations that need approval, the first version has **no exceptions**. The design leaves room for one, [automatic approval](#automatic-approval-future) of actions chosen in advance, which stays off until it is built and enabled.

## 2. Goals and non-goals

Goals:

1. Requesters can ask for almost any command: restart services, install packages, deploy changes, or use an external service with a credential that it never sees.
2. The approver sees what will really run, including the content of scripts.
3. Compromising the hub, a notification channel or a requester does not give root on any host, and compromising one host does not affect the others.
4. If Nedry breaks, the admin user keeps working as before.
5. An attacker with a quantum computer cannot forge an approval, nor read recorded commands later.
6. More hosts, requesters, approvers and notification channels can be added without changing what gets signed.
7. Nedry's own steps take milliseconds. Only the person, the phone's connection and third-party notifications may take longer ([budget](#speed)).
8. Daily use needs only the phone: asking for work on any host, granting it access to a repository and approving it. No step depends on a laptop.

Non-goals:

- **Judging commands.** Nedry shows and warns; the person decides. Approving a malicious command gives away the host.
- Interactive root sessions.
- Controlling what the requester does with its own user and files, or its access to the public internet. That is the job of its isolation (user, firewall).
- Protecting credentials that the requester already has, for example the login of an AI assistant to its own service.
- Protecting a host from someone who is already root on it.

## 3. Architecture

```mermaid
flowchart LR
  subgraph hostA["host A"]
    reqA["requester"] -->|"nedry run"| dA["nedryd (root)"]
    keysA[("policy + pinned keys of A")] --- dA
    dA -->|"verified"| cmdA["command"]
    dA --> viewA["nedry-view A"]
  end
  subgraph hostB["host B"]
    reqB["requester"] -->|"nedry run"| dB["nedryd (root)"]
    keysB[("policy + pinned keys of B")] --- dB
    dB -->|"verified"| cmdB["command"]
    dB --> viewB["nedry-view B"]
  end
  subgraph hostN["host N (future)"]
    dN["nedryd (root)"]
  end
  subgraph hubm["hub"]
    hub["nedry-hub"] --- db[("requests, history")]
  end
  subgraph phone["approver's phone"]
    page["approval page"] --- passkey[("one passkey for all hosts")]
  end
  dA -->|"HTTPS, outbound only"| hub
  dB -->|"HTTPS, outbound only"| hub
  dN -.-> hub
  page -->|"HTTPS"| hub
```

Left out of the diagram: each `nedryd` hands events to its local `nedry-notify`, which sends them (code and links) through the configured channels, and the phone can open the second view of each host directly.

| Component | Runs as | Trusted to | If compromised |
|---|---|---|---|
| `nedry` (CLI) | the requester | nothing | It can ask for anything, like any program of that user |
| `nedryd` | root, one per host | everything on **its** host | That host is lost; the others are not |
| `nedry-hub` | unprivileged container, one in total | availability, honest display | It can refuse, delay, or show false text ([section 10](#10-security)) |
| Passkey | approver's device | the decision | Its holder can approve |
| `nedry-view` | unprivileged container, one per host | a second view of the command | It can show false text, not approve |
| `nedry-read-<id>` | `nedry-ext`, an unprivileged user; one unit for each read | read one listed repository | Its read-only credentials leak: someone can read those repositories, not change them |
| `nedry-ext` | its own unprivileged user, only while an approved write runs | one approved write | The credential of that write leaks |
| `nedry-notify` | its own unprivileged user, one per host | deliver notifications | It can stay silent or send false links, not approve |
| Channel (Telegram, Slack...) | third party | deliver the notification | It sees that a request exists, not the command |

Network: `nedryd` only opens outbound connections, to the hub on `tcp:443`. `nedry-notify` only opens them to its channels. The hub never connects to a host, and hosts never talk to each other. A requester
needs no network access: the CLI talks to a local socket, and the traffic belongs to root.

### Several hosts

| Shared by all hosts | Separate on each host |
|---|---|
| The hub and its page | Policy, requesters and flags |
| The approver's passkey | The pinned public keys: a host accepts only the approvers pinned **on it** |
| The notification channels, if configured alike | Hub token, second view, audit log, `nedry lock` |

- Every request names its host, inside the signed bytes and first on the page. An approval for host A is useless on host B: B only accepts signatures over a request that B created.
- Requests from different hosts are independent and approved one by one. There is no "approve on all hosts".
- A requester on host A may ask for something on host B, if B's policy allows it ([section 8](#asking-for-another-host)). B still creates the request, so this rule does not change.
- Losing the hub stops approvals everywhere, but gives root nowhere.
- Adding a host is described in [section 11](#adding-a-host).

### Why a daemon and not `sudo`

An earlier idea was a `NOPASSWD` rule for one wrapper program. A program started through `sudo` still inherits things its caller
controls (environment, open files, limits, terminal, signals, control group). A daemon inherits none of that, needs no `sudoers` or PAM change, does not
depend on `sudo-rs`, and leaves requesters with no `sudo` rule at all.

## 4. Life of a request

```mermaid
sequenceDiagram
  participant A as requester
  participant N as nedryd (host)
  participant S as nedry-hub
  participant T as nedry-notify and channel
  participant P as phone
  N->>S: stream opened at start, always connected
  A->>N: argv, cwd, reason, attached files
  N->>N: check peer uid, policy and limits, snapshot files, build request R
  N->>S: publish R
  N->>T: code and links
  T-->>P: notification
  P->>S: open the link, read R
  P->>P: compute the challenge from R, face or fingerprint, sign twice (ES256, ML-DSA-65)
  P->>S: both signatures
  S-->>N: both signatures, pushed through the stream
  N->>N: verify against its own R and the pinned keys, mark as used
  N->>N: run in a transient systemd unit
  N-->>A: output and exit code
  N->>S: result (no output)
```

States:

| State | Next | Who decides |
|---|---|---|
| `pending` | `approved`, `denied`, `expired`, `cancelled` | phone, timeout, or the requester leaving |
| `approved` | `running`, or `rejected` if verification fails | `nedryd` |
| `running` | `succeeded`, `failed`, `timed_out` | the command |

- `nedryd` keeps the authoritative state. The hub's copy is only for display.
- A request lives **5 minutes**, or the `wait_hours` of its rule (1 to 24), which the host puts into `expires_at` before it is signed. A command is asked for by somebody who waits, and hours later the machine may be different. An update of Nedry is the same command at any hour, so its rule can wait a day. Never without an end: a forgotten request would be a way in. A hub before protocol 3 closes everything after an hour, so with one of those the host keeps the 5 minutes. If the CLI disconnects while it is pending, or its output closes (a cut `ssh` without a terminal sends no signal), it is cancelled: nobody should approve something
  that no one is waiting for. Once running, it finishes even if the CLI leaves.
- Pending requests live in memory. A restart of `nedryd` drops them, and a late approval then matches nothing.

### Speed

Rule: nothing in Nedry polls, sleeps or opens a connection while a request is waiting. Targets for the first deployment (95th percentile):

| Step | Target | Based on (measured 2026-12-28) |
|---|---|---|
| CLI → `nedryd`: policy, snapshot, hash (files up to 1 MB) | 5 ms | Estimate |
| `nedryd` → hub: publish and acknowledge | 28 ms | Round trip of 21 ms between the two machines; 23-24 ms on an open connection to another service there |
| `nedryd` → `nedry-notify` → out to the channel | 2 ms | Estimate, local socket |
| **Request typed → notification sent** | **35 ms** | |
| Hub → `nedryd`: push the signatures | 13 ms | Half a round trip |
| Verify ES256 and ML-DSA-65 | 1 ms | About 0.1 ms and 0.2 ms with OpenSSL on the first host. The whole check took about 4 ms in the Go test on the hub's slower machine, so a host like that needs 5 ms |
| Start the transient unit | 30 ms | 24-29 ms on the first host; 70-95 ms on the hub's machine, if it becomes a host |
| **Approval received by the hub → command running** | **45 ms** | |

**Prototype** (optimized build, 21 ms round trip simulated, 95th percentile): request typed → link shown, 26 ms; approval received → command running in its unit, 24-29 ms, measured
on a laptop. It has to be measured again on the first host, where starting a unit is slower.

The distance between host and hub sets the floor: a hub on the same local network would save about 20 ms per round trip. Outside the budget: the channel's delivery, the phone's own
connection, the check of the face or fingerprint and the person.

How it is achieved:

- **Connections are opened in advance.** Each `nedryd` keeps two to the hub: a stream that receives decisions, and one that sends. A new post-quantum TLS connection costs about 150 ms
  here, a reused one 24 ms. A heartbeat every 10 s finds dead ones; `nedryd` reconnects at once and publishes its pending requests again.
- `nedry-notify` also keeps its channel connections open where the platform allows it.
- **The hub works in memory.** Pending requests are not written to disk before answering (each synced write takes about 4 ms there); a thread saves the answered ones afterwards, one file for each in `data/requests`. If the hub restarts, hosts
- **Nothing stays open when a side goes away.** `nedryd` says when it has just started, and the hub closes what that host had: `cancelled` if it waited, `lost` if it was running (nobody knows how it ended). If the host never comes back, the hub closes the request 10 seconds after its time. This is only display: the host decides with its own clock. The end of a command is told again for up to an hour until the hub has it, because the hub may be away, or be what the command updates.
- **A host is added only when its terminal says so.** It checks the answer and reports `added`, `known` (it had that passkey, so nothing changed and nothing is notified) or `refused`, and the phone waits up to 5 seconds for that. If nobody is there any more, nothing is added and the page says so. `approver add` for somebody who can approve there already ends with an error; a second passkey needs `--another`. The QR code survives a restart of the hub, because its secret is in the terminal.
  publish again.
- **Notifications never block.** They are handed over after the hub acknowledges, so the link always works, and nobody waits for the channel.
- **The page is one small response**: request, styles and script included, below 130 KB, without a framework or a second round trip. Deriving the ML-DSA key and signing takes
  53-57 ms in JavaScript on the approver's phone (measured 2026-12-28). The result is pushed to the page.
- **Every check still runs.** Speed comes from removing waits, never from skipping verification. The local audit line is written before the command starts.

**Avoiding the third party**: with the approval page already open, new requests appear on it through the same kind of stream, with no notification involved. This needs
the `viewer` role ([section 9](#identity-and-access)): it can read requests, never approve them.

## 5. The request

`nedryd` builds the request; the requester only supplies some of its fields. It is serialized **once** to JSON, and those exact bytes are stored,
sent, displayed and hashed. Nobody re-serializes them, so there are no canonicalization mismatches.

```json
{
  "v": 1,
  "id": "<32 random bytes, base64url>",
  "host": "host-a",
  "requester": { "uid": 1002, "name": "bot" },
  "run_as": "root",
  "steps": [
    { "argv": ["/usr/bin/apt-get", "install", "-y", "jq"], "cwd": "/" }
  ],
  "files": [
    { "name": "deploy.sh", "sha256": "<hex>", "content": "<base64>" }
  ],
  "uses": [],
  "env": { "DEBIAN_FRONTEND": "noninteractive" },
  "reason": "jq is needed by the backup script",
  "flags": ["package-install"],
  "rule": "bot-any",
  "created_at": 1798450000,
  "expires_at": 1798450300
}
```

| Field | Source | Notes |
|---|---|---|
| `requester` | the socket used and the kernel (`SO_PEERCRED`), or the hub for remote ones | Never taken from the CLI ([section 11](#requester-identity)) |
| `host` | `nedryd`'s own configuration | Unique per host; the hub ties it to the host's token and node |
| `steps` | CLI | `argv[0]` is resolved to an absolute path with a fixed `PATH`. Several steps share one approval and stop at the first failure |
| `files` | the CLI sends the bytes | See [section 6](#6-scripts-and-other-files) |
| `env` | CLI, allowlisted names only | Anything else is refused, not dropped silently |
| `uses` | CLI, checked against the policy | Names of the credentials it needs, such as `github`. Never their value ([section 7](#external-services)) |
| `reason` | CLI | Shown as **the requester's claim**, apart from the facts |
| `flags`, `rule` | `nedryd` | Warnings and the policy rule that matched |

Signed values, both over the same bytes:

```
challenge = SHA-256("nedry/v1/approve" || 0x00 || request_bytes)                    # WebAuthn challenge, signed with ES256
pq_sig    = ML-DSA-65.Sign(pq_key, request_bytes, context = "nedry/v1/approve")
```

[Section 10](#hybrid-signature) explains where `pq_key` comes from.

**Code**: the first 8 hex characters of that hash, shown in the terminal, in the notification and on both pages. It tells requests apart; it is
not a security check.

Limits: 32 KiB for all `argv`, 256 KiB for all files, 20 steps. Beyond them the request is refused: something too long to read should not
be approved.

## 6. Scripts and other files

`bash deploy.sh` has a trap: the script can change between approval and execution. Nedry closes it with a snapshot:

1. The **CLI** reads the file with the requester's permissions and sends the bytes. The daemon never opens a path on its behalf;
   otherwise a requester could use it to read files it has no access to.
2. The bytes and their hash are part of the signed request, and the page shows the content.
3. `nedryd` writes them to `/run/nedry/jobs/<id>/` (root, 0700) and runs **that copy**.

```bash
nedry run --file deploy.sh -- bash {deploy.sh} --prod
```

For common interpreters (`bash`, `sh`, `python3`, `node`, `perl`) the CLI attaches the script by itself.

What a snapshot does not cover: a script that calls other files, or commands that read a directory (`make -C dir`, `docker compose -f file`). If an
argument points to something the requester can write and that is not attached, the request gets the flag
**`mutable-input`**, and the page shows it in red with the paths (`mutable-input:PATH`, five at most). The working directory counts too, but only if the command reads it:
it, or an attached script, has the name of a program that obeys a file of its folder (`make`, `docker compose`, `npm`, `git`…, `READS_FOLDER` in `nedry-policy`), runs a script by a relative name, or has a path with `./` or `../`.
Files that are named inside `sh -c` or an attached script are looked at like the arguments.
If not, the flag is `mutable-folder`, and the page says it in the details, not in red: nearly every command runs in a folder of the requester, and a warning that is always there is not read.
The list can miss a program, so the folder is always in the details. Deployments should start from a merged commit in a checkout the requester cannot write.

## 7. Execution

Each step runs in its own transient systemd unit, `nedry-<short id>-<n>.service`, started by `nedryd` after verification:

| Setting | Value | Reason |
|---|---|---|
| Arguments | the `argv` array, never through a shell | No injection. Pipes need an explicit `bash -c`, which is flagged |
| `Environment` | fixed `PATH`, `LANG`, `HOME` + the allowlisted `env` | Nothing inherited |
| `User` | `run_as` | `root`, the user of `--as`, or `nedry-ext` for external services. With its groups and its home |
| `${NAME}` in arguments | not replaced (`--expand-environment=no`) | systemd would change what was signed |
| `StandardInput` | `null` | No interactive use |
| `RuntimeMaxSec` | 15 min, policy can change it | No forgotten jobs |
| `KillMode` | `control-group` | No processes left behind |

- **A user is allowed only by name**, one by one: no wildcards, no numbers, and another name for uid 0 is refused. A user in a group such as `docker` can become root, so allowing it is allowing root.
- The approved copies of the files belong to root. The user of the command can read them, not change them.
- If `nedryd` restarts, a running command goes on, but its output is lost, and a program that cannot write may end. Do not restart Nedry in the middle of an upgrade.
- Output is streamed to the CLI and kept 24 hours for `nedry logs <id>`, readable only by its requester and root. **The requester sees the
  output**: approving `cat /etc/shadow` hands it over.
- The hub receives the exit code and the duration, and not the output, except for a request from another host ([below](#asking-for-another-host)). Notifications only say "done" or "failed".
- Resource limits of the requester do not apply, because the unit is not in its slice.

Refused outright, because they would leave root open with no further control: shells without a script, `su`, `sudo -i`, `sudo -s`, `visudo`, editors, `screen` and
`tmux`. This list prevents mistakes; it is not a barrier, since an approved script can do the same.

### External services

Asking for permission only means something if the requester cannot do it by itself. So its credentials move to Nedry:

- The requester holds none, not even to read. Every credential for a service that Nedry protects is stored on the host, for root only, **under the requester it belongs to**, in a path that says what it is for: `/etc/nedry/keys/<requester>/github/<owner>/<name>.read`. Never in the request, the hub or a notification.
- Each service has **two**: one to read and one to write. Each operation runs in its own process, which gets only the one it needs, so a fault while reading cannot write.
- A write runs after approval as `nedry-ext`: a separate user without privileges, which receives **only** the credential that was approved, for that run (systemd `LoadCredential`).
- The page shows the credential's name, the service and the destination, next to the operation.

**Reading, without asking**

Built for `git clone`, `fetch` and `pull` from GitHub:

- **Git works as always**, and the files belong to the requester: its own Git writes them, and `nedryd` only passes the bytes of GitHub. `nedry git setup`, as the requester, tells its Git to use a small helper in place of `ssh`. For GitHub the helper asks `nedryd`; for any other machine it runs the usual `ssh`. Addresses have to be
  like `git@github.com:owner/name.git`: the ones with `https://` are not touched, so public repositories still work without Nedry.
- **`nedryd` decides**, with the same checks as for a command: the account behind the socket, the lock and the policy. The whole name of the repository has to be in a `git-read` rule. Nobody is asked, and the log has a line
  with `never:<rule>`.
- **Each read is a unit of its own**, `nedry-read-<id>`, that ends with it. It runs `ssh` as `nedry-ext`, in a sandbox, and systemd gives it one key: the one of that requester for that repository. No service stays
  running, and nothing holds two keys.
- **The requester only chooses the repository.** The command on the other side is always Git's download command, the server has to have GitHub's public key, which is part of the program, and there is no connection
  without a post-quantum key exchange.
- At most 4 reads of one requester at a time. They need neither the hub nor the phone.

`sudo nedry key add REQUESTER github:owner/name` makes the key and says where to register it. [From the phone](#keys-created-on-demand) comes later. `sudo nedry key list` and `remove` do the rest.

In general:

- For APIs it accepts `GET` and `HEAD` to the addresses in the policy.
- What makes it safe is the credential, not the filter: **the service itself** refuses to write with it. Nedry never guesses if an operation is a read. A service without read-only credentials has no
  automatic reads.
- Reads are logged without content.
- The requester does see **the content** it reads. The policy is the limit, so it should only list what each requester needs.

**Writing, with approval**

A program that the requester controls must never run with the credential, since it could copy it. For this reason there is no "run any command with this credential": each type is a small module that
does one job with its own clean configuration.

| Type | What the approver sees | How it runs |
|---|---|---|
| `git-push` | Repository, branch, old and new commit, list of commits and changed files. A forced push or a deletion is shown in red | The CLI sends the commits as a bundle, whose SHA-256 is in the signed request. Nedry imports it into its own empty repository and pushes only that branch, over SSH with a deploy key that can write. The requester's hooks and Git configuration are never used |
| `ssh` | User, machine and the exact remote command | Fixed key, known host keys and Nedry's own configuration. No interactive session, key forwarding or port forwarding |
| `http` | Method, address and body | Only for the addresses in the policy, without following redirects to others |

```bash
nedry push origin my-branch --reason "Open the PR for the fix"
nedry ssh backup-host -- systemctl status restic
```

- **`git push` as always**: the same helper turns it into `nedry push`, which waits for the approval. A denied push shows as a failed one.
- **Any write asks**, also a push to a new branch or a comment on an issue. If one of them asks too often, it is a candidate for [automatic approval](#automatic-approval-future).
- **Policy changes from the phone**: a requester can propose a change to `policy.yaml` as a normal root command. The page shows the differences in red, with the `guardrail` flag.
- **Post-quantum**: Git goes over SSH and not over HTTPS because GitHub negotiates `mlkem768x25519-sha256` over SSH, but refuses X25519MLKEM768 over HTTPS (checked 2026-12-28). `http` only offers X25519MLKEM768; `ssh` only offers hybrid key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`). A service that supports neither is refused
  unless its credential sets `allow_classical: true`. Today GitHub's API needs that exception. It is off by default: the admin turns it on for that credential, with a short-lived token limited to certain repositories,
  and then gives `api-read` or `api-write` only to the requesters that need it. The SSH keys themselves sign with a classical algorithm.
- **Before turning it on**: remove the credentials the requester has today and revoke them at the service. A credential it could have copied is not protected by moving the file.

### Writing to GitHub: the gate of each repository

**Decided on 2026-12-31. It replaces the write keys of the next section, which are written but not published.** What it has to give:

1. A requester always reads, and writes only after an approval, in the repositories of its policy. `main` changes only through a pull request.
2. A requester can ask for a new repository, and for access to one that exists. The approver only approves; nothing is done by hand at GitHub.
3. With Nedry compromised, nobody writes without the approver.
4. The same for private and public repositories, also where the plan of the account has no protected branches for private ones.
5. No credential that is stored in clear can write to a repository.
6. The approver does nothing but approve or deny.
7. No temporary or intermediate repositories.

GitHub cannot give a key or a token for "every branch but `main`". So **no server has a credential that writes code**. A workflow in `main` of each repository, *the gate*, does it:

1. `nedryd` prepares the branch and the pack, and the approver signs both, as in any other request.
2. Nedry starts the gate with the branch, the old and the new commit, the pack and the signature.
3. The gate, on GitHub's machines, checks the signature with the public key of the passkey, which is written in the gate itself. It refuses `main`, a branch outside of the allowed ones, a pack that is not the signed one, and an old commit that is not there any more.
4. It pushes with the token that GitHub gives to that run and to nothing else. GitHub does not let that token change a workflow, so an approved push cannot change the gate either.
5. Nedry opens the pull request with a permission that cannot merge it.

| Credential | Where | In clear | It can |
|---|---|---|---|
| Read key, one for each requester and repository | the host | yes | read that repository |
| Weak GitHub App | the hub | yes | start workflows, write deployments, open pull requests. Not write code |
| Strong GitHub App | the hub, encrypted with a key that comes from the passkey | never on a server | set up a repository: create it, add the read key, write the gate |

**Giving access is one approval.** The page of that request opens the strong credential, makes a few calls to GitHub (the read key, the gate, and read-only as the default for the tokens of the other workflows) and forgets it. That page does not come from the hub, and has a passkey of its own, so a compromised hub can neither read the credential nor change what the page does with it.

**What is left:**

| Attacker has | Gets |
|---|---|
| Root on a host | Can read the repositories of that host, which is the price of reading without asking. Writes nothing |
| The hub | Can stop the gate, or start other workflows that allow it by hand or that listen to deployments. The page warns about those before access is given |
| A push that was approved by mistake | That branch. Another workflow that runs its code **and** gives itself permission to write could change `main`: the page looks for those, and shows them in red |
| The page of the strong credential, or the phone, while access is given | Everything that the strong credential can do, until it is revoked at GitHub |

**Post-quantum.** Reading goes over SSH, with a post-quantum key exchange. The API of GitHub does not offer one, and the pack of a push goes through it: whoever records it could read that code years later. The signature of the approval is the same hybrid one; the gate checks the part of the passkey (ES256).

**Tried** on a private repository, with a test key in place of the passkey and the account of the owner in place of the apps: a signed push arrives in 8 to 18 seconds. Another signature, another pack, `main` and a change of the gate are refused. The read key cannot write, make or delete anything. Setting up a repository takes 4 calls and 2 seconds.

A second round used what a passkey really signs (the data of the authenticator and the client data), made by a program:

- The gate accepts it, and refuses another key, a passkey that nobody unlocked, another site, another origin, a signature for another branch, another pack, and `main`.
- A pack of 230 KB in 6 parts arrived 27 seconds after the first call. How the parts travel changed after that: see below.

A third round gave each approval an end. The signed text has the time until which it is valid, and the gate refuses one that has passed, or that is more than 15 minutes ahead. Refused: an old approval, one whose time was changed after signing, one for a whole day, and a used one sent again after its branch was deleted. Inside those minutes a used approval can still make again the branch that was approved, and nothing else.

**Not tried yet**, and to do before building it: the answer of a real phone, the two real apps, that the weak one cannot write, and a new repository that is born with its gate.

**Built so far**, and not connected to a push yet:

- The checks (`crates/nedry/gate/gate.sh`), with a test against a real Git server (`crates/nedry-e2e/tests/gate.rs`). They check the same request that the phone already shows and signs for a push, so there is no second approval.
- The workflow around them (`crates/nedry/gate/gate.yml`). `sudo nedry key gate REPO` prints it with what the policy allows in that repository, and the passkeys that approve it. A new passkey, or another list of branches, needs a new one.
- In a public repository everybody can read that file and the log of each run. So the file has only hashes of the address of the hub, and nothing that is sent appears in the log: not the names of the hosts, nor the reason.

**How a big pack gets there.** One start of a workflow takes 64 KB. The rest goes as the data of *deployments* of GitHub: 48 KB in each one, they are not code, and they start nothing unless another workflow of the repository listens to them. The gate reads them, and Nedry deletes them after that; if GitHub does not, the requester is told, and the push stays as done. The parts need no trust, because what is signed is the digest of the whole pack. The weak app needs permission to write deployments for it. In a public repository everybody can read them while they are there, a minute before they can read the branch. The limit is 100 parts, about 4.7 MB; a bigger push has to be split. The first idea, a run for each part, used a minute of the plan of a private repository for each 48 KB.

Tried on GitHub as it is written: a small push arrived in 22 seconds, and one of 760 KB, in 16 parts, in 22 too, each with one run. `main`, another signer and another pack were refused.

**Who takes it there** (`crates/nedry/src/deliver.rs`): the host, in a unit of its own, so the code of a private repository does not go through the hub. The hub has the key of the weak app, and gives the host a token for that repository only, which lasts an hour. The unit makes the deployments, starts the gate, waits for its run, which has the id of the push in its name, and deletes the deployments. A gate that takes more than 4 minutes is told to stop, so that it does not push once the requester was told that it failed. That is a try: unless GitHub says how the run ended, the message says that it is not known if it was pushed, and to look at the Actions of the repository before another push. The same if the answer to the start was lost and no run appears. Everything together has 400 seconds, and then the requester is told how far it got. Tried on GitHub with the account of the owner in place of that token: 13 seconds for a small push, and 25 for 750 KB. `main` and another signer were refused, with a link to the run that says why.

This is the only connection of Nedry that is not post-quantum: the API of GitHub does not offer it. X25519MLKEM768 is offered first, for the day that it does.

**The token of the hub** (`crates/nedry-hub/src/github.rs`). A host gets one only for a push of its own that was approved on the hub, only for the repository of that push, and only once. The hub cannot check the passkey, so this is not what protects the repository: it is there so that a host that was broken into cannot start the workflows of the other repositories. A hub that was broken into can: it has the key of the weak app. It still cannot push.

The owner makes that app from the page of the hub (`/github`, `web/src/github.js`), from a manifest: they only say yes at GitHub. What comes back through the phone is a code that is good once; the hub changes it for the key directly with GitHub, and keeps it in `github-app.json`. There is only one: to make another, the owner removes that file. An app made by hand works too, with this in `hub.yaml`:

```yaml
github: {app_id: 123456, key: /etc/nedry-hub/github-app.pem}
```

Without an app, nobody is asked to approve a push. It is installed in all the repositories, so that a new one needs nothing by hand. The price: a hub that was broken into can start and stop the workflows of all of them, also one that deploys, if it can be started by hand. Whoever does not want that chooses the repositories one by one.

The gate takes an approval up to 5 minutes after its end: the host checked the time when the answer came, and GitHub may be slow to start.

The tests run the real workflow behind a pretend API of GitHub (`crates/nedry-e2e/tests/git.rs`).

**The other workflows.** GitHub starts nothing after a push that a workflow made, so `on: push` never sees these. Tried with the real GitHub on 2026-12-31:

- *A pull request.* Its workflows run when `nedry push --pr` opens it. After the next pushes GitHub makes them wait for a button, and `nedry push --pr` presses it: the person approved that push already. Without `--pr`, the button is there for somebody.
- *Tests of a branch without a pull request, or the release of a tag.* The gate tells the workflows of the main branch, after the push, and one that wants to know says so: `on: {repository_dispatch: {types: [nedry-push]}}`, with the branch or tag in `github.event.client_payload.ref` and the commit in `.sha`. It is not automatic, because one that deploys has to decide that by itself.

**The pull request.** `nedry push --pr` asks for it, and it is part of what is signed: without that, none is opened, and the token of that push cannot open one. The title is the subject of the last commit and the text is the reason, both on the page of the approval. If that branch has one open already, its address comes back and nothing else happens. If the push works and the pull request does not, the requester is told exactly that.

Not tried yet: the weak app at GitHub, and a real passkey.

**The page that gives access.** Built (`web/access`, in one file: `web/dist/access/index.html`), and tried in a real browser with a pretend GitHub. Not tried yet with the real one, nor on a phone. One approval has to do two things, change the policy of the host and set up the repository at GitHub, so one passkey has to be good for both:

1. The requester asks (`nedry access github:owner/name`, or `--new` for one that does not exist). The host makes the read key, the new rules and the request: the repository, the branches, the public key and the workflow of the gate. **Built** (`crates/nedry/src/access.rs`). The change of the policy keeps its text and adds only the two rules of that requester, with `REQUESTER/*` as its branches (`crates/nedry-policy/src/grant.rs`). One is asked at a time, and what is denied leaves neither a key nor a rule.
2. The link of the notification opens the page, which shows all of it. Its passkey is another one, of the address of that page: the hub cannot use it, nor read what it opens. The hub is only the way there and back: the request goes in the part of the address after `#`, and the answer comes back in the same way, so that page needs no connection with the hub. **Built**: `web/src/access.js` takes the person there and brings the answer back (`/back`), so the notification leads to Approve and Deny without another tap.
3. The approval signs the request (`nedry/v1/access`), and with the same touch opens the strong credential (PRF). The page calls GitHub, and gives the signature to the host through the hub.
4. The host checks the signature, adds the rules and answers the requester. **Built** (`authorize_access`). The passkey comes in with `sudo nedry approver access NAME`: a QR code like the one that adds a host ([section 11](#adding-a-host)), with the same secret that the hub does not get. **Built.** Whoever gives access has to approve on that host already, `policy: signed` has to be on, and `access_page` in `nedryd.yaml` says which page it is. Its passkeys are in `access.yaml`, apart from the ones of the hub, and one of the hub is refused. `nedryd` refuses a page whose name is the one of the hub or above it (`example.com` for `hub.example.com`), because a browser would let the hub use its passkeys.
   If the time of the request ends while the page works, the host has thrown away its half of the read key that it made for that request (one that it had before stays). The page looks at the clock before each change, starts none in the last 5 seconds, and deletes the read key that it added, also if GitHub did not say whether it did. If it cannot, it says so. The gate stays: without the rules on the host it allows nothing, and the next request uses it. If GitHub does not say whether it created a repository, the page asks the person before it uses the one that is there.

**Who the page believes.** The strong credential can write to `main`, so what the page puts there cannot depend on the hub nor on one host:

- *A hub that was broken into* could change the public key, to read the repository, or the workflow. So the host signs the exact bytes (ES256 and ML-DSA-65, with a key of its own, `access-key`). The page learns which key it is, and the passkeys of everybody who approves on that host, from the link of `sudo nedry approver access NAME` (after adding somebody, again with `--another`), which goes from the terminal to the phone without the hub, and keeps it inside of what the passkey encrypts, where the hub cannot change it. **Built on the host.**
- *A host that was broken into* could sign a request with a workflow of its own. So the page does not use that text as it comes: it makes the workflow from its own copy of the gate, with the branches that it shows and the passkeys of the hub that it learned at the start, and stops if the result is not the same. **Built** (`web/access/gate.js`): it takes from the host only the rules, and checks that their passkeys are the ones it knows. The rules that another host with the same hub put there stay, if this page knows that host too: their passkeys came from its terminal.

What is left for a host that was broken into is to ask for what the person sees: that repository, for that requester, with those branches.

What was checked on 2026-12-31 in the documentation of GitHub and with its API, still without an app:

- A web page may call it: it accepts requests from any origin.
- The strong credential can be the private key of the app, with which the page makes a token of an hour or less. Creating a repository takes such a token now. A token of the user is not needed, and new apps cannot have one that does not expire from January 2027.
- There is a permission only to create repositories. The read key and the limit of the other workflows need `Administration`, which can also delete a repository: that is why this credential is never in clear on a server.

`nedry-hub access-page` prints the page. It needs an address that neither the hub nor a host serves: from a host, root there could change it. Whoever can change that page can use the strong credential the next time that it is opened.

### How a push works

Built (`crates/nedry/src/pushes.rs` joins the pieces, and `web/src/push.js` is the page). The page shows the repository, the branch, the commits and the files as the host saw them. A push that does not only add commits, or that changes the workflows, is red and has to be held. What is decided, so that what is approved is exactly what reaches GitHub:

1. **The requester sends a pack** with the new commits, their names and the name of the branch: nothing else, no options. It is a complete pack, not a thin one. The helper of `git push` makes it (`crates/nedry/src/git_push.rs`): Git believes that it talks to GitHub, and the branches that it sees come from a read. `nedry push` is `git push` with a reason. The pack waits on the disk of the host, in a file without a name, because `nedryd` has 64 MB of memory: up to 4.8 MB each, which is what the gate takes, and two for each requester.
2. **The policy first.** The repository and the branch have to match a `git-push` rule, and the requester needs a `git-read` rule for the same repository. A pattern is a whole name, or a start followed by `*`. `branches` is for making, moving and deleting them, and `tags` only for new ones: a rule for every branch gives no tag. Several at once, and a new branch at a commit that GitHub already has in another one (unless it is the main one), are refused.
3. **Nedry looks by itself, with the key that only reads.** A unit as `nedry-ext` asks GitHub for the branch and gets its last commit, without the content of the files: about 100 KB for a repository of 20 MB. Another one, without network and without any key, opens the pack next to that and lists the commits and the changed files. It cannot count the changed lines, because the old files are not there. That one also has a user that nothing else has, and cannot open any socket: as `nedry-ext` it could reach a program that has a key at that moment. A new branch is compared with the main one of the repository. The pack comes from the requester, so opening it is the dangerous part: it has limits of size, memory and time, checks every object (`fsck`), and never makes a working copy or runs a hook.
4. **The person sees** the repository, the branch, both commits, and the commits and files that Nedry computed, never a summary of the requester. In red: a push that is not a plain advance of the branch, and one that changes `.github/workflows`, because it runs with the secrets of the repository. If the lists do not fit whole, the page says how much is missing.
5. **What is signed** is the repository, the branch, the old and the new commit and the SHA-256 of the pack, with a context of its own (`nedry/v1/push`): a signature for a push is worthless for a command, and the other way round.
6. **Then the gate of the repository does it.** The host asks the hub for a token of the weak app, and a unit as `nedry-ext` takes the push and the answer of the passkey to the gate, which checks everything again and pushes to that one branch. Git gets the old commit too: if somebody moved the branch in between, nothing is pushed and the requester has to ask again. No host has a key that can write.

If Nedry cannot prove that the push only advances the branch, it shows it as forced. After a merge, the pack has commits whose parents are not in it: Nedry ends the history there, which can hide that one commit comes after another but never invent it, and says that older commits are missing. The branches are a limit of the policy of the host, and of the gate again. In a public repository, GitHub's own rules should protect `main` as well.

**Deleting a branch.** The signed request has no new commit (`"new": null`, which has to be written: a request without it is not valid), and there is no pack. The page is always red, shows the last commit of the branch, and says that what is only there is lost. GitHub deletes it only if it is still at that commit.

**Tags.** A tag is written with its whole name, `refs/tags/v1`, everywhere except on the page, so it is never taken for a branch. Only new ones: moving or deleting one would change a version that others already use. Its commit has to be on GitHub already, so a push of a tag never brings commits that the page would have to explain: the pack is empty, or has only the object of the tag, whose text the page shows and whose name inside has to be the same. The page says which branch has that commit as its last one. If none does, it is red and has to be held, because it may be an old commit with an old mistake.

### Keys created on demand

Nobody creates keys by hand. The read key is made on the host, never leaves it, and is registered at GitHub as `nedry/<host>/<requester>/read` when [access is given](#writing-to-github-the-gate-of-each-repository). Two requesters that use the same repository have two keys, so GitHub shows who used each one, and one can be removed without the other.

- What the page keeps is a vault (`web/access/vault.js`): the key of the app and what it learned of each host, with AES-256-GCM. The hub has the only copy (`access.json`, `crates/nedry-hub/src/vault.rs`), so a phone that is lost or that cleans its storage loses nothing. It takes a new version only from the same page and with one of the same passkeys, so another web page cannot put something else there. To start again, the owner removes that file. A hub that was broken into can only give back an older copy, or none.
- The page makes the app itself, from a manifest: the owner only says yes at GitHub, and the key goes from there to the vault. It asks for `administration`, `contents` and `workflows`, and each token is for one repository.
- What it does for a repository (`web/access/github.js`): the gate, read-only as the default of the other workflows, the rule for the main branch if the repository is public, and last the key that reads. It stops, and asks again, if another workflow gives itself permission to write code: one that runs what is in a branch could change the main one.
- **The page needs an address of its own.** Everything on the same origin can use its passkey. The Pages of all the projects of an owner share one (`OWNER.github.io`), so it cannot be there next to a project where agents push.
- The key of the vault can be wrapped for several passkeys, so a backup one can open it too. The page does not have a way to add one yet: today it is one passkey, that the password manager of the phone copies to the other devices. If all are lost, the owner makes another credential at GitHub and revokes the old one.
- `nedry key list` lists every key. Taking a repository or a requester out of the policy stops its use on the host at once.
- The module is per platform: GitHub first; others (GitLab, Gitea) only need their own.

## 8. Command line

```bash
nedry run [--as USER] [--dir DIR] [--reason TEXT] [--file F]... -- CMD [ARGS...]
nedry run --as deploy --reason "update X" -- git -C /srv/x pull
nedry run --reason "deploy X" --step "git -C /srv/x pull" --step "systemctl restart x"
nedry run --on host-b --reason "update" -- apt-get upgrade -y
nedry status [--json]    # if the hub answers, versions, locks, and what waits
nedry status --hosts     # the version of the hub and of every host, for root and for whoever may ask for updates
nedry whoami [--json]    # who this user is here, and what the policy lets it do
nedry logs ID | cancel ID    # later
```

`status` and `whoami` ask `nedryd`, which only answers and runs nothing. A requester sees what is its own. Root has its own socket, `/run/nedry/root.sock`, which only answers `status`, and sees the requests of everybody. Neither shows the link of a request.

`--as` chooses the user that runs the command, by name; without it, root. The policy must list that user in `run_as`. The name is part of what is signed, and the page shows it at the top. The command runs in the current folder, or in the one of `--dir`; if that user cannot enter it, the request is refused before anybody is asked.

`--step` is split into words by the CLI, without a shell; the page shows the resulting arguments.

| Exit code | Meaning |
|---|---|
| the command's own | it ran |
| 120 | denied |
| 121 | expired without an answer |
| 122 | refused by policy or limits |
| 123 | Nedry unavailable, or the approval did not verify |

A command may return the same numbers, so the CLI also prints the reason on stderr and supports `--json`.

- **`sudo` shim**: `/usr/local/lib/nedry/shims/sudo`, first in the requester's `PATH`, translates `sudo CMD` into `nedry run -- CMD`, and `sudo -u USER CMD` into `nedry run --as USER -- CMD`. Options it does not
  support fail with a clear message. It is a convenience, not a control: the real `sudo` still refuses the requester.
- **Instructions for AI requesters**: `nedry skill`, below.

### Teaching AI requesters

`nedry skill setup`, run as the user of the agent, installs a skill in the agents that it finds: Claude Code (`CLAUDE_CONFIG_DIR` or `~/.claude`), Codex (`CODEX_HOME` or `~/.codex`) and the shared `~/.agents`. `status`, `remove` and `show` complete it.

- **What it installs is a stub** that only says to run `nedry skill show`. The guide is inside the program, so updating Nedry updates it, and its exit codes and times come from the same constants as the program.
- **The guide**: when to ask and when not, a reason for somebody who does not see the conversation, steps joined in one request, no secrets, a call that can wait for the whole life of the request, and to **stop after a denial**.
- **It only touches its own.** A skill with that name that Nedry did not install, or a link, is left alone without `--force`; with it, the link is replaced and not what it points to.
- **It refuses root**, because root would write in a folder that the agent controls. `nedry install` only prints the command to run.
- **It is help, not protection.** An agent can ignore it: what limits it is the policy and the approval.

### Asking for another host

Typical case: from the phone, the user tells an assistant on host A to update host B. No SSH key from A to B is involved:

1. `nedry run --on host-b` sends the operation to the `nedryd` of A, which passes it to the hub.
2. The hub tells the `nedryd` of B through the stream it already has open. B fetches the operation, applies **its own policy** and creates the request.
3. The phone shows host B, and that `bot@host-a` asks. B verifies the signature and runs it.
4. What happens goes back through the hub: the link, the output and the exit code, as if it ran on A.

```yaml
# policy.yaml on host-b
  - id: updates-from-a
    who: bot
    from: host-a              # the --name of that host. Without "from", only requesters on this host
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
```

- **B cannot verify who asked**: "bot on host A" is what the hub says. That is why a rule with `from` always needs `approval: required`; anything else is a configuration error. The page says "according to the hub".
- **A rule is for one place.** Without `from` it is only for requesters of B, and with it only for that host. A name in the rules has no `@`, so `bot@host-a` is never a requester of B. `nedry lock bot` stops both on B, and `nedry lock bot@host-a` only that one. The limits against tired approvals count each one apart.
- Root on host A gives nothing on B: it can only ask. A checks only that the account may talk to Nedry and is not locked.
- **It goes no further**: a request that arrives from another host cannot ask on a third one.
- Scripts attached to the request travel through the hub, as they already do to be shown. Programs, folders and warnings are the ones of B: without `--dir`, it runs in `/`.
- **The output returns through the hub**, which could read it. It keeps it in memory only while somebody waits for it. At most about 1 MiB goes back; the exit code always does. `return_output: false` in the rule returns just the exit code. The rule in force when it is approved counts, and the differences of a new policy say if output starts to leave the host.
- **Nobody approves what nobody waits for**: Ctrl+C on A, a `nedryd` of A that starts again, or 30 seconds without A, cancel the request on B and on the phone. As on one host, a command that is already running goes on.
- **The hub can start again in the middle.** B keeps what happened and sends it again, for up to 10 minutes after the end, and A asks again from where it was. If B starts again, A hears that nobody knows how it ended.
- **Nobody fills the hub**: at most 16 requests of this kind at once for a requester, 24 for the host that asks and 32 for the one that runs them.
- **Only the two hosts of a request can touch it**: the hub knows each one by its token, A reads and closes, B fetches and tells.
- The hub and both hosts need protocol 2 (0.4.0). With an older one, A says at once which one to update.
- The `ssh` type stays for machines without `nedryd`.
- **The host of the hub is one more host**, so the hub can be updated this way too. The hub restarts in the middle of that request: the `nedryd` of its host goes on, and gives the result when the hub is back.

### Updating the hub

[`nedry-hub-update`](../examples/hub/nedry-hub-update) is a fixed script on the machine of the hub, asked for like any other command, from that host or from another one: `nedry-hub-update VERSION@sha256:…`.

- **Only the version is chosen by whoever asks.** The image, the folder and the service are in `/etc/nedry-hub-update.conf`, which only root may change. With the digest, the phone shows exactly which image it is.
- **Before the hub stops**, the image is downloaded, and it has to start and say that version. Otherwise nothing changes.
- **It works if this host reaches it**: `nedry status` has to say that it is connected to that version, by the usual name and with its certificate, several times and without a restart of the container. An open port is not enough.
- **If not, it goes back by itself**, to the image and the data from before. The new hub may have written what the old one cannot read. An interruption goes back too. What the failed hub wrote stays in `data.failed`.
- The version stays in the `.env` of the compose file, so a later `docker compose up` does not undo the update.
- The result says if it was updated (0), went back (1), changed nothing (2), or neither version works (3).

### Updating a host

`nedry-update VERSION@sha256:…` is installed with `nedry`, and asked for like any other command.

- **The approved command does not install it.** `nedryd` does not restart while one runs, and this is one. It gets the image, checks that the program says that version and accepts the files of this host (`install --dry-run`), and ends. So whoever asked gets an answer before the restart. For another host, `nedryd` counts the results that the hub does not have yet (`undelivered` in `nedry status --json`, for root), and the unit waits until there are none. If the hub does not come back in a minute, the requester reads that nobody knows how it ended, and `nedry status` says the version.
- **Another unit does the rest**, `nedryd-update`: it waits until no approved command runs, keeps the programs and services of now, installs the new ones and looks if they work.
- **It works if `nedry status` finds no problem** with the new version, several times and without a restart of the service: it runs, it reads its policy, and it reaches the hub. Otherwise the ones from before come back. It does not start if `nedry status` shows a problem already, because the new version would take the blame.
- **Only the version is chosen by whoever asks.** The image is fixed in the script, and only root may change the script (`nedry verify` looks at it).
- It never touches the policy, the passkeys or the key of the host.
- It needs Docker, to get the image. A host without it is updated by hand.
- **It does not compare versions**: the phone shows the one that was asked for, and an older one that still works with the hub is accepted. With the digest, it shows exactly which image it is.
- SSH stays for emergencies, on the hub and on the hosts.
- **Secrets never go in the request**, nor in the output that comes back: both pass through the hub, and the requester reads the output. A script uses the ones that its host already has, and does not print them.

## 9. Hub and approval page

Container at `https://nedry.example.com`, tailnet only, **post-quantum only** (TLS 1.3 + X25519MLKEM768), non-root, read-only file system except its SQLite volume.

| Method and path | Caller | Purpose |
|---|---|---|
| `POST /api/v1/requests` | host | Publish the request bytes |
| `GET /api/v1/stream` | host | Permanent stream: decisions and heartbeat |
| `POST /api/v1/requests/{id}/cancel`, `/result` | host | Close it |
| `POST /api/v1/asks`, `GET .../{id}/events/{after}`, `POST .../{id}/close` | host that asks | Ask on another host, follow it, and stop waiting |
| `GET /api/v1/asks/{id}`, `POST .../{id}/events` | host that runs it | Fetch it, and say what happens |
| `GET /r/{id}` | phone | Approval page |
| `GET /r/{id}/stream` | phone | Outcome, pushed to the page |
| `POST /api/v1/requests/{id}/assertion`, `/deny` | phone | Answer |
| `GET /api/v1/waiting` | phone, `viewer` | Id and host of the requests that wait, for a push. It was `/api/v1/pending`, without the id, until 0.3.1 |
| `GET /passkey`, `POST /api/v1/passkeys` | phone | Create a passkey, once for every host ([section 11](#enrollment)) |
| `POST /api/v1/pairings`, `GET .../{id}/answer` | host | Ask to be added, and get the approver's keys ([section 11](#adding-a-host)) |
| the same, with `page: true` | accepted host | The passkey of the page that gives access. The hub cannot check it, so it only carries the answer |
| `GET /pair`, `POST /api/v1/pairings/{id}` | phone | Add that host, with the passkey |
| `GET /github`, `POST /api/v1/github/app` | phone | Makes the [App that starts the pushes](#writing-to-github-the-gate-of-each-repository), with the code that GitHub gives |
| `GET`, `POST /api/v1/access/vault`, `GET /back` | phone | What the [page that gives access](#writing-to-github-the-gate-of-each-repository) keeps here, encrypted, and the way back from it |

- **Its own node**: the hub joins the tailnet as a separate node (a Tailscale container that shares its network) and terminates TLS itself with `rustls`. Behind a shared reverse
  proxy it would only see internal addresses, and could not tell who connects. The hub asks the node's local API for the certificate (`TS_PERMIT_CERT_UID` allows it to that user only), keeps the key in memory, and asks again every hour, so a renewal needs no restart. PEM files are the other option.
- **Its container needs its own DNS**: a new node is not allowed to use the tailnet's DNS server, so name lookups fail (seen in the phone test). It uses a public resolver, or gets a grant for that server.
- **Viewing**: the link to one request (256-bit id) opens that request. The live list and the history need the `viewer` role.
- **Denying** needs no signature, only the link: at worst, someone blocks a request.
- **Page order**: a block in the colour of its state with the time left; the kind of request, with its icon and colour; who asks and where it runs (`user@host`); the requester's reason, between «», because it is only a claim; the commands; the warnings; the attached files; and the details, closed unless there are variables. The code is at the end. The reason goes before the commands so that they can be checked against it, and a long command does not hide it.
- **The buttons are always in view**, so the page says when a warning, or anything else, is still below them.
- **Only the updater is called an update**: `/usr/local/sbin/nedry-update` or `nedry-hub-update` with one version and nothing else (`update` in `web/src/panel.js`). The whole command is shown too.
- In the list only requests that wait for an answer have that block: finished ones are plain lines. Control and bidirectional characters are shown escaped. The page
  computes the challenge from the bytes it displays. Strict CSP, no third-party resources. English and Spanish.
- **Second view**: `nedryd` also writes each pending request, already rendered as static HTML, to a directory served by `nedry-view`: a static container on the same host, at
  `https://nedry-<host>.example.com`, tailnet only, with no API and no buttons. It shows what that host will run, without going through the hub. Written since 0.3.0 to `view_dir`, normally `/run/nedry/view`: in memory, and
  only while the request waits. Whoever does not know the id of the request cannot list the folder. Serving it is still to be done.
- The hub keeps the **public** keys of the passkeys created on it. They decide nothing: each host verifies with the copy that it pinned.

### Identity and access

Three layers, each with one job:

| Layer | Answers | If it fails or is compromised |
|---|---|---|
| Identity module (Tailscale) | Who connects, and what may they see? | Requests can be read, blocked or faked. Nothing runs |
| Host token | Is this really the broker (`nedryd`) of that host? | False requests in that host's name. Nothing runs |
| **Approver's signature** | May this exact command run? | This is the only layer that gives root |

`nedryd` never asks the identity module anything: it only trusts pinned signatures. That is why the module can be replaced without a security review of the root process.

**The module** lives only in the hub and implements one trait:

```rust
trait IdentityProvider {
    /// Who is behind this connection or HTTP request?
    fn identify(&self, request: &RequestInfo) -> Result<Outcome, IdentityError>;
}

enum Outcome {
    Known(Identity),       // provider, stable id, display name
    NeedsLogin(Redirect),  // for providers with a login page
    Unknown,               // no role, so no access beyond a request link
}
```

The hub maps identities to **roles**, and the rest of its code only knows roles:

```yaml
# hub: access.yaml (in the prototype: `identity` and `viewers` inside hub.yaml)
version: 1
identity:
  provider: tailscale        # later: oidc
request_link: open           # or "login": a request link also needs the viewer role
roles:
  viewer: ["<stable node id of the approver's phone>"]
hosts:
  host-a: { node: "<stable node id>" }
```

| | `tailscale` (first version) | `oidc` (for example Pocket ID, later) |
|---|---|---|
| Identifies | The **device**, by its stable node id: not by name or address, which can change | The **person**, by issuer and subject |
| Login | None | In the browser, then a session cookie |
| How | Asks the local Tailscale daemon who owns the source address, once per connection | Authorization code with PKCE |
| Hosts | Checks that the token comes from the expected node | Does not apply: a host has no browser, so only its token identifies it |
| Best for | One person with their own devices | Several people, or shared devices |
| If it is down | The hub cannot be reached anyway | Request links still work with `request_link: open`; list and history do not |

- One provider is active at a time. Changing it means editing `access.yaml` and assigning the roles again. Passkeys, host policies and signatures stay as they are.
- Replacing the **identity** does not replace the **network**. Without Tailscale, the hub needs another private path (for example a VPN) or stays on a local network. If it could be
  reached by more people, `request_link` must be `login`.
- Identity by device means that any program on that device has the same access. It is enough to read requests; it is the reason why it can never approve them.

**Host token**, with nothing to copy by hand:

1. On its first start, `nedryd` creates a random 256-bit token, stored for root only, and connects to the hub.
2. The hub keeps a hash of the token and the node it came from, as **pending**. A pending host cannot publish requests.
3. The admin adds it from the phone with the passkey, through the link on the host's terminal ([section 11](#adding-a-host)). Without a phone, by hand: both sides show the same code of 80 bits, made from the name and the hash of the token: the host with `nedry host`, the hub with `nedry-hub host list`. The admin copies it from the host: `nedry-hub host accept host-a CODE`.
   Another host that asks with the same name has another code, and a name in use cannot be taken.
4. The host connects by itself. `nedry-hub host remove host-a` ends its connection at once.

From then on, the token is only valid from that node. The token is still needed with Tailscale because every program and container on a host shares the host's node: without it, any of them
could publish false requests or cancel real ones.

### Notifications

`nedryd` knows nothing about Telegram or any other platform. It writes **events** to the local socket of `nedry-notify`, which runs as its own user, holds the platform tokens and is
the only one that talks to them. A new channel therefore never adds code, tokens or network access to the root process.

```mermaid
flowchart LR
  nedryd["nedryd (root)"] -->|"event, no command"| notify["nedry-notify (own user)"]
  notify --> telegram["telegram (first version)"]
  notify -.-> slack["slack"]
  notify -.-> webhook["webhook (generic)"]
  notify -.-> other["any other"]
```

**The event** is the whole contract between both. It has a version, and no field for the command, the reason or the output, so no channel can leak them:

```json
{
  "v": 1,
  "kind": "pending",
  "id": "<request id>",
  "host": "host-a",
  "code": "9f2c41ab",
  "expires_at": 1798456200,
  "approve_url": "https://nedry.example.com/r/<id>"
}
```

Kinds: `pending`, `running`, `done`, `failed`, `denied`, `expired`, `rejected` (an approval arrived and did not verify) and `test`. The second view will add its own address.
`nedry-notify` only takes events from root, and answers with the result of each channel.

**A channel** is a small Rust module that implements one trait:

```rust
trait Channel {
    /// Returns a reference to the message, if the platform gives one.
    fn send(&mut self, message: &Message) -> Result<Option<String>, SendError>;

    /// Changes an earlier message, silently ("pending" becomes "done"). By default the platform cannot.
    fn update(&mut self, reference: &str, message: &Message) -> Result<(), SendError> { Ok(()) }
}
```

The interface only sends. There is deliberately no way to receive an answer, so no channel can grow an "approve" button.

**Configuration** is per host. Any number of channels can be active at once, also several of the same type:

```yaml
# /etc/nedry-notify/channels.yaml: root owns it, and the group of nedry-notify can read it
version: 1
channels:
  - id: phone
    type: telegram
    language: es
    events: [pending, done, failed]   # what sends a new message; earlier ones are always updated
    chat_id: -1001234567890
    thread_id: 7                      # optional: topic of a group
    secret_file: telegram-token
  - id: team            # future example
    type: slack
    language: en
    events: [pending]
    secret_file: slack-webhook-url
```

**Notifications are optional.** Without `nedry-notify`, the link is still in the terminal, and the live list shows every pending request.

Common behaviour, written once and not in each channel:

- **Independent**: each channel has its own bounded queue and timeout. One that fails does not delay the others, nor the request.
- **Retries** stop when the request expires. The CLI prints which channels accepted the notification, and always the link.
- **Embedded browsers**: Telegram may open links in its own browser, where passkeys may not work. The page then offers to open itself in the real one.
- **Texts** (EN, ES) and TLS client are shared. The TLS client only offers X25519MLKEM768. A platform without it is refused, unless the channel sets
  `allow_classical: true`; no command is exposed, but it is a visible decision.
- `sudo nedry notify test <id>` sends a test event.

**To add a platform**: one module, its configuration type, one line in the registry and the shared channel tests. `nedryd`, the hub and the signed format do not change. For a platform
that accepts a plain HTTP call, the generic `webhook` channel (it posts the event as JSON) avoids even that. Channels are compiled in; plugins loaded at run time are left out, because they
would run unreviewed code next to the tokens.

**Web push is the exception**: its subscriptions are created by the hub's page, so the hub sends it, only to devices with the `viewer` role.

- **It also tells that a host shows its QR code**, so that the admin knows which one is waiting, on the home page too. It cannot open the link: the secret is only in that terminal, and the hub does not have it. Any device that reaches the hub can cause it, so it rings once every 5 seconds at most.
- **It also tells that a host or a passkey came in or left**, to every device, because somebody else could have done it. The push service keeps that one for a day, and the one of a request for as long as it waits. Several changes at once are one notification with their number. It comes only through web push: `nedry-notify` runs on the hosts and does not know it.
- **It also tells that a request does not wait any more**, because somebody answered on another device, it was cancelled or it expired. The phone then removes its notification, or corrects it without a sound if others still wait.
  - iOS takes the permission away from a page that gets a push and shows nothing. So the phone says "Already handled", without a sound, and removes that after 3 seconds, or when Nedry is opened.
  - Safari ignores the closing of a notification in its first 30 seconds (seen in the source of WebKit and on an iPhone, 2026-12-30). So the page that answered asks again after 31 seconds and each time it comes to the front, and the hub sends that push to an iPhone or iPad only 35 seconds after the last new one, also if it restarts in between (`data/push-late.json`). There "Already handled" stays until Nedry is opened or another push comes.
  - On a Mac, Safari removes it from the list of the page but not from the screen ([WebKit 321668](https://bugs.webkit.org/show_bug.cgi?id=321668)). The push would only add another one, so it is not sent there, and the old one stays until the person closes it. The page tells the hub which kind of browser it is (`closes`: `now`, `later` or `never`).
  - The page that answers sends its push address with the answer (header `Nedry-Push`), so it does not get that push: it removes its own notification. It is not decided by device, because on an iPhone Safari and the installed app are the same device with separate notifications. The header is only a hint: a false one leaves an old notification on one device.
  - Opening the list or a finished request removes old notifications too, without a push. The push service keeps this one for an hour, as long as the longest request.
  - A phone that gets the push but cannot reach the hub does not know what it is about, so it sounds with the fixed text. An extra sound is better than a request that nobody hears.
- **It has no content.** The phone asks the hub which requests are waiting, and what came in or left, over its own private connection, and shows that; without an answer it shows a fixed text ("there is something new"). Touching it asks the hub what is pending: a single request opens directly, several open the live list. So there is nothing to encrypt with the classical P-256 of RFC 8291, and the push service
  only learns the moment, and from how long it has to keep it and its urgency, which kind it is.
- The connection to the push service requires X25519MLKEM768: Apple, Google and Mozilla negotiate it (checked 2026-12-28), Windows does not and is refused.
- The hub only calls the services in its configuration. Otherwise, a device could make it call any address.
- The token for the push service (RFC 8292) is signed with ES256, the only option of the standard. Forging it only allows sending an empty notification.

Because a compromised hub controls it, a host can also have a channel of its own.

### Extension points

| To add | What changes | What does not |
|---|---|---|
| A notification platform | A module in `nedry-notify` | `nedryd`, hub, signatures |
| A host | Its own configuration, accepted once on the hub ([section 11](#adding-a-host)) | The other hosts |
| Another identity provider | A module in the hub and the roles in `access.yaml` | `nedryd`, passkeys, signatures |
| A requester | Its user, its socket and its rules on that host ([section 11](#requester-identity)) | The other requesters, the hub, code |
| Own network permissions for a requester | A Tailscale node next to it and its tag in the tailnet policy ([section 11](#requester-identity)) | `nedryd`, signatures |
| An approver | Pinned keys on each host | Code |
| An external service | Its keys; a module only for a new type | Signed format, hub |
| Policies from one place | A request of the kind `policy` and its permission, history on the hub ([section 11](#central-policy)) | How approvals are verified, how the policy decides |
| A named action | Policy, plus its validated parameters | Signed format |
| Permissions for a limited time | A second signature context, a list in the memory of `nedryd`, and `timed` in the policy ([section 11](#timed-permissions-future)) | Hub protocol, runner, everything approved once |
| Automatic approval of chosen actions | The policy decision and a second way to create an `AuthorizedRequest` ([section 11](#automatic-approval-future)) | Hub, signatures, everything else that asks |
| A way to approve (native app) | A new key type in `nedry-approval` | Request format, notifications |

The central policy, the timed permissions and the last two touch what decides, so they always need a security review of `nedryd`. A new credential type needs its own, because it handles a secret.

## 10. Security

### Verifying an approval

`nedryd` checks all of this against **its own copy** of the request. Any failure rejects the request and raises an alert:

1. The request is `pending` and has not expired, by the host's clock.
2. The credential id is pinned, and the policy **in force now** still allows this request and lets that approver decide it.
3. `clientDataJSON`: type `webauthn.get`, the recomputed challenge, the exact origin, not cross-origin.
4. `authenticatorData`: the RP ID hash, user present **and user verified** (face, fingerprint or the device PIN).
5. The passkey signature is valid with the pinned ES256 key.
6. The ML-DSA-65 signature is valid with the pinned post-quantum key **of the same credential**. A missing one is a failure, never a downgrade.
7. The request is marked as used **before** the command starts.

The signature counter is not used: synced passkeys do not maintain one.

### Hybrid signature

Apple's passkeys only sign with ES256 today, which a quantum computer could forge. Nedry adds a second signature without asking for a second gesture:

1. The page asks for the assertion with the WebAuthn **PRF extension** and a fixed input. After the check, the passkey returns, along with the signature, a 32-byte secret that is
   always the same for that credential. PRF is symmetric (HMAC), so a quantum computer does not break it.
2. `seed = HKDF-SHA256(prf_output, info = "nedry/v1/ml-dsa-65")`; the ML-DSA-65 key is derived from that seed (FIPS 204).
3. The page signs `request_bytes`, sends the signature and forgets the key. Nothing is stored on the phone, and the key follows the passkey to the approver's other devices.
4. `nedryd` verifies it with `aws-lc-rs`.

Each signature covers the weakness of the other:

| Attacker has | ES256 | ML-DSA-65 | Approval forged |
|---|---|---|---|
| A quantum computer | Forged | Holds | No |
| The hub (its page could steal the ML-DSA key) | Holds | Stolen | No |
| Both at once | Forged | Stolen | **Yes** (accepted) |

When Apple supports ML-DSA passkeys, the key will live in the authenticator and both rows become one signature. Until then, a passkey provider without PRF cannot be enrolled.

**Tested on a real phone** (iOS, Safari 27.3, 2026-12-28) with a throwaway page and server:

- The platform passkey returned the same PRF secret every time, in Safari and as a home-screen web app: the ML-DSA-65 public key was identical in both, and the server verified both signatures.
- What was encrypted with a PRF-derived key in Safari was decrypted from the home-screen app, as the [strong GitHub App](#writing-to-github-the-gate-of-each-repository) needs.
- **One passkey works on several devices**: a passkey created on the phone and synced by the platform account gave the same ML-DSA-65 key on a computer (Firefox 162, fingerprint), which also decrypted what the
  phone had encrypted. One enrollment covers both devices. Safari on the Mac was not tested.
- **Safari did not return the public key** through `getPublicKey()` when the passkey was created. The page must also send the attestation object, and enrollment reads the key from there.
- A third-party password manager created the passkey but returned no PRF secret. Enrollment must check that PRF works with a real signature before accepting a passkey, and say why if it does not.

### Threats

| Attacker controls | Can | Cannot | Mitigation |
|---|---|---|---|
| A requester (e.g. an AI assistant under prompt injection) | Send misleading or repeated requests | Run anything without approval | Facts apart from claims, flags, limits below |
| The hub | Refuse, delay (also a new policy), spy, show a false page | Forge an approval or a policy | Compare with the second view; the signatures are checked on the host |
| `nedry-notify`, or a channel's account or bot | See that requests exist, stay silent, send false links | Read commands or approve | Passkeys only work on the right domain |
| A quantum computer | Forge ES256 and impersonate a TLS server while connected | Forge an approval, decrypt recorded traffic | ML-DSA-65, ML-KEM only |
| A requester that still has its own credential | Use the external service without asking | Use the ones Nedry keeps | Remove and revoke its credentials before enabling the service |
| A requester **and** the hub | Show a harmless page for a harmful request | Change the second view | **Residual risk**: open the second view for anything serious |
| An unlocked phone | Open the page | Approve without the face, fingerprint or PIN | User verification is mandatory |
| The passcode, or the account that syncs the passkeys | **Approve** | | Remove it in the settings, which reaches every host; optionally pin a hardware key instead |
| The identity module or its account (Tailscale, Pocket ID) | Let someone read, deny or fake requests | Approve, or run anything | Signatures do not depend on it; roles by stable id |
| root on one host | Everything there, including the service credentials stored on it; send false requests in that host's name | Run anything on other hosts through Nedry | Each host has its own credentials, limited to what it needs |

### Against tired approvals

- For a **dangerous** request, Approve has to be held for a second. Today that is a command as root, one with the flags `guardrail`, `network-exec` or `docker-privileged` for any user, or a new policy that gives something to anybody (one that only takes away needs one press). One function of the page decides it (`dangerous` in `web/src/confirm.js`), and each new kind of request, such as `git-push`, adds its case there. Each device can change it in the settings: hold, press twice or press once. It is a brake for the person and nothing else: it lives in the page, the host does not know about it, and the passkey is asked for in every case. A keyboard or a screen reader presses twice instead of holding.
- At most 10 requests waiting at once and 20 per hour, for each requester and host (`limits` in `nedryd.yaml`). They are answered in any order, and each one has its own time.
- After 2 denials in a row, 5 minutes without new requests.
- `sudo nedry lock` stops a host at once: it refuses new requests, the ones that were waiting even with a good signature, new policies and new passkeys. A passkey can still be removed. A command that is already running goes on. What waits on another host is cancelled within seconds. `sudo nedry lock NAME` stops one requester. It is a file that only root can write, so it stays after a restart, and one that cannot be read locks everything. Only root unlocks, with `sudo nedry unlock`. Stopping the hub stops all of them.

### Warning flags

`guardrail` (touches Nedry, `sudoers`, PAM, users, SSH keys, or the isolation of the requester), `mutable-input`, `mutable-folder` (only in the details), `inline-shell`, `network-exec` (`curl … | sh`), `package-install`,
`docker-privileged`. They are pattern matches and **can be evaded**. No flag means "nothing detected", never "safe", and the page must say so.

### Audit

`nedryd` logs every request, decision, approver, how it was authorized and the exit code to the journal. The hub keeps its own copy of the last 200 requests, which cannot be answered again, so root on a host cannot erase
what was already sent.

### Post-quantum

Rule: X25519MLKEM768 is **required**, not preferred, on every TLS leg that Nedry controls. `nedryd` offers no other group, the hub accepts no other, and the
Traefik router of every second view uses a `pq-only` TLS option.

| Leg or element | Protection | State |
|---|---|---|
| Approval | ES256 **+ ML-DSA-65**, both required | Tested on a phone with iOS, in Safari and as a home-screen app (2026-12-28) |
| Every `nedryd` → hub | X25519MLKEM768 required at both ends, both with `rustls` | Tested in the prototype: each side refuses a peer that only offers classical groups |
| Phone → hub, and second views (Traefik) | X25519MLKEM768 required | A phone with iOS negotiates it with a server that accepts nothing else (2026-12-28). The second views, to be tested in the prototype |
| Tailnet underneath | WireGuard with ML-KEM | On for the hub and the first host; phone and every new host **[verify]** |
| `nedry-notify` → channel | X25519MLKEM768 required by `nedry-notify` | Telegram, Slack, Discord, Pushover and ntfy.sh negotiate it (checked 2026-12-28) |
| Channel → phone | Assumed classical, outside our control | No command is sent through it |
| Hub → push service → phone | X25519MLKEM768 up to the service; from there it is Apple's, Google's or Mozilla's | The message is empty |
| Traefik → `nedry-view` | Plain HTTP inside one host's Docker network | Not TLS, never leaves the host |
| Request hash, tokens, ids | SHA-256 and 256-bit random values | Enough against known quantum attacks |
| `nedry-ext` → Git server | SSH with `mlkem768x25519-sha256` required | GitHub negotiates it (checked 2026-12-28). Its HTTPS and its API **do not**: Git never uses them |
| Host and hub → GitHub's API, to give a push to the gate | **Classical**: X25519MLKEM768 is offered, and GitHub does not take it | The content of a push goes there, so whoever records it could read it one day. The hub only sends and gets tokens, which last an hour |
| Phone → GitHub's API, to set up a repository | **Classical**: GitHub does not accept X25519MLKEM768 there (checked 2026-12-28) | It carries public keys and tokens that expire in an hour or less, so recording it is of no use later |
| Identity with OIDC (only if enabled) | Its tokens are usually signed with RSA or ECDSA | **Not post-quantum**, but it only controls who can see requests |
| TLS certificates | RSA or ECDSA | **Not post-quantum**: public CAs do not issue such certificates yet |

The certificates are the only classical piece left on Nedry's own path. Breaking one needs a quantum computer **during** the connection, it does not expose recorded traffic, and
it still does not forge an approval, because the approval does not rely on TLS.

## 11. Policy and enrollment

A file on **each host**, owned by root, mode 0600. Its requesters are a section, the user behind each name:

```yaml
# /etc/nedry/policy.yaml
version: 1
requesters:
  bot:
    user: bot
rules:
  - id: bot-any
    who: bot
    can: any                  # any command
    run_as: [root]
    approval: required
    approvers: [admin]
```

The same requesters can stay in `/etc/nedry/requesters.yaml`, as in the first version, with no `requesters:` section in the policy. Both at once are refused: the host then refuses everything until one of them goes.

To read private repositories without asking (since 0.7.0: an older host refuses the whole policy, so update it first), only for requesters of the same host: a rule with `from` is refused.

```yaml
  - id: bot-read
    who: bot
    can: git-read
    repos: ["github:example/web", "github:example/infra"]
    approval: never           # only for reads
```

And one that lets it ask to push (0.7.0; an older host refuses the whole file). It needs `approval: required`, who approves, the repositories, and the names of the branches or tags, never all of them:

```yaml
  - id: bot-push
    who: bot
    can: git-push
    repos: ["github:example/web"]  # infra: it can read it, not push to it
    branches: ["bot/*"]       # never main, not even with approval
    approval: required
    approvers: [admin]
```

```yaml
# /etc/nedry/approvers.yaml
admin:
  - name: phone
    credential_id: "<base64url>"
    es256_public_key: "<COSE key, base64url>"
    mldsa65_public_key: "<1952 bytes, base64url>"
```

**The policy is the only place that says what each requester may do.** There are three outcomes: allowed without asking, allowed with approval, or refused.

- **Refused by default.** Without a matching rule, the operation is refused at once and nobody is asked. A requester that is not in the file can do nothing through Nedry.
- **The policy comes before the person.** An approver cannot approve something outside the policy: the request never reaches the phone. To allow it, the admin changes the file.
- **It covers everything that goes through Nedry**: commands, reads and writes on external services, and which credential and which approvers apply. The requester is always identified by its Unix user (`SO_PEERCRED`).
- **Permissions and credentials belong to the requester**, not to the host ([below](#requester-identity)).
- The first matching rule applies. `can: updates` accepts only one step, `/usr/local/sbin/nedry-update` or `nedry-hub-update` with `X.Y.Z@sha256:…`, without files or variables, as root ([updates](#new-versions)). In v1, `can` accepts `any` (commands), `git-read`, `git-push`, `ssh`, `api-read` and `api-write`, each from the phase that builds it. `approval: never` is only valid
  for `git-read` and `api-read`. A file with anything else, or with unknown fields, is rejected as a whole and `nedryd` refuses every request.
- `nedry whoami` shows a requester its own permissions, so it knows what to ask for. `sudo nedry policy check DIR` validates the files and lists what each requester would gain or lose before applying them.
- What a requester does **with its own user** is not decided here, but by the isolation of that user (files, groups, firewall).
- Later, `can` accepts **named actions** (`restart-service`, `deploy`) with validated parameters. Granular permissions only mean something with named actions:
  whoever may approve `any` can grant full root.
- **Each host decides with its own copy**, never with what the hub says at that moment; otherwise the hub could grant itself permissions. In 0.1.0 the admin installs that copy on each host. In the next phase it is
  [edited in one place and signed by the approver](#central-policy).

### Central policy

Off by default: a host has it with `policy: signed`. The policy of every host is edited in one place, the hub's page, also from the phone. A host only takes a new one if it carries the approver's signature, so the hub **stores and carries
policies but cannot change them**.

```mermaid
sequenceDiagram
    participant A as Phone
    participant H as Hub
    participant D as nedryd (host)
    A->>H: edit the draft for host-a, "propose"
    H->>D: proposed policy
    D->>D: validate it, compare it with the active one
    D->>H: request: differences, full text, new id, 10 minutes
    H->>A: page: what each requester gains and loses
    A->>A: open the second view of host-a and compare
    A->>H: face or fingerprint, both signatures
    H->>D: assertion
    D->>D: verify, replace the active policy in one step
    D->>H: active policy: hash and time
```

**It reuses the approval of a command.** A proposal is worth nothing by itself. The host turns it into a request of its own, so everything in [section 10](#10-security) applies without a second mechanism: a new id, a single
use, expiry, its own host name and the hybrid signature.

- **The host computes the differences**, against the policy that is really active on it, and they are part of the signed bytes together with the whole new text. The hub does not get to describe the change.
- **An old policy cannot come back by itself.** A signature is only good for the request that the host has just created. That also covers a host that was installed again.
- **Its own signature context**, `nedry/v1/policy`, so approving a command can never be used as approving a policy, nor the other way round.
- **Its own permission.** In `approvers.yaml`, only the passkeys with `policy: true` can sign one. Somebody who may approve a few actions cannot extend their own list. It is given on the host, only by root: `sudo nedry approver policy NAME DEVICE on`. A new passkey never starts with it, not even one accepted by another that has it.
- **What it contains**: `policy.yaml`, and `requesters.yaml` if the policy has no requesters section; at most 16 KB each. The passkeys, the address of the hub and the limits stay out, and are only changed on the host. A policy names credentials and never contains one.
- **One signature per host.** Each one answers with its own differences and is approved separately.

| | Hub | Host |
|---|---|---|
| Keeps | The last 10 policies of each host, to start from one of them. The draft stays in the browser | The active policy, only for root |
| Decides | Nothing | Whether it is valid, signed and by whom, and then every request |
| If it is down | Nothing can be changed; the active policies go on | The page says so, and the draft waits |

**What the page shows.** A command runs once, but a policy gives permission until it is changed, so this page is stricter than the one for commands:

1. One line for each gain and each loss: who has rules, who may ask to run as which user, who approves it, and which account of the host is behind each name. A name that goes to another account is a gain, because that account gets
   all that the name could do.
2. Every gain of a command or an account is in red. Reading one more repository is in the same list, without the red.
3. The whole text of the policy, and of `requesters.yaml` when there is one.
4. The **second view is compulsory**: the host serves it, and the page links to it and says to compare both. A false page from a compromised hub would otherwise turn one mistake into a lasting permission. A host with
   `policy: signed` does not start without `view_dir` and `view_url`.
5. Only one proposal per host at a time, and only the devices in `viewers` can send it. A requester cannot propose policies.

**On the host**

- `nedryd.yaml` has `policy: file` (the default) or `policy: signed`. Only root changes it, on the host. With `file`, proposals are refused, and the hub only shows the policy.
- A policy that is not valid as a whole is refused before anybody is asked, and the page shows why.
- The files of the policy are replaced as one: the change is first written whole to `policy.next`, and a host that is cut in the middle ends it when it starts. If a file cannot be written, the old ones stay; if not even that is possible, the host refuses everything until `nedryd` can end the change, which it tries every 2 seconds.
- It takes effect at once. New requesters get their socket and the others lose theirs without a restart, and a request that was waiting from an account that is not that requester any more does not run.
- It is refused if the files changed while it waited: it carries the hash of the ones that it replaces.
- The audit log keeps the old and the new hash, the differences and `signature:<approver>:<credential>`, written before the change.
- Editing the files by hand always works. The hub then shows them, and the next proposal is compared with them. `sudo nedry policy set DIR` does it with a check first: it shows what each requester gains and loses, asks, and replaces the files as one, unless somebody signed another one in the meantime. New sockets appear in a few seconds, without a restart.

**A new host**: `nedry install` without `--config`, which refuses everything, add it from the phone, set `policy: signed` with its second view, give the permission to the passkey, and sign its policy from the phone.

**Taking a permission away in a hurry** should not depend on this: a compromised hub can hold back a proposal, and what it shows as active is only its word. On the host, `sudo nedry lock` stops everything at once, and editing `policy.yaml` takes effect with the next request.

**Moving to it**: with `policy: signed`, the file that the host already has stays active and is where the first proposal starts. From then on the hub knows what each requester may do, as it already sees every request.

### Requester identity

The host only provides the broker. Each assistant or service is a separate requester:

```yaml
# the requesters section of /etc/nedry/policy.yaml (or /etc/nedry/requesters.yaml, the same text)
bot:                          # coding assistant
  user: bot
reviewer:                     # another assistant on the same host
  user: reviewer
backup:                       # a service in a container
  user: "100123"              # numeric uid that the container has on the host
```

- **Each one has its own Unix user and its own socket**, `/run/nedry/r/<name>.sock`, which only that user can open. `nedryd` checks that the socket and the user reported by the kernel match.
  There is no password or token that a requester could lose or copy.
- **A container** gets only its own socket mounted, and needs a user that no other container shares. Without that, it cannot be a requester.
- **Two programs under the same user are the same requester.** They can read each other's files and memory, so any separation between them would be false. `requesters.yaml` with a repeated user is a
  configuration error.
- **The full name is `<host>/<requester>`.** The same assistant on two hosts is two requesters with separate credentials, because private keys never move between hosts.
- Each requester has its own limits, pending request, history and lock: `sudo nedry lock reviewer` stops one without affecting the others.

`sudo nedry requester add <name>` creates the user, the socket and an empty policy, so it starts without permissions. It can also be asked from the phone, as a root command with the `guardrail` flag.
`sudo nedry requester remove <name>` stops it, removes its rules and local keys, and leaves the deletion of its GitHub keys ready to approve.

**Optional: a Tailscale node for each requester**

The socket identifies a requester inside its host. A requester can **also** have its own Tailscale node, with its own address and tag, even if several share a host. It adds two things:

- **Its own network permissions**: which machines and ports it reaches is decided in the tailnet policy, for each requester and not for the whole host.
- **Asking without a local broker**: it can send requests to the hub from a machine or container that has no `nedryd`.

```yaml
# requesters.yaml on host-b, which accepts requests from a node
remote-bot:
  tailscale_node: "<stable node id>"
```

How it works:

1. The requester runs in its own network namespace, normally a container, and its node runs next to it in a separate one. The requester cannot read the node's key or control its daemon. Another Unix user is not
   enough: without its own network, its connections would carry the host's address.
2. It connects to the hub, which identifies the node like any other connection ([section 9](#identity-and-access)) and passes the request to the target host.
3. From there it is the same as [asking for another host](#asking-for-another-host): the host only has the hub's word about who asked, so **approval is always required**, reads included. `approval: never` for a
   requester identified this way is a configuration error.

| | Socket (default) | Tailscale node (optional) |
|---|---|---|
| Identified by | The kernel of the host | Tailscale, through the hub |
| Reads without asking | Yes | No. A requester with both uses the socket for them |
| Works without a local broker | No | Yes |
| If the Tailscale account is stolen | Not affected | Someone can ask in its name, and nothing runs without a signature |
| Cost | None | A small container (25-40 MB measured on existing nodes) |

- The node only gives network and identity. Files stay separated by the user or container of each requester.
- Nodes are tagged (`tag:nedry-<requester>`) and permanent. The free plan includes 50 tagged nodes, for non-commercial use (checked 2026-12-28); short-lived nodes have a monthly limit of minutes.
- Removing the node in Tailscale cuts its access at once, also to everything else in the tailnet.

**The limit**: a requester allowed to run `any` command as root can, once approved, read the credentials of the others. Those that must stay apart from it belong on another host.

### Timed permissions (future)

An approval is good for one run. When an assistant works on something for a while, it asks for the same thing again and again, and that is how people end up approving without reading. So the approver will be able to
answer "**yes, and for the next hour**" to one concrete operation:

```bash
nedry run --for 1h --reason "adjusting its configuration" -- systemctl restart web
```

The page then has two buttons, "Only this time" and "For 1 hour", and both ask for the passkey. The requester proposes the time, the policy limits it and the approver decides.

```yaml
# Future example, rejected by v1
  - id: bot-any
    who: bot
    can: any
    run_as: [root]
    approval: required
    approvers: [admin]
    timed: 2h                 # the longest; without this line, never
```

**What it covers**

- **Exactly what was signed**: the same steps, arguments, user, folder, variables and approved files. A different argument asks again. Nedry never decides that something is "similar".
- For `git-push`, one repository and the branch pattern of the rule, because the content of each push is different by nature.
- Not possible for shells, for anything with the flags `guardrail`, `mutable-input`, `network-exec` or `docker-privileged`, or for a [policy](#central-policy). Those flags [can be evaded](#warning-flags), so this
  only avoids mistakes: the approver still decides.
- It belongs to one requester on one host. **Every program that runs as that user can use it**, not only the session that asked, and the page says so.

**How it is signed.** The request carries the time offered, `"timed": 3600`, inside the same signed bytes. The button chooses the context: `nedry/v1/approve` for once, and `nedry/v1/timed` for the whole time. The hub cannot turn one into
the other, because the signature would not verify.

**How it ends**, whatever comes first:

- The time is over. It counts from the approval, with a clock that a change of the system time does not move, and is never extended: more time is another approval.
- 30 runs, or the number that the rule says.
- "End now" on the page, which needs no signature, like denying. A compromised hub could hold it back, so `sudo nedry lock` on the host also ends all of them.
- The policy or the passkey that signed it changes.
- `nedryd` or the host restarts: it is only kept in memory.

**What can be seen.** The home page shows the open ones first, with the time left, how many times they were used and "End now". There is a notification when one starts, none for each run, and one with the total when it ends.
The audit log has a line for each run, `timed:<request id>`. The terminal says that nobody was asked: `nedry: allowed for 41 more minutes`.

**The risk**: during that time, an assistant that was misled can repeat the operation whenever it wants, with nobody looking. It is right for restarting a service or pushing to a branch of its own, and wrong for deleting or for deploying.
That is why it needs `timed` in the policy, which is off by default, and why the longest time that Nedry accepts is 8 hours.

It is the only way for something that asks to run without a new signature, and it always starts with one. [Automatic approval](#automatic-approval-future) is different: there nobody signs, not even the first time.

### Automatic approval (future)

Not part of the first version, where the approver signs **every operation that [needs approval](#what-needs-approval)**. Later, some operations could run without asking, for the requesters and hosts that the admin chooses:

```yaml
# Future example, rejected by v1
actions:
  service-status:
    run: [/usr/bin/systemctl, status, --no-pager, "{service}"]
    params:
      service: [web, db]            # only these values
rules:
  - id: bot-status
    who: bot
    can: [service-status]
    approval: auto
  - id: bot-any
    who: bot
    can: any
    approval: required
    approvers: [admin]
```

What v1 already does so that this fits without a redesign:

- **One decision point.** The policy returns `Refused`, `Required`, `Never` (reads) or, in the future, `Timed` and `Auto`; nothing else in `nedryd` decides whether to ask.
- **One way to run.** The runner only accepts an `AuthorizedRequest`, which records how it was authorized. Today the signature verifier is the only code that can create one.
- **`approval` is explicit** in every rule, so an existing file never changes meaning.
- **The audit log says why** each command ran: `signature:<credential>` today, `timed:<request id>` and `auto:<rule>` later.

Rules that automatic approval must follow:

1. Only **named actions**, with a fixed program and parameters from a list. `can: any` with `approval: auto` is a configuration error, never a warning.
2. The requester asks for the action by name (`nedry action service-status web`). A free command is never recognised as "similar" to an action, and always needs a signature.
3. "Read-only" is not a category that Nedry guesses: reading as root can reveal secrets to the requester, and some read commands can run others. Each action is judged when it is written.
4. (About actions that run as root or another user; the requester's own `git pull` never asks.) Everything the action runs or reads as configuration must belong to root, not to the requester. This matters most for `git pull`, which can run hooks and change files that root uses later:
   only fixed repositories and branches, in checkouts that the requester cannot modify.
5. Pulling does not include restarting or deploying: those keep asking.
6. It is decided **on the host**, by a file only root can change. The hub, the identity module and the notification channels cannot turn it on. With a [central policy](#central-policy) it takes a signature, and the
   page shows it in red. A change to that file through a command carries the `guardrail` flag.
7. It has its own rate limit, `nedry lock` stops it too, and every run is in the audit log.

An automatic action would need neither the hub nor the phone, so it would start in milliseconds and work while the hub is down.

### Enrollment

The approver creates **one passkey, once, on the hub's page** (`/passkey`), and every host uses it. The first visit asks for it. The page creates it, derives the ML-DSA key and signs with both, and the hub keeps the public
keys only if both signatures are good.

Being on the hub gives nothing: any device in `viewers` can create a passkey there. A passkey counts on a host only after [adding that host](#adding-a-host) with it. The settings list the passkeys and can remove one.

**Removing a passkey** takes one signature, and reaches the hub and every host:

- It is signed by **that passkey, or by an older one** of the same person (context `nedry/v1/forget`), so an unlocked phone in other hands is not enough. With any passkey, somebody could create theirs and remove the good one with it.
- The hub only carries the order. **Each host checks it with the keys that it has**, removes the passkey and says so; a hub that lies cannot take a passkey away.
- The hub writes the order down before it removes anything, and repeats it until each host says that it is done. A host that is off does it when it connects. The page says which ones are left, and which ones refused and need it by hand.
- **The last passkey of a host never goes this way**, so nobody is left out: first another one has to be there. The host itself refuses, and the hub says it before anything changes, also when the host is off.
- Root can always do it on the terminal: `sudo nedry approver remove NAME DEVICE` on the host, and `nedry-hub passkey remove ID` on the hub, with immediate effect.

**Changing the passkey does not need the terminals.** Checking a new one on the hub also takes it to all the connected hosts, with one tap and two signatures, its own and one of the old one: a passkey that those hosts trust signs the new one (context `nedry/v1/trust`), and each connected host checks it and adds it for the same person. This gives nothing new to whoever has the old passkey, because it could already approve a command that does the same. The order is good for 5 minutes, so the hub cannot keep it and bring back later a passkey that was removed. It is never copied without that signature, or somebody with an unlocked phone could create theirs and get into every host. A host that was off gets it later, from the settings. If the second signature fails, the new passkey is saved all the same and the page offers the rest. One that was created but not checked is remembered on that device (its public key, nothing secret), to finish it or discard it.

**Each host tells the hub which passkeys it trusts** (only their IDs), when it connects and when they change. With that the settings show where nobody can approve, and how to fix it. The hub cannot change anything with it.

**Removing a host** from the settings takes the signature of a passkey that the host trusts (context `nedry/v1/remove-host`, 5 minutes). If it trusts none of the ones on the hub, any of them is good: nobody can approve anything there. The host keeps its passkeys and its policy, and comes back with `sudo nedry approver add NAME` on its terminal.

The history has the last 50 requests that ended and the last 50 changes of hosts and passkeys, also from before the hub restarted, and can be filtered by how they ended; each one opens its page. Among them it shows each host and passkey that came in or left, with the time and the device where somebody did it. On every page the colour is the state: orange waits, green was approved, red was denied, black failed, white expired, grey was cancelled. The settings list the hosts and say which ones are connected. This is what the hub saw, so a hacked hub could hide or invent it: the log of each host is the proof.

### Releases

`git push origin v0.1.0` publishes two images, for amd64 and arm64, after running the tests: `nedry-hub`, which runs the hub (distroless, no shell, uid 65532), and `nedry-host`, which only carries
`nedry` and `nedry-notify`; the systemd units are inside `nedry`. The section of the version in `CHANGELOG.md` becomes the release on GitHub; without that section, and its date, nothing is published. GitHub signs which workflow and commit made each image (`gh attestation verify`), and each one carries the licences of the libraries inside. The hub uses a renewed certificate without a restart; if the new one is not usable, the old one stays.

### Versions that work together

The hub and the hosts are updated one by one, so for a while they have different versions.

- **The protocol has its own number**, `PROTOCOL`, apart from the version of Nedry. It goes up when a message between them changes so that the other side has to know it. Each version also says the oldest one that it still works with, `OLDEST_PROTOCOL`.
- **Both say it on every connection**, in the header `X-Nedry-Protocol: PROTOCOL OLDEST VERSION`. Without it, the other side is 0.2.0 or older, which counts as protocol 0.
- **If they do not work together, nothing is asked in vain.** The hub answers 426, the host refuses new requests at once (exit code 123), and both say what to update: `the hub has Nedry X, too new for this host (Y) … Update this host`. When it is updated, the link comes back alone.
- **An older one that still works** keeps working, and the settings say that it is old.
- **It only informs.** The number is not signed, and no check of a signature, a rule or an account looks at it. A hub that lies there can stop the requests, which it can do anyway, and nothing else. The hub says its version only to whoever brings a token.

### New versions

`nedry-updates` is a shell script, run once a day by systemd on one host as its own user. It is a requester like any other: it holds no key, and its rule (`can: updates`) allows nothing else.

- **What it reads**: the newest release, from the redirect of `releases/latest`, and the digest of its image, from the registry. GitHub accepts no post-quantum TLS, so Nedry's own client cannot talk to it and `curl` does. All of it is public. Somebody in the middle could offer another version or digest: the phone shows both, and the README says how to check who made an image.
- **The order**: the hub, the other hosts, and its own host at the end, because that update ends the script. The next run finds nothing to do. After each one it waits until the hub has seen the new version for 90 seconds, because an update that does not work goes back by itself. If that does not happen, it stops.
- **One request for each version.** Every hour it looks again. If there is a newer one it leaves, which cancels the request: an approval that arrives later is worth nothing. It does not leave once the command is approved (`nedry run --progress`). A version that was denied or that failed is written in `/var/lib/nedry-updates/skip`.
- **If `nedryd` starts again**, its requests are lost, and the script asks once more. A hub that starts again keeps them: the hosts tell it what they wait for.
- **If the older request was approved just when the newer one took its place**, its update still runs. The newer one then ends with 75, `another update is running`, and is asked for again: that says nothing about the version.
- **Which versions there are** comes from the hub (`GET /api/v1/hosts`), which only answers to hosts. `nedryd` passes it on to root and to whoever has a rule for updates.

Rejected: a signature for all the hosts at once (each host only trusts what it made itself), installing without asking, and Watchtower, which has no way back.

**The policy and its folder.** The files usually come from a repository, and nothing said when they stopped being the same. With `policy_folder` in `nedryd.yaml`, the host compares them with every heartbeat and tells the hub `after_minutes` after they stopped being the same. A file in `/run/nedry` keeps since when, so a restart of `nedryd` neither hides it nor tells it again. It never applies them: whoever can write in that folder would then be root. The hub also gets what the folder has, so that the phone can show the differences, but only if it is a valid policy: a wrong path must not send another file to the phone. Otherwise it only learns that they are different, and `sudo nedry status` on the host says more. The notification opens the page of that host. If the host takes signed policies, that page can load the one of the folder and propose it, and the usual signature decides.

Update the hub first, and then the hosts. `nedry version` prints the numbers, `nedry status` says how the link is, and the settings and `nedry-hub host list` show the version of each host.

### Adding a host

One yes on the phone does both things: the hub accepts the host, and the host trusts the approver's passkey.

1. Add the host to the tailnet, with a grant to reach the hub on `tcp:443` and nothing else.
2. Run `sudo ./nedry install --name HOST --hub HUB --config DIR`. It is the same program on every host: it copies itself, installs the service and creates `/etc/nedry`. `DIR` holds what differs in each host: the
   policy, and `requesters.yaml` too unless the policy has a requesters section. Run it again to update: it shows what changes, keeps the passkeys and the host's key, does not restart for a new policy, and refuses to restart while an approved command runs.
3. It shows a QR code. Scan it with the phone, read which host asks, and add it with the passkey. The first time, the page asks to create the passkey before. To show the code again, or to add another approver:
   `sudo nedry approver add NAME`.
4. `sudo nedry verify`: the service runs, only root can change the program and its files, each requester can only use its own socket and is not root by other means (`docker` group, passwordless `sudo`), and the hub knows
   the host. Then approve a test request. A new host without rules refuses everything.

How the host knows that the answer is from its admin and not from the hub or somebody else:

- The link is `https://HUB/pair#SECRET`, with 256 random bits, good for 15 minutes and one use. The part after `#` never travels to the hub, which only knows `id = SHA-256("nedry/v1/pair-id" || 0x00 || SECRET)`.
- The phone signs, with both keys, the name of the hub, the host, the hash of its token, the approver's name and the id. It also sends an HMAC-SHA256 of its public keys, made with the secret.
- The hub checks that the passkey was created on it and that the signatures are good, and then accepts the host with that token and that device. A name in use cannot be taken.
- The host checks **the HMAC and both signatures** again, with its own copy of every field, and only then pins the keys. A hub that puts other keys in their place does not have the secret. If the HMAC is wrong it raises an alert.

**What is left**: the page itself comes from the hub. One that is already compromised could serve a page that reads the secret and uses it for its own keys, so add hosts on a healthy hub. To check afterwards, compare the
fingerprint of `sudo nedry approver list` between hosts. Somebody who sees the terminal within those 15 minutes also needs a device in `viewers`.

`sudo nedry uninstall` removes everything from the host; the hub forgets it from the settings, or with `nedry-hub host remove HOST`.

After losing a phone, remove its passkey from the settings on another device that has it, or an older one: it [reaches every host](#enrollment). With no such device left, root removes it on each host with
`sudo nedry approver remove NAME DEVICE`, and on the hub with `nedry-hub passkey remove ID`.

The RP ID is the hub's full name, `nedry.example.com`. **Changing that name invalidates every passkey on every host**, so the hub must keep it if it moves to another machine.

## 12. Failure modes

| Failure | Effect | What to do |
|---|---|---|
| The hub's local Tailscale daemon does not answer | New connections are refused; open ones continue | It restarts with the hub's stack |
| Hub or tailnet down | No approvals on any host (exit 123) | The admin uses `sudo` as always |
| A device or browser without ML-KEM or PRF | The page does not load, or it cannot approve | Use an up-to-date device; there is no classical fallback |
| A channel or `nedry-notify` down | No notification through it; other channels keep working | Open the link printed in the requester's terminal |
| `nedryd` down | Requesters of that host cannot ask; other hosts keep working | `systemctl restart nedryd`; the admin user is unaffected |
| Phone lost | No approvals from it | Use another synced device, and [remove the passkey](#enrollment) from it |
| Clock wrong by minutes | Requests expire too soon | Expiry only uses the host's clock, so the phone's does not matter |
| A host reboots during a command | It is interrupted, never retried | Check its state by hand |

## 13. Implementation

This repository, in **Rust**: a Cargo workspace with three programs: `nedry` (CLI and daemon) and `nedry-notify`, both static for `amd64` and `arm64`, and `nedry-hub` (container image for both). If it is
ever public: AGPL-3.0-or-later.

### Why Rust

- **Errors found at compile time.** The states of a request are types: the function that runs a command only accepts an `AuthorizedRequest`, and only the signature verifier can create one. Running
  an unapproved request does not compile. Missing values and unhandled cases are compile errors too.
- **Small, steady memory**: no garbage collector and no runtime. Useful on small machines with many other services.
- **Post-quantum support is there**: `rustls` for X25519MLKEM768, and `aws-lc-rs` for ML-DSA-65 and ES256.

What Rust does not give: correct logic, or freedom from panics. The rules below and the tests cover that. The cost is more third-party code than in Go, whose standard library
already includes ML-KEM and ML-DSA.

### Rules for `nedryd`

It runs as root, so it is kept small:

| Topic | Rule |
|---|---|
| Memory | Every input has a size limit before it is read. `MemoryMax=64M` in its systemd unit; target below 10 MB when idle (prototype: 5 MB at start, 6 MB after 360 broken or oversized messages) |
| Panics | `unwrap`, `expect`, indexing and unchecked arithmetic are build errors (Clippy). Overflow checks stay on in release builds |
| If it still panics | `panic = "abort"` and systemd restarts it. Pending requests are lost, so it **fails closed**; commands already running continue in their own units |
| Unsafe code | `#![forbid(unsafe_code)]` in our own crates |
| Concurrency | A few plain threads (one per hub connection, one per running command), no async runtime |
| Dependencies | Few and pinned: `rustls`, `aws-lc-rs`, `serde` (JSON and YAML), `rustix`. The HTTP client is our own: it only talks to our hub, so it needs very little. `cargo deny` checks advisories, licenses and sources on every build |
| TLS | A `rustls` provider whose only group is X25519MLKEM768, TLS 1.3 only |

`aws-lc-rs` wraps a C and assembly library (AWS-LC), so the cryptography itself is not Rust. The pure Rust alternative for ML-DSA (`ml-dsa`) states that it has never been
independently audited, so `nedryd` does not use it. Verifying ML-DSA **with a context string** needs the `unstable` feature of `aws-lc-rs`: its interface may change between versions, which the pinned
version and the tests cover.

`nedry-hub` may use an async server (`axum`) and SQLite: it has no privileges and serves many slow connections. Its container also gets a memory limit.

- **WebAuthn**: a small parser for just the fields in section 10, instead of a complete library.
- **ML-DSA in the browser**: the browser's own implementation if it has one; otherwise a pinned library, served by us and tested against the official NIST vectors.
- **Versions**: pinned, and excluded from automatic updates. The request format has a version (`v`), and the hub accepts the current and the previous one, so hosts can be updated one at a time.

```
crates/nedry/           CLI and daemon
crates/nedry-hub/       web service
crates/nedry-identity/  who connects and with which role; one module per provider
crates/nedry-notify/    events, shared delivery, one module per channel
crates/nedry-core/      request format, limits, hash; shared by both
crates/nedry-approval/  WebAuthn and ML-DSA verification
crates/nedry-policy/    rules and flags
crates/nedry-external/  one module per credential type, and the read proxy
web/                    approval page (EN, ES); icon from docs/assets/nedry-icon.svg
tests/e2e/              one hub, two hosts and a software passkey
fuzz/                   request and assertion parsers
```

### Tests

- **Journeys with interruptions**, with the real programs, a real browser and a real terminal: Ctrl+C, a closed terminal, a restart of the hub or of a host at each moment, a host that never comes back, two answers at once, and the QR code read as a camera would.
- **Verification**: valid vectors plus one failing case per check in section 10 (wrong origin, no user verification, unknown key, changed byte, expired, reused,
  missing or invalid ML-DSA signature, signatures from two different credentials).
- **A signed policy**: the signature of a command, of another proposal or of an unknown passkey, a passkey without `policy: true`, files that changed while it waited, a proposal from another page or device, a name that goes to
  another account while its old one waits, and a cut in the middle of the change.
- **Post-quantum**: a client or a server that only offers X25519 must fail the handshake, in both directions and on every leg.
- **Adversarial end to end**: a hub that answers "approved" without a signature, replays an old one, or swaps two requests; a script changed after the request; a requester
  that sends a false uid or asks for a file it cannot read; a CLI that disconnects.
- **Between hosts**: an approval for host A sent to host B, a host that claims another name, an approver pinned on only one of them.
- **Fuzzing** (`cargo fuzz`) of the request and assertion parsers.
- **Memory**: a long run with thousands of requests, including oversized ones, stays under the limits.
- **External services**: a requester's Git hook, configuration or changed bundle never sees the credential or alters the push; output and errors never contain it; a redirect to another host fails.
- **Reads**: with the read credential, a push, a deletion and an API write must be refused by the service itself and by the proxy; a repository outside the list fails; the requester cannot find the token
  in its environment, files, processes or Git output.
- **Keys on demand**: the master key never appears in the hub's memory, disk or logs, nor on a host; a tampered public key, repository or permission does not verify; a repository outside the policy never
  creates a request.
- **Between hosts, on request**: a rule with `from` and without approval is rejected; host A asking for something that B does not allow is refused; a false origin still needs the signature.
- **Local work is untouched**: the requester edits, builds and commits with `nedryd` stopped.
- **Always ask**: every rule that v1 accepts, except reads, ends in a signature check. A policy with `approval: auto`, `approval: never` on something that is not a read, a missing `approval` or an
  unknown field stops all requests.
- **Identity of requesters**: one opens the socket of another, a container uses the wrong one, two share a user, or one looks for the other's keys. All must fail.
- **Requesters with a node**: `approval: never` is rejected; the requester cannot read its node's key or use another's node; a node removed from the tailnet can no longer ask.
- **Policy**: with two requesters, each operation of one is tried by the other and refused. Outside the policy nothing reaches the hub, and a valid signature does not help. A push to a branch that is not
  allowed is refused before asking.
- **Central policy** (next phase): a proposal without a signature, with one for another host, for an older proposal or for a command, or from a passkey without `policy: true` changes nothing. A hub that changes one byte
  of the text or the differences is refused, a policy that is not valid leaves the active one, and one signed before a reinstall is worthless after it.
- **Timed permissions** (future): a signature for once does not open one, not even through a lying hub. A run with one argument, variable, folder or file changed asks again, and so does another requester. It ends on time when the
  system clock moves back, after a restart, and when the policy changes.
- **Identity**: one shared test suite for every provider, with a fake one. A valid token from another node, a pending host, an unknown device asking for the list, and an identity with every
  role trying to approve without a signature must all fail.
- **Channels**: one shared test suite that every channel must pass against a fake server (timeout, rejection, retry, expiry, no post-quantum group). An event never contains the command.
- **Speed**: the end-to-end suite adds a 21 ms round trip between host and hub, and fails if the 95th percentile exceeds the [budget](#speed). It also covers a slow or blocked channel, and a
  hub connection cut in the middle of a request. `nedry logs --timing <id>` shows the time of each step in production.
- **By hand**: a passkey on a real iPhone and a real Android phone, Telegram, and expiry.

## 14. Deployment

This repository ships programs and an image, never a real configuration. Each installation keeps its own, in a private place, because it describes that network:

| Piece | Runs as | Needs |
|---|---|---|
| `nedry-hub` | A container that shares the network of its own Tailscale node | A name that will not change, a certificate, and rules that let only the hosts and the approver's devices reach it, on `tcp:443`. It may not start connections to anyone |
| `nedryd`, `nedry-notify` | systemd services on every host | `policy.yaml` (with its requesters, or `requesters.yaml`), `approvers.yaml` and `channels.yaml`, owned by root |
| `nedry-view` | A static container on every host | A TLS proxy that only accepts X25519MLKEM768 |

- Exclude the images from automatic updates.
- The machine of the hub can be a host too. Its `nedryd` would be separate from the hub, but whoever has root there already controls both.
- Programs that share a Unix user are one requester: give each one that needs different permissions its own user first.

## 15. Phases

The phases, what is left in each one and when it counts as done are in the [roadmap](../ROADMAP.md). Automatic approval has no phase yet: it needs named actions, some months of audit log to choose which ones are worth it, and its own
security review.

**What works today**: each command in its own systemd unit, as root or as the user of `--as`, the service files of `systemd/` with their sandbox, new hosts joining with a code, the request format and its limits, both signatures, the policy (refused or approval required), requesters by socket and user, limits against tired approvals, scripts as approved copies, the hub in memory
with its permanent stream, two hosts, and post-quantum TLS only. The end-to-end tests attack it as a lying hub, another host, another user and a changed script.

The approval page (`web/`) and `nedry approver add` work too, tested in Chromium with a virtual passkey, and `demo/demo.sh` runs everything in containers to try them with a real phone (done with iOS, 2026-12-28). The home page is the live list, for the devices that Tailscale identifies and the hub has in `viewers`; an unknown device sees its own id, to add it. It can be installed on the phone. `/settings` turns push on or off for the device and sends a test.

Notifications work through `nedry-notify`, with Telegram and `webhook`, tested against a pretend platform. What all this settled:

- The page is one response of about 45 KB. Its Content-Security-Policy only allows the hash of its own script and style.
- Invisible, direction-changing and unusual space characters are shown as red codes such as `U+202E`, and add a warning.
- The host sends the credential ids of the approvers with each request (header `X-Nedry-Credentials`), so the phone offers the right passkey. They are public, and the host never trusts them back.
- Creating a passkey and adding a host have their own signature contexts, `nedry/v1/enroll` and `nedry/v1/pair`, so those signatures are worthless as an approval. A passkey without PRF never gets to the hub.
- The fingerprint is 80 bits of SHA-256 over the credential id and both public keys. The settings and `nedry approver list` show it, to check by eye that both have the same.
- For now the keys are read again from `approvers.yaml` for each request, so adding or removing a passkey takes effect at once.

The format and the hub support several hosts since the prototype. Independent of the phases: moving the hub to its own VM, with the same name.

## 16. Open questions

1. **PRF missing on some device** (for example a hardware key): leave it out, or give it a separate ML-DSA key? Proposed: leave it out.
2. **Deployments**: checkouts on the first host belong to the admin user. `--as` can run `git pull` as that user, but if it is in the `docker` group, that is root. Or move deployments to a root-owned checkout?
   Proposed: named action `deploy`, only from a merged commit.
3. **Shared passkeys**: accept keys synced by the platform account, or require a hardware key? Proposed: accept synced keys, and add a hardware key as a backup if it supports PRF.
4. **Resolved** (2026-12-28): a container that shares the network of its own Tailscale node sees the real tailnet address, and the node's local API identifies the device.
5. **[verify]** The phone can register a deploy key from the page: GitHub answers cross-origin requests to both endpoints (checked 2026-12-28), but the full flow is untested. From the phone's page, the API answers a request with a
   fake token as expected (401).
6. **Resolved** (2026-12-28): a phone with iOS receives the empty push in the home-screen web app, and the request can be approved from there.

7. **Central policy: a lost phone.** Its passkey is still removed on every host by hand. Should another passkey with `policy: true` be able to remove it from all of them, with one signature per host? Proposed: yes, only to
   remove and never to add, now that the central policy works.

## 17. Rejected alternatives

| Alternative | Why not |
|---|---|
| Allowlist of commands without approval | Does not cover "almost any command" |
| `sudo` + `pam_ssh_agent_auth`, with a key on the phone (Silo) | Shows the command, but not the content of scripts, and one approval per `sudo`; it depends on a very new app. Nedry's `git-push` replaces the idea for that too |
| `sudo-approve` as it is | Closest design (signature verified on the host), but it does not require user verification, seems not to receive the real command, and its domains are fixed in the code |
| Passkey signature alone (ES256) | Not post-quantum |
| Full command in notifications | The last leg is assumed classical, so recorded commands could be read in the future; the second view replaces it |
| Native app from the start, with ML-DSA in the Secure Enclave | The strongest option (iOS 26 or later), but it needs a paid account and much more work. It is the last one in the [roadmap](../ROADMAP.md) |
| Tailscale or OIDC identity as the approval | It is not tied to a command, and whoever controls that account or service would become root |
| Tailscale inside the hub's program | The Rust library is experimental: no HTTPS certificates and no post-quantum tunnel yet (December 2026). The C library puts Go in the hub, and a Tailscale update would need a Nedry release. Two containers also keep the node's key away from the process that answers the network. Look again when the Rust library has both |
| Hub behind the shared reverse proxy | It would hide who connects; its own node also makes a later move to a VM easier |
| Credentials per host | Fewer keys, but every assistant on a host would share the same access |
| Tailscale as the only identity of requesters | It would open the automatic reads to whoever controls that account, and every local request would depend on the network |
| A token for each requester | Another program could copy it; the system already knows which user is asking |
| Deploy keys registered from the admin's laptop | It works, but every change would wait for the laptop |
| GitHub App key on a server | Fully automatic, but whoever controls that server could delete every repository |
| GitHub App tokens of one hour for Git | No keys to manage, but they only work over HTTPS, which GitHub does not offer with post-quantum key exchange |
| Polling the hub | Adds waits or needless traffic; a permanent stream delivers at once |
| Running commands directly instead of in systemd units | Saves about 25 ms, but loses the clean environment, limits and process cleanup |
| Approve or deny buttons in Telegram, Slack... | Whoever controls the bot or the account becomes root |
| Channels inside `nedryd` | Simpler, but every platform would add code, tokens and network access to a root process |
| Decision made on the hub | A compromised hub would mean root on every host |
| Time windows for everything ("root for 1 hour") | An assistant that was misled would have a whole hour as root with nobody looking |
| Policy decided by the hub, or stored there without a signature | The hub could grant itself permissions. [Signed](#central-policy), it can be edited there |
| One signed policy document for all hosts, with a version number | One confirmation for everything, but each host would need to remember the last version, a reinstalled one would accept an old one, and nobody would see the differences with what is active on each |
| Go | Fewer dependencies and simpler builds, but more memory and weaker compile-time guarantees for a root daemon |
| `NOPASSWD` wrapper through `sudo` | See [section 3](#why-a-daemon-and-not-sudo) |
