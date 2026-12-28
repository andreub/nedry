# Nedry

<img src="docs/assets/nedry-logo.svg" alt="Nedry logo: a smirking operator with glasses, a headset and a microphone" width="140">

**Approve root commands from your phone.** A program without privileges, such as an AI assistant, asks to run something as root. You see exactly what will run, approve it with Face ID, and
only then does the machine run it.

> Status: prototype. The path from the command to the signed approval works in tests, with a software passkey. There is no approval page yet, and it is not ready to install.

```
assistant ──► nedry run -- apt-get install -y jq
                 │
              nedryd (root, on that machine) ──► hub ──► your phone: read it, Face ID
                 ▲                                            │
                 └──────── verifies your signature ◄──────────┘   …and only then runs it
```

What makes it different from an "Approve" button in a chat:

- **The machine checks your signature itself.** Taking over the hub, the notification channel or the network is not enough to run anything.
- **You approve exact bytes.** Scripts are shown in full, and the approved copy is the one that runs.
- **Post-quantum.** Every approval has two signatures from one Face ID (ES256 and ML-DSA-65), and Nedry's connections require X25519MLKEM768.
- **Many machines, one passkey.** Each machine keeps its own rules and its own list of accepted keys.

## Read more

- [Technical design](docs/design.md). Short on time: sections 1 (summary), 4 (life of a request) and 10 (security).

## Try the tests

You only need Docker: nothing is installed on your machine.

```bash
docker build -t nedry-dev -f dev.Dockerfile .
./dev.sh sh -c 'cargo build && cargo test --workspace'
```

`crates/nedry-e2e/tests/e2e.rs` starts a hub and two hosts, and then attacks them. It is the quickest way to see what Nedry protects against.

| Folder | What it is |
|---|---|
| `crates/nedry` | The command, and the root daemon that runs what was approved |
| `crates/nedry-hub` | The web service that relays requests and answers |
| `crates/nedry-approval` | Verifies the two signatures. The only code that can authorize a request |
| `crates/nedry-policy` | Who may ask for what, and warnings |
| `crates/nedry-core`, `nedry-http` | The request format; post-quantum TLS and a small HTTP client |
| `crates/nedry-testkey`, `nedry-e2e` | Software passkey and end-to-end tests |
