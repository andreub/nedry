# Nedry

<img src="docs/assets/nedry-logo.svg" alt="Nedry logo: a smirking operator with glasses, a headset and a microphone" width="140">

**Approve root commands from your phone.** A program without privileges, such as an AI assistant, asks to run something as root. You see exactly what will run, approve it with Face ID, and
only then does the machine run it.

> Status: design finished, prototype in progress. Do not install it anywhere yet.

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
