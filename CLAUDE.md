# nedry

Gatekeeper for privileged commands. `docs/design.md` is the source of truth: change it in the same PR as the behaviour it describes.

- Code, comments and docs in English. User-facing texts (page, notifications) in English and Spanish.
- Use the design's terms: host, hub, requester, approver.
- Never commit a real configuration: no real host names, domains, addresses, user names or keys. Use `example.com`, `host-a`, `bot`.
- Code that runs as root fails closed: no `unwrap`, `expect`, indexing or `unsafe`, and every input has a size limit.
- A security check always comes with a test in which it must refuse.
- Run everything through `./dev.sh` (see the README). Before a PR: `cargo fmt --check`, `cargo clippy --workspace --all-targets` and the full tests, browser tests included, after `cargo build` with the same profile.
- After changing `web/src`, run `web/build.sh` and commit `web/dist`; `web/build.sh --check` must pass. The page never uses `innerHTML`: everything in a request is hostile text.
- Only `nedry-approval` may create an `AuthorizedRequest`, and `nedry-policy` is the only place that decides whether to ask.
