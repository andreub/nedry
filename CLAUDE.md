# nedry

Gatekeeper for privileged commands. `docs/design.md` is the source of truth: change it in the same PR as the behaviour it describes.

- Code, comments and docs in English. User-facing texts (page, notifications) in English and Spanish.
- Use the design's terms: host, hub, requester, approver.
- Never commit a real configuration: no real host names, domains, addresses, user names or keys. Use `example.com`, `host-a`, `bot`.
- Code that runs as root fails closed: no `unwrap`, `expect`, indexing or `unsafe`, and every input has a size limit.
- A security check always comes with a test in which it must refuse.
- A test waits for what must happen (`soon`, `reaches`, `has_stream`, with the limit `PATIENCE`), never for a guessed time. Only what must **not** happen gets a fixed pause. After changing how tests start or wait, run `./repeat.sh`.
- Run everything through `./dev.sh` (see the README). Before a PR: `cargo fmt --check`, `cargo clippy --workspace --all-targets` and the full tests, browser tests included, after `cargo build` with the same profile.
- In a git worktree, always give `dev.sh` its own build volume, named after the worktree: `NEDRY_TARGET=nedry-target-<worktree> ./dev.sh ...`, in every command. Only the main checkout uses the default `nedry-target`. When you remove the worktree, remove its volume too: `docker volume rm nedry-target-<worktree>`.
- After changing `web/src`, run `web/build.sh` and commit `web/dist`; `web/build.sh --check` must pass. The page never uses `innerHTML`: everything in a request is hostile text.
- Only `nedry-approval` may create an `AuthorizedRequest`, and `nedry-policy` is the only place that decides whether to ask.

## Each version

- `CHANGELOG.md` says what changes for whoever uses it, in the same PR as the change.
- What a person copies (`README.md`, above all "Install on a host", the site, `examples/`) installs the latest version: `:latest`, or `VERSION` in an update, never a number, so nothing stays behind after a release. An update always takes an exact version, never `latest`. The test `the_instructions_have_no_old_version` finds a number. "Since 0.4.0" is history, and stays.
- The demo grows with it: `demo/demo.sh tour` lets a person explore what is new, step by step (`demo/tour-X.Y.sh`). The owner tries the whole version there **before** the tag; nothing is published until they say that it works.
- The site (`site/`, English and Spanish) shows a new function if it matters to somebody who does not know Nedry yet.
- Before the tag, run the end-to-end tests with the hub of the last version and the hosts of this one, and the other way round. The changelog says if they work together.
- The last step of every version is to update the owner's servers, the hub first and then each host, and to check them there. A version is not finished, and the next one does not start, before that. If the update needs their approval, tell them before it is asked for.
- A message between hub and host that the other side has to understand: raise `PROTOCOL` in `crates/nedry-core/src/version.rs`, and `OLDEST_PROTOCOL` only when the old one stops working.
