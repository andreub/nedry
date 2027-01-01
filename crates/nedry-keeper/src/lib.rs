//! The only part of Nedry that can write to GitHub. It takes orders that a host and an approver signed, and it runs inside the
//! hub or in a container of its own. See `docs/design.md`.

pub mod github;
pub mod keeper;
pub mod order;
pub mod send;
pub mod ssh;
pub mod used;
