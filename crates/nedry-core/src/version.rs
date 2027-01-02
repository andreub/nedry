//! Which version this is, and whether two parts of Nedry understand each other. It only informs: no check of a signature
//! or of a rule depends on what the other side says here.

use serde::Serialize;

/// What the hub and the hosts say to each other. Add one when a message changes so that the other side has to know it.
pub const PROTOCOL: u32 = 4;
/// The first one with requests from one host for another.
pub const PROTOCOL_FAR: u32 = 2;
/// The first one where a request can wait for hours. An older hub closes it before, so with it every request is short.
pub const PROTOCOL_LONG: u32 = 3;
/// The first one where a push can say the title of its pull request. The page of an older hub would not show it.
pub const PROTOCOL_TITLE: u32 = 4;
/// The oldest that this version still works with. 0 is Nedry 0.2.0 and older, which do not say it.
pub const OLDEST_PROTOCOL: u32 = 0;
/// `PROTOCOL OLDEST VERSION`, in both directions.
pub const PROTOCOL_HEADER: &str = "x-nedry-protocol";
const SILENT: &str = "0.2.0 or older";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Speaks {
    pub protocol: u32,
    pub oldest: u32,
    version: String,
}

/// How the other side is, seen from this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Fit {
    Good,
    /// It works, without what is new.
    Older,
    TooOld,
    TooNew,
}

impl Fit {
    pub fn works(self) -> bool {
        matches!(self, Fit::Good | Fit::Older)
    }
}

impl Speaks {
    pub fn this() -> Self {
        Speaks { protocol: PROTOCOL, oldest: OLDEST_PROTOCOL, version: env!("CARGO_PKG_VERSION").into() }
    }

    /// Nothing, or something that is not understood, counts as a version that did not say it yet.
    pub fn read(header: Option<&str>) -> Self {
        let parse = |text: &str| {
            let mut parts = text.split(' ');
            let (protocol, oldest) = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
            let version = parts.next()?;
            // It ends in a terminal and in a page.
            let plain = version.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
            let good = plain && (1..=32).contains(&version.len()) && oldest <= protocol && parts.next().is_none();
            good.then(|| Speaks { protocol, oldest, version: version.into() })
        };
        header.and_then(parse).unwrap_or(Speaks { protocol: 0, oldest: 0, version: SILENT.into() })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn fit(&self) -> Fit {
        self.fit_with(PROTOCOL, OLDEST_PROTOCOL)
    }

    fn fit_with(&self, protocol: u32, oldest: u32) -> Fit {
        if self.protocol < oldest {
            Fit::TooOld
        } else if protocol < self.oldest {
            Fit::TooNew
        } else if self.protocol < protocol {
            Fit::Older
        } else {
            Fit::Good
        }
    }

    /// What to update, if they do not understand each other. `it` is the other side and `here` this one.
    pub fn mismatch(&self, it: &str, here: &str) -> Option<String> {
        let (version, mine) = (&self.version, env!("CARGO_PKG_VERSION"));
        match self.fit() {
            Fit::Good | Fit::Older => None,
            Fit::TooOld => Some(format!(
                "{it} has Nedry {version}, too old for {here} ({mine}): it speaks protocol {}, and {OLDEST_PROTOCOL} is needed. Update {it}",
                self.protocol
            )),
            Fit::TooNew => Some(format!(
                "{it} has Nedry {version}, too new for {here} ({mine}): it needs protocol {}, and {PROTOCOL} is the last one here. Update {here}",
                self.oldest
            )),
        }
    }
}

impl std::fmt::Display for Speaks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {}", self.protocol, self.oldest, self.version)
    }
}

/// For `PROGRAM version`. The images of a release know their commit.
pub fn about(program: &str) -> String {
    let commit = option_env!("NEDRY_COMMIT").filter(|c| !c.is_empty()).map_or(String::new(), |c| format!("\ncommit: {c}"));
    format!("{program} {}\nprotocol: {PROTOCOL} (supports {OLDEST_PROTOCOL} to {PROTOCOL}){commit}", env!("CARGO_PKG_VERSION"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_understands_whom() {
        let fit = |theirs: (u32, u32), mine: (u32, u32)| {
            Speaks { protocol: theirs.0, oldest: theirs.1, version: "1".into() }.fit_with(mine.0, mine.1)
        };
        assert_eq!(fit((3, 2), (3, 2)), Fit::Good);
        assert_eq!(fit((2, 0), (3, 2)), Fit::Older);
        assert_eq!(fit((1, 0), (3, 2)), Fit::TooOld);
        // Newer, but it still understands this one.
        assert_eq!(fit((5, 3), (3, 2)), Fit::Good);
        assert_eq!(fit((5, 4), (3, 2)), Fit::TooNew);
        // Both sides agree on whether it works.
        for a in [(0, 0), (1, 0), (2, 1), (3, 2), (5, 4), (4, 0)] {
            for b in [(0, 0), (1, 0), (2, 1), (3, 2), (5, 4), (4, 0)] {
                assert_eq!(fit(a, b).works(), fit(b, a).works(), "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn only_plain_text_is_read() {
        assert_eq!(Speaks::read(Some(&Speaks::this().to_string())), Speaks::this());
        assert_eq!(Speaks::read(Some("7 6 1.2.3-rc1")), Speaks { protocol: 7, oldest: 6, version: "1.2.3-rc1".into() });
        let silent = Speaks::read(None);
        assert_eq!((silent.protocol, silent.version()), (0, "0.2.0 or older"));
        let long = format!("1 0 {}", "9".repeat(33));
        for bad in ["", "1", "1 0", "1 0 ", "x 0 1", "-1 0 1", "1 2 1", "1 0 a b", "1 0 <b>", "1 0 \u{1b}[31m", long.as_str()] {
            assert_eq!(Speaks::read(Some(bad)), silent, "{bad}");
        }
        assert!(Speaks::this().mismatch("a", "b").is_none());
        let why = Speaks::read(Some("9 9 9.0.0")).mismatch("the hub", "this host").unwrap();
        assert!(why.contains("Nedry 9.0.0, too new") && why.ends_with("Update this host"), "{why}");
    }
}
