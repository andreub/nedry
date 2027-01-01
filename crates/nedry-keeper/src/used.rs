//! The orders that were taken already, so that none is good twice, also after a restart.

use std::io::ErrorKind;
use std::path::PathBuf;

/// One line for each order: until when it has to be remembered, and its name.
pub struct Used {
    file: PathBuf,
    all: Vec<(u64, String)>,
}

impl Used {
    /// A file that cannot be read is an error: without it, an old order would look new.
    pub fn load(file: PathBuf) -> Result<Used, String> {
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            Err(e) => return Err(format!("{}: {e}", file.display())),
        };
        let line = |l: &str| l.split_once(' ').and_then(|(until, name)| Some((until.parse().ok()?, name.to_owned())));
        let all = text.lines().map(line).collect::<Option<Vec<_>>>();
        Ok(Used { all: all.ok_or_else(|| format!("{}: it is damaged", file.display()))?, file })
    }

    /// Written to the disk before it answers. `until` is when the order stops being valid by itself.
    pub fn take(&mut self, name: &str, until: u64, now: u64) -> Result<(), String> {
        if name.is_empty() || name.contains(['\n', '\r']) {
            return Err("the order has no valid name".into());
        }
        // The first look at the time was before GitHub answered something.
        if until <= now {
            return Err("the approval came too late".into());
        }
        if self.all.iter().any(|(_, n)| n == name) {
            return Err("this order was used already".into());
        }
        let mut all: Vec<_> = self.all.iter().filter(|(until, _)| *until > now).cloned().collect();
        all.push((until, name.to_owned()));
        let text: String = all.iter().map(|(until, name)| format!("{until} {name}\n")).collect();
        crate::write_private(&self.file, text.as_bytes())?;
        self.all = all;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_order_is_good_once_also_after_a_restart() {
        let folder = std::env::temp_dir().join(format!("nedry-used-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("used");
        let mut used = Used::load(file.clone()).unwrap();
        used.take("host-a one", 100, 10).unwrap();
        assert!(used.take("host-a one", 100, 11).is_err());
        let mut again = Used::load(file.clone()).unwrap();
        assert!(again.take("host-a one", 100, 12).is_err());
        // Another host may use the same id, and what ended by itself is forgotten.
        again.take("host-b one", 300, 200).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "300 host-b one\n");
        // The time ended while GitHub answered something else.
        assert!(again.take("host-c one", 300, 300).is_err());
        again.take("host-c one", 300, 299).unwrap();
        assert!(again.take("a\nb", 300, 200).is_err());
        std::fs::write(&file, "what\n").unwrap();
        assert!(Used::load(file).is_err());
        // What cannot be written down is not done.
        let mut nowhere = Used::load(folder.join("no/used")).unwrap();
        assert!(nowhere.take("x", 300, 200).is_err());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
