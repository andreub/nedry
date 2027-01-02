//! What is written on a pull request: what the requester asks for, and what the approver signs.

use serde::{Deserialize, Serialize};

use crate::{Commit, MAX_MESSAGE_BYTES, MAX_REASON_CHARS, REQUEST_SECONDS, Repo, Requester, random_id};

/// The longest text, in characters. Somebody has to read it whole on a phone.
pub const MAX_PULL_TEXT: usize = 20_000;
const MAX_TITLE: usize = 256;

/// The only things that can be done. To approve is not one of them: where a repository asks for a review, it could count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PullAct {
    Comment {
        body: String,
    },
    /// A review of the last commit. With `changes`, it asks for changes.
    Review {
        body: String,
        #[serde(default)]
        changes: bool,
    },
    /// Only what is there changes.
    Edit {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
    },
    Close,
    Reopen,
}

/// The title of a pull request: one line that somebody reads on a phone.
pub fn check_title(title: &str) -> Result<(), String> {
    if title.trim().is_empty() || title.chars().count() > MAX_TITLE || title.chars().any(char::is_control) {
        return Err(format!("the title has to be one line, of {MAX_TITLE} characters at most"));
    }
    Ok(())
}

impl PullAct {
    /// The host looks at it before it asks, and the keeper before it writes.
    pub fn check(&self) -> Result<(), String> {
        let text = |t: &str| {
            if t.contains('\0') {
                return Err("NUL characters are not allowed".to_owned());
            }
            if t.chars().count() > MAX_PULL_TEXT {
                return Err(format!("the text is too long: {MAX_PULL_TEXT} characters at most"));
            }
            Ok(())
        };
        match self {
            PullAct::Comment { body } | PullAct::Review { body, .. } if body.trim().is_empty() => {
                Err("there is nothing to say".into())
            }
            PullAct::Comment { body } | PullAct::Review { body, .. } => text(body),
            PullAct::Edit { title: None, body: None } => Err("there is nothing to change".into()),
            PullAct::Edit { title, body } => {
                title.as_deref().map_or(Ok(()), check_title)?;
                body.as_deref().map_or(Ok(()), text)
            }
            PullAct::Close | PullAct::Reopen => Ok(()),
        }
    }
}

/// To write on a pull request. Somebody has to approve it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AskPull {
    pub git_pull_request: Repo,
    pub number: u64,
    pub act: PullAct,
    #[serde(default)]
    pub reason: String,
}

/// The pull request as the host read it through the keeper. Nothing of this comes from the requester.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullNow {
    pub title: String,
    pub author: String,
    pub open: bool,
    /// Its last commit.
    pub commit: Commit,
    /// Its text, when it is going to be replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Of the title and the text exactly as GitHub has them: the ones above go without what could be hidden in them.
    pub mark: String,
}

/// What the approver signs. The host makes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullWrite {
    pub v: u32,
    pub id: String,
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    pub number: u64,
    pub now: PullNow,
    pub act: PullAct,
    pub reason: String,
    pub rule: String,
    pub created_at: u64,
    pub expires_at: u64,
}

/// What the host knows before it asks.
pub struct PullFacts {
    pub host: String,
    pub requester: Requester,
    pub repo: Repo,
    pub number: u64,
    pub now: PullNow,
    pub act: PullAct,
    pub reason: String,
    pub rule: String,
    pub time: u64,
}

/// Like [`crate::PendingRequest`]: not `Clone`, and consumed by its only answer.
#[derive(Debug)]
pub struct PendingPull {
    write: PullWrite,
    bytes: Vec<u8>,
}

impl PendingPull {
    pub fn new(facts: PullFacts) -> Result<PendingPull, String> {
        facts.act.check()?;
        if facts.reason.chars().count() > MAX_REASON_CHARS {
            return Err("the reason is too long".into());
        }
        let write = PullWrite {
            v: 1,
            id: random_id().ok_or("no randomness available")?,
            host: facts.host,
            requester: facts.requester,
            repo: facts.repo,
            number: facts.number,
            now: facts.now,
            act: facts.act,
            reason: facts.reason,
            rule: facts.rule,
            created_at: facts.time,
            expires_at: facts.time.saturating_add(REQUEST_SECONDS),
        };
        let bytes = serde_json::to_vec(&write).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err("it is too long to be reviewed".into());
        }
        Ok(PendingPull { write, bytes })
    }
    pub fn write(&self) -> &PullWrite {
        &self.write
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn into_write(self) -> PullWrite {
        self.write
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_can_be_done_and_what_cannot() {
        let check =
            |v: serde_json::Value| serde_json::from_value::<PullAct>(v).map_err(|e| e.to_string()).and_then(|a| a.check());
        for good in [
            json!({ "comment": { "body": "Hi" } }),
            json!({ "review": { "body": "Hi", "changes": true } }),
            json!({ "edit": { "title": "New" } }),
            json!({ "edit": { "body": "" } }),
            json!("close"),
            json!("reopen"),
        ] {
            assert_eq!(check(good.clone()), Ok(()), "{good}");
        }
        for bad in [
            json!("merge"),
            json!("approve"),
            json!({ "review": { "body": "Hi", "approve": true } }),
            json!({ "comment": { "body": " \n" } }),
            json!({ "comment": { "body": "a\u{0}" } }),
            json!({ "comment": { "body": "x".repeat(MAX_PULL_TEXT + 1) } }),
            json!({ "edit": {} }),
            json!({ "edit": { "title": "two\nlines" } }),
            json!({ "edit": { "title": "" } }),
            json!({ "edit": { "base": "main" } }),
        ] {
            assert!(check(bad.clone()).is_err(), "{bad}");
        }
    }
}
