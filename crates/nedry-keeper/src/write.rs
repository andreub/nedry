//! What is written on a pull request, once a host and an approver signed it. Its token is for one repository, and can only write
//! pull requests.

use nedry_core::{PullAct, PullWrite, hex, sha256};
use serde_json::{Value, json};

use crate::github::{As, Calls, at, good, plain, text, token_for};
use crate::see::shown;

type Result<T> = std::result::Result<T, String>;

/// Of the title and the text exactly as GitHub has them.
pub fn mark(pull: &Value) -> String {
    hex(&sha256(&[json!([text(pull, "title"), text(pull, "body")]).to_string().as_bytes()]))
}

/// A pull request that is still the one that was approved.
pub struct Ready {
    key: String,
}

/// Reads it again: the approver saw it some minutes ago. Nothing changes here, so the order is not used up if this fails.
pub fn ready(api: &impl Calls, write: &PullWrite) -> Result<Ready> {
    let key = token_for(api, &write.repo, &json!({ "pull_requests": "write" }))?;
    let what = format!("pull request {}", write.number);
    let there =
        good(api.call(As::Token(&key), "GET", &format!("{}/pulls/{}", at(&write.repo), write.number), &Value::Null)?, &what)?;
    let moved = |why: &str| Err(format!("{what} {why} since it was asked: ask again"));
    if (text(&there, "state") == "open") != write.now.open {
        return moved("was closed or opened");
    }
    // The hub carried what the host showed. With this, one that lies about it gets nothing done.
    let [title, author, body] = shown(&there);
    if (&title, &author) != (&write.now.title, &write.now.author) || write.now.body.as_ref().is_some_and(|b| *b != body) {
        return moved("has another title, author or text");
    }
    match write.act {
        PullAct::Edit { .. } if mark(&there) != write.now.mark => moved("has another title or text"),
        PullAct::Review { .. } if there.get("head").map_or("", |h| text(h, "sha")) != write.now.commit.as_str() => {
            moved("has new commits")
        }
        _ => Ok(Ready { key }),
    }
}

/// Once. It returns the address of what it wrote.
pub fn write(api: &impl Calls, ready: &Ready, write: &PullWrite) -> Result<String> {
    let (at, number) = (at(&write.repo), write.number);
    let pull = format!("{at}/pulls/{number}");
    let (method, path, body) = match &write.act {
        PullAct::Comment { body } => ("POST", format!("{at}/issues/{number}/comments"), json!({ "body": body })),
        PullAct::Review { body, changes } => {
            let event = if *changes { "REQUEST_CHANGES" } else { "COMMENT" };
            ("POST", format!("{pull}/reviews"), json!({ "body": body, "event": event, "commit_id": write.now.commit }))
        }
        PullAct::Edit { title, body } => {
            let mut new = serde_json::Map::new();
            for (name, value) in [("title", title), ("body", body)] {
                if let Some(value) = value {
                    new.insert(name.into(), value.as_str().into());
                }
            }
            ("PATCH", pull, new.into())
        }
        PullAct::Close => ("PATCH", pull, json!({ "state": "closed" })),
        PullAct::Reopen => ("PATCH", pull, json!({ "state": "open" })),
    };
    let unsure = |why: String| format!("it is not known if GitHub did it, so look there before you ask again: {why}");
    let answer = api.call(As::Token(&ready.key), method, &path, &body).map_err(unsure)?;
    let broke = answer.0 >= 500;
    let said = good(answer, "the pull request").map_err(|why| if broke { unsure(why) } else { why })?;
    Ok(plain(text(&said, "html_url")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct Fake {
        pull: Value,
        /// What it answers to a write. Zero: the answer is lost.
        status: u16,
        seen: RefCell<Vec<(String, Value)>>,
    }
    impl Calls for Fake {
        fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
            self.seen.borrow_mut().push((format!("{method} {path}"), body.clone()));
            match (method, path) {
                ("GET", "/repos/example/web/installation") => Ok((200, json!({ "id": 5 }))),
                ("POST", "/app/installations/5/access_tokens") => Ok((201, json!({ "token": "t" }))),
                ("GET", "/repos/example/web/pulls/7") => Ok((200, self.pull.clone())),
                _ => {
                    assert!(matches!(who, As::Token("t")));
                    if self.status == 0 {
                        Err("cut".into())
                    } else {
                        Ok((self.status, json!({ "html_url": "https://github.example/7" })))
                    }
                }
            }
        }
        fn log(&self, _: &str, _: &str, _: u64) -> Result<(Vec<u8>, bool)> {
            unreachable!()
        }
    }

    fn there() -> Value {
        json!({ "title": "Fix", "user": { "login": "someone" }, "body": "Old <!-- x -->", "state": "open", "head": { "sha": "1".repeat(40) } })
    }
    fn approved(act: Value) -> PullWrite {
        serde_json::from_value(json!({ "v": 1, "id": "one", "host": "host-a", "requester": { "uid": 1002, "name": "bot" },
            "repo": "github:example/web", "number": 7, "act": act, "reason": "", "rule": "r", "created_at": 1, "expires_at": 2,
            "now": { "title": "Fix", "author": "someone", "open": true, "commit": "1".repeat(40), "mark": mark(&there()) } }))
        .unwrap()
    }
    fn run(pull: Value, status: u16, act: Value) -> (Result<String>, Vec<(String, Value)>) {
        let api = Fake { pull, status, seen: RefCell::default() };
        let what = approved(act);
        let end = ready(&api, &what).and_then(|r| write(&api, &r, &what));
        let seen = api.seen.into_inner();
        assert_eq!(seen[1].1, json!({ "repositories": ["web"], "permissions": { "pull_requests": "write" } }));
        (end, seen.into_iter().skip(3).collect())
    }

    /// A hub that keeps the mark and changes what the host shows.
    #[test]
    fn what_was_shown_has_to_be_what_github_has() {
        for (field, value, good) in [
            ("title", "Other", false),
            ("author", "other", false),
            ("body", "Invented", false),
            ("body", "Old [hidden text]", true),
        ] {
            let api = Fake { pull: there(), status: 200, seen: RefCell::default() };
            let mut what = serde_json::to_value(approved(json!({ "edit": { "body": "New" } }))).unwrap();
            what["now"][field] = value.into();
            let what: PullWrite = serde_json::from_value(what).unwrap();
            assert_eq!(ready(&api, &what).is_ok(), good, "{field}: {value}");
        }
    }

    #[test]
    fn each_thing_is_one_call_with_only_what_was_approved() {
        let commit = "1".repeat(40);
        for (act, call, body) in [
            (json!({ "comment": { "body": "Hi" } }), "POST /repos/example/web/issues/7/comments", json!({ "body": "Hi" })),
            (
                json!({ "review": { "body": "Hi" } }),
                "POST /repos/example/web/pulls/7/reviews",
                json!({ "body": "Hi", "event": "COMMENT", "commit_id": commit }),
            ),
            (
                json!({ "review": { "body": "No", "changes": true } }),
                "POST /repos/example/web/pulls/7/reviews",
                json!({ "body": "No", "event": "REQUEST_CHANGES", "commit_id": commit }),
            ),
            (json!({ "edit": { "title": "New" } }), "PATCH /repos/example/web/pulls/7", json!({ "title": "New" })),
            (json!("close"), "PATCH /repos/example/web/pulls/7", json!({ "state": "closed" })),
            (json!("reopen"), "PATCH /repos/example/web/pulls/7", json!({ "state": "open" })),
        ] {
            let (end, seen) = run(there(), 200, act);
            assert_eq!((end, seen), (Ok("https://github.example/7".into()), vec![(call.to_owned(), body)]));
        }
    }

    #[test]
    fn one_that_changed_meanwhile_is_left_alone() {
        let with = |field: &str, value: Value| {
            let mut pull = there();
            pull[field] = value;
            pull
        };
        let (edit, review) = (json!({ "edit": { "body": "New" } }), json!({ "review": { "body": "Hi" } }));
        for (pull, act, why) in [
            (with("state", "closed".into()), json!("close"), "was closed"),
            // Only what nobody sees changed, and it would be lost too.
            (with("body", "Old <!-- y -->".into()), edit, "another title or text"),
            (with("head", json!({ "sha": "2".repeat(40) })), review, "new commits"),
        ] {
            let (end, seen) = run(pull, 200, act);
            assert!(end.unwrap_err().contains(why) && seen.is_empty(), "{why}");
        }
        // A comment does not replace the text, but it is for the pull request that was shown.
        assert!(run(with("title", "Other".into()), 201, json!({ "comment": { "body": "Hi" } })).0.is_err());
        assert!(run(with("body", "Other".into()), 201, json!({ "comment": { "body": "Hi" } })).0.is_ok());
    }

    #[test]
    fn a_lost_answer_is_not_tried_again() {
        for (status, unsure) in [(0, true), (502, true), (403, false)] {
            let (end, seen) = run(there(), status, json!({ "comment": { "body": "Hi" } }));
            assert_eq!((end.unwrap_err().contains("not known"), seen.len()), (unsure, 1), "{status}");
        }
    }
}
