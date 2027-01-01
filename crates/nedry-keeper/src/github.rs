//! What the keeper does with the API of GitHub: it sets a repository up, and opens pull requests. No code goes this way.

use nedry_core::{Access, Push, Repo};
use serde_json::{Value, json};

type Result<T> = std::result::Result<T, String>;
/// The name of the keeper's key in each repository.
const WRITE_TITLE: &str = "nedry/keeper/write";
/// Pages of 100 keys. No repository has so many.
const PAGES: usize = 20;

/// Who a call says that it is.
#[derive(Clone, Copy)]
pub enum As<'a> {
    /// The App, which can only ask about itself and for tokens.
    App,
    Token(&'a str),
}

/// One call to the API: the status and the answer. An error means that it is not known if GitHub did it.
pub trait Calls {
    fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)>;
}

fn good((status, said): (u16, Value), what: &str) -> Result<Value> {
    match status {
        200..=299 => Ok(said),
        _ => {
            let why = plain(&why(&said));
            let wait =
                said.get("wait").and_then(Value::as_u64).map(|s| format!(". Ask again in {} minutes", s.div_ceil(60).max(1)));
            Err(format!("{what}: GitHub answered {status} {why}").trim_end().to_owned() + &wait.unwrap_or_default())
        }
    }
}

/// What GitHub says: the reason is often only in the details.
fn why(said: &Value) -> String {
    let details = said.get("errors").and_then(Value::as_array).into_iter().flatten().map(|e| text(e, "message"));
    std::iter::once(text(said, "message")).chain(details).filter(|t| !t.is_empty()).collect::<Vec<_>>().join(": ")
}

/// The other side chose the words: they go to a terminal.
pub(crate) fn plain(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn text<'a>(from: &'a Value, field: &str) -> &'a str {
    from.get(field).and_then(Value::as_str).unwrap_or_default()
}

fn installation(api: &impl Calls, path: &str) -> Result<Value> {
    let found = api.call(As::App, "GET", path, &Value::Null)?;
    if found.0 == 404 {
        return Err("the GitHub App of Nedry has no access there: choose that repository in its page at GitHub".into());
    }
    good(found, "the GitHub App")
}

fn token(api: &impl Calls, installation: &Value, wants: &Value) -> Result<String> {
    let id = installation.get("id").and_then(Value::as_u64).ok_or("GitHub answered something else")?;
    let made = good(api.call(As::App, "POST", &format!("/app/installations/{id}/access_tokens"), wants)?, "a token")?;
    Some(text(&made, "token")).filter(|t| !t.is_empty()).map(str::to_owned).ok_or_else(|| "GitHub answered something else".into())
}

/// A token for one repository.
fn token_for(api: &impl Calls, repo: &Repo, permissions: &Value) -> Result<String> {
    let found = installation(api, &format!("{}/installation", at(repo)))?;
    token(api, &found, &json!({ "repositories": [repo.name()], "permissions": permissions }))
}

/// `Repo` has only letters, digits, `-`, `_` and `.`.
fn at(repo: &Repo) -> String {
    format!("/repos/{}/{}", repo.owner(), repo.name())
}

/// What GitHub says about the repository. One that has another name now is refused: the approval was for the old name.
fn look(api: &impl Calls, key: &str, repo: &Repo) -> Result<Value> {
    let said = good(api.call(As::Token(key), "GET", &at(repo), &Value::Null)?, "the repository")?;
    if !text(&said, "full_name").eq_ignore_ascii_case(&format!("{}/{}", repo.owner(), repo.name())) {
        return Err("that repository has another name now".into());
    }
    Ok(said)
}

/// The branch that changes only through a pull request.
pub fn main_branch(api: &impl Calls, repo: &Repo) -> Result<String> {
    let key = token_for(api, repo, &json!({ "metadata": "read" }))?;
    let said = look(api, &key, repo)?;
    Some(text(&said, "default_branch"))
        .filter(|b| !b.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| "GitHub answered something else".into())
}

/// Opens the pull request of a branch, or finds the one that is open. Returns its address.
pub fn pull_request(api: &impl Calls, push: &Push, main: &str) -> Result<String> {
    let (branch, at) = (push.branch.as_str(), at(&push.repo));
    let key = token_for(api, &push.repo, &json!({ "contents": "read", "pull_requests": "write" }))?;
    // A name of a branch may have signs that mean something in an address.
    let safe = |name: &str| name.bytes().map(|b| format!("%{b:02X}")).collect::<String>();
    let path = format!("{at}/pulls?state=open&base={}&head={}:{}", safe(main), push.repo.owner(), safe(branch));
    let open = good(api.call(As::Token(&key), "GET", &path, &Value::Null)?, "the pull requests")?;
    if let Some(one) = open.as_array().and_then(|all| all.first()) {
        return Ok(plain(text(one, "html_url")));
    }
    let title = push.look.commits.first().map(|c| c.subject.trim()).filter(|t| !t.is_empty()).unwrap_or(branch);
    let body = json!({ "title": title, "head": branch, "base": main, "body": push.reason });
    let made = good(api.call(As::Token(&key), "POST", &format!("{at}/pulls"), &body)?, "the pull request")?;
    Ok(plain(text(&made, "html_url")))
}

/// Sets a repository up for what was approved: it creates it if that was asked, and adds the keeper's key and, the last one, the
/// key that reads. `late` says if the host stopped waiting: then nothing new is added. If something fails, the keys that were
/// added are removed.
pub fn give(api: &impl Calls, access: &Access, write_key: &str, late: &dyn Fn() -> bool) -> Result<()> {
    let repo = &access.repo;
    let still = || if late() { Err("GitHub was too slow, and the host does not wait any more".to_owned()) } else { Ok(()) };
    if access.create {
        still()?;
        create(api, repo)?;
    }
    let made = if access.create { "the repository was created, but " } else { "" };
    let permissions = json!({ "administration": "write", "metadata": "read" });
    let key = token_for(api, repo, &permissions).map_err(|e| format!("{made}{e}"))?;
    let mut added = Vec::new();
    let done = set_up(api, &key, access, write_key, &still, &mut added);
    done.map_err(|e| {
        let stay: Vec<&str> = added
            .into_iter()
            .filter(|(id, _)| {
                // It is not known if it is there.
                let Some(id) = id else { return true };
                let gone = api.call(As::Token(&key), "DELETE", &format!("{}/keys/{id}", at(repo)), &Value::Null);
                !gone.is_ok_and(|(status, _)| matches!(status, 204 | 404))
            })
            .map(|(_, title)| title)
            .collect();
        let stay = if stay.is_empty() {
            String::new()
        } else {
            format!("; remove these keys at GitHub, if they are there: {}", stay.join(", "))
        };
        format!("{made}{e}{stay}")
    })
}

fn create(api: &impl Calls, repo: &Repo) -> Result<()> {
    let found = installation(api, &format!("/users/{}/installation", repo.owner()))?;
    let maker = token(api, &found, &json!({ "permissions": { "administration": "write" } }))?;
    let organization = found.get("account").is_some_and(|a| text(a, "type") == "Organization");
    let path = if organization { format!("/orgs/{}/repos", repo.owner()) } else { "/user/repos".into() };
    // With a first commit, so that it has a main branch and the first push is not to it.
    let body = json!({ "name": repo.name(), "private": true, "auto_init": true });
    let answer = api
        .call(As::Token(&maker), "POST", &path, &body)
        .map_err(|e| format!("it is not known if the repository was created ({e}): look at GitHub before you ask again"))?;
    if answer.0 == 422 && why(&answer.1).contains("already exists") {
        return Err("there is a repository with that name already: ask for it without --new".into());
    }
    good(answer, "the new repository").map(|_| ())
}

fn set_up<'a>(
    api: &impl Calls,
    key: &str,
    access: &'a Access,
    write_key: &str,
    still: &dyn Fn() -> Result<()>,
    added: &mut Vec<(Option<u64>, &'a str)>,
) -> Result<()> {
    let (repo, who) = (&access.repo, As::Token(key));
    let at = at(repo);
    let said = look(api, key, repo)?;
    if said.get("archived").and_then(Value::as_bool) != Some(false) {
        return Err("that repository is archived".into());
    }
    let private = said.get("private").and_then(Value::as_bool).ok_or("GitHub answered something else")?;
    if access.create && !private {
        return Err("the new repository is not private".into());
    }
    still()?;
    // A workflow that does not say what it needs can only read: one that runs the code of a branch cannot change the main one.
    let only_read = json!({ "default_workflow_permissions": "read", "can_approve_pull_request_reviews": false });
    good(api.call(who, "PUT", &format!("{at}/actions/permissions/workflow"), &only_read)?, "the limit of the workflows")?;
    if !private {
        protect(api, key, &at)?;
    }
    for (title, key, read_only) in [(WRITE_TITLE, write_key, false), (access.key_title.as_str(), access.read_key.as_str(), true)]
    {
        // GitHub keeps it without the name at the end.
        let wanted = key.split_ascii_whitespace().take(2).collect::<Vec<_>>().join(" ");
        if let Some(there) = find_key(api, who, &at, &wanted)? {
            if there.get("read_only").and_then(Value::as_bool) != Some(read_only) {
                return Err(format!("the key {title} is there already, with other permissions"));
            }
            continue;
        }
        still()?;
        let body = json!({ "title": title, "key": wanted, "read_only": read_only });
        let answer = api.call(who, "POST", &format!("{at}/keys"), &body);
        let id = match &answer {
            Ok((status, made)) => (*status < 300).then(|| made.get("id").and_then(Value::as_u64)),
            // The answer was lost: it may be there, and this may not be able to tell.
            Err(_) => match find_key(api, who, &at, &wanted) {
                Ok(there) => there.map(|k| k.get("id").and_then(Value::as_u64)),
                Err(_) => Some(None),
            },
        };
        if let Some(id) = id {
            added.push((id, title_of(title, access)));
        }
        good(answer.map_err(|e| format!("the key {title}: {e}"))?, &format!("the key {title}"))?;
    }
    still()
}

fn title_of<'a>(title: &str, access: &'a Access) -> &'a str {
    if title == WRITE_TITLE { WRITE_TITLE } else { &access.key_title }
}

fn find_key(api: &impl Calls, who: As, at: &str, wanted: &str) -> Result<Option<Value>> {
    for page in 1..=PAGES {
        let said = good(api.call(who, "GET", &format!("{at}/keys?per_page=100&page={page}"), &Value::Null)?, "the keys")?;
        let some = said.as_array().ok_or("GitHub answered something else")?;
        let found = some.iter().find(|k| text(k, "key") == wanted);
        if found.is_some() || some.len() < 100 {
            return Ok(found.cloned());
        }
    }
    Err("the repository has too many keys".into())
}

/// GitHub itself keeps the main branch of a public repository. For a private one it needs a paid plan.
fn protect(api: &impl Calls, key: &str, at: &str) -> Result<()> {
    let who = As::Token(key);
    let rules =
        good(api.call(who, "GET", &format!("{at}/rulesets?per_page=100&includes_parents=false"), &Value::Null)?, "the rules")?;
    // One that is there is written again: it may be off, or say something else than what was approved.
    let old = rules.as_array().and_then(|all| all.iter().find(|r| text(r, "name") == "nedry"));
    let old = old.map(|r| r.get("id").and_then(Value::as_u64).ok_or("GitHub answered something else")).transpose()?;
    let review = json!({ "required_approving_review_count": 0, "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false, "require_last_push_approval": false, "required_review_thread_resolution": false });
    // The owner can do it, as always. A key of the repository is not the owner.
    let rule = json!({ "name": "nedry", "target": "branch", "enforcement": "active",
        "bypass_actors": [{ "actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always" }],
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "rules": [{ "type": "deletion" }, { "type": "non_fast_forward" }, { "type": "pull_request", "parameters": review }] });
    let (method, to) = old.map_or(("POST", format!("{at}/rulesets")), |id| ("PUT", format!("{at}/rulesets/{id}")));
    good(api.call(who, method, &to, &rule)?, "the rule of the main branch").map(|_| ())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;

    /// A GitHub with one account and some repositories. `breaks` has the calls that fail: lost if the status is 0, and done first.
    #[derive(Default)]
    pub struct Fake {
        pub repos: RefCell<Vec<(String, bool)>>,
        pub keys: RefCell<Vec<(u64, Value)>>,
        pub seen: RefCell<Vec<(String, Value)>>,
        pub breaks: Vec<(&'static str, u16)>,
        pub main: Option<&'static str>,
        /// The public repository has the rule of an earlier time.
        pub ruled: bool,
    }

    impl Calls for Fake {
        fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
            let what = format!("{method} {path}");
            let of_app = path.ends_with("/installation") || path.starts_with("/app/");
            assert_eq!(matches!(who, As::App), of_app, "{what}");
            self.seen.borrow_mut().push((what.clone(), body.clone()));
            let fails = self.breaks.iter().find(|(start, _)| what.starts_with(start)).map(|(_, status)| *status);
            if let Some(status @ 1..) = fails {
                return Ok((status, json!({ "message": "no\u{1b}[2J" })));
            }
            let parts: Vec<&str> = path.split(['/', '?']).skip(1).collect();
            let repo = parts.get(1..3).map(|p| p.join("/")).unwrap_or_default();
            let known = self.repos.borrow().iter().find(|(n, _)| *n == repo).cloned();
            let answer = match (method, parts.as_slice()) {
                ("GET", ["users", "example", "installation"]) => (200, json!({ "id": 5, "account": { "type": "User" } })),
                ("GET", ["repos", _, _, "installation"]) if known.is_some() => (200, json!({ "id": 5 })),
                ("POST", ["app", "installations", "5", "access_tokens"]) => (201, json!({ "token": "t" })),
                ("POST", ["user", "repos"]) => {
                    let name = format!("example/{}", body["name"].as_str().unwrap());
                    if self.repos.borrow().iter().any(|(n, _)| *n == name) {
                        {
                            let details = json!([{ "field": "name", "message": "name already exists on this account" }]);
                            (422, json!({ "message": "Repository creation failed.", "errors": details }))
                        }
                    } else {
                        self.repos.borrow_mut().push((name, body["private"] == true));
                        (201, json!({}))
                    }
                }
                ("GET", ["repos", _, _]) => {
                    let (name, private) = known.unwrap();
                    (
                        200,
                        json!({ "full_name": name, "private": private, "archived": false, "default_branch": self.main.unwrap_or("main") }),
                    )
                }
                ("PUT", ["repos", _, _, "actions", "permissions", "workflow"]) => (204, Value::Null),
                ("GET", ["repos", _, _, "rulesets", _]) => {
                    (200, if self.ruled { json!([{ "id": 7, "name": "nedry", "enforcement": "disabled" }]) } else { json!([]) })
                }
                ("PUT", ["repos", _, _, "rulesets", "7"]) => (200, json!({})),
                ("POST", ["repos", _, _, "rulesets"]) => (201, json!({})),
                ("GET", ["repos", _, _, "keys", _]) => (200, self.keys.borrow().iter().map(|(_, k)| k.clone()).collect()),
                ("POST", ["repos", _, _, "keys"]) => {
                    let id = self.seen.borrow().len() as u64;
                    let mut made = body.clone();
                    made["id"] = id.into();
                    self.keys.borrow_mut().push((id, made.clone()));
                    (201, made)
                }
                ("DELETE", ["repos", _, _, "keys", id]) => {
                    self.keys.borrow_mut().retain(|(k, _)| k.to_string() != *id);
                    (204, Value::Null)
                }
                ("GET", ["repos", _, _, "pulls", _]) => (200, json!([])),
                ("POST", ["repos", _, _, "pulls"]) => (201, json!({ "html_url": "https://github.example/pull/1" })),
                _ => (404, json!({ "message": "Not Found" })),
            };
            if fails == Some(0) { Err("the connection was cut".into()) } else { Ok(answer) }
        }
    }

    pub fn access(create: bool) -> Access {
        serde_json::from_value(json!({ "v": 1, "id": "two", "host": "host-a", "requester": nedry_core::Requester::local(1002, "bot".into()),
            "repo": "github:example/web", "create": create, "branches": ["bot/*"], "reason": "", "key_title": "nedry/host-a/bot/read",
            "read_key": "ssh-ed25519 READ nedry/host-a/bot/read", "view": "", "replaces": "", "policy_sha256": "",
            "created_at": 1000, "expires_at": 1600 }))
        .unwrap()
    }

    fn with(private: bool) -> Fake {
        Fake { repos: RefCell::new(vec![("example/web".into(), private)]), ..Fake::default() }
    }
    fn titles(api: &Fake) -> Vec<(String, bool)> {
        let keys = api.keys.borrow();
        keys.iter().map(|(_, k)| (k["title"].as_str().unwrap().to_owned(), k["read_only"] == true)).collect()
    }
    const WRITE: &str = "ssh-ed25519 WRITE nedry/keeper/write";

    #[test]
    fn access_adds_two_keys_and_only_one_can_write() {
        for private in [true, false] {
            let api = with(private);
            give(&api, &access(false), WRITE, &|| false).unwrap();
            let all = [("nedry/keeper/write".to_owned(), false), ("nedry/host-a/bot/read".to_owned(), true)];
            assert_eq!(titles(&api), all);
            // Only a public one can have its main branch kept by GitHub.
            let rules = api.seen.borrow().iter().filter(|(w, _)| w.starts_with("POST /repos/example/web/rulesets")).count();
            assert_eq!(rules, usize::from(!private));
            // A token is for that repository, and cannot write code.
            for (_, body) in api.seen.borrow().iter().filter(|(w, _)| w.ends_with("access_tokens")) {
                assert_eq!(body["repositories"], json!(["web"]));
                assert!(body["permissions"].get("contents").is_none());
            }
            // Asking again changes nothing.
            give(&api, &access(false), WRITE, &|| false).unwrap();
            assert_eq!(titles(&api), all);
        }
    }

    #[test]
    fn a_new_repository_is_private_and_never_one_that_was_there() {
        let api = Fake::default();
        give(&api, &access(true), WRITE, &|| false).unwrap();
        assert_eq!((api.repos.borrow()[0].1, titles(&api).len()), (true, 2));
        let old = with(true);
        assert!(give(&old, &access(true), WRITE, &|| false).unwrap_err().contains("without --new"));
        assert!(titles(&old).is_empty());
        let other = Fake { breaks: vec![("POST /user/repos", 422)], ..Fake::default() };
        let said = give(&other, &access(true), WRITE, &|| false).unwrap_err();
        assert!(said.contains("GitHub answered 422") && !said.contains("--new"), "{said}");
        let full = good((403, json!({ "message": "Rate Limit Exceeded", "wait": 61 })), "the new repository").unwrap_err();
        assert_eq!(full, "the new repository: GitHub answered 403 Rate Limit Exceeded. Ask again in 2 minutes");
        let lost = Fake { breaks: vec![("POST /user/repos", 0)], ..Fake::default() };
        assert!(give(&lost, &access(true), WRITE, &|| false).unwrap_err().contains("not known"));
    }

    #[test]
    fn a_rule_that_was_there_says_what_was_approved() {
        let api = Fake { ruled: true, ..with(false) };
        give(&api, &access(false), WRITE, &|| false).unwrap();
        let seen = api.seen.borrow();
        let wrote: Vec<_> = seen.iter().filter(|(w, _)| !w.starts_with("GET") && w.contains("/rulesets")).collect();
        assert_eq!((wrote.len(), wrote[0].0.as_str()), (1, "PUT /repos/example/web/rulesets/7"));
        assert_eq!((&wrote[0].1["enforcement"], &wrote[0].1["rules"][2]["type"]), (&json!("active"), &json!("pull_request")));
    }

    #[test]
    fn what_fails_in_the_middle_leaves_no_key() {
        for (call, status) in
            [("PUT /repos", 403), ("POST /repos/example/web/keys", 0), ("POST /repos/example/web/rulesets", 500)]
        {
            let api = Fake { breaks: vec![(call, status)], ..with(false) };
            let said = give(&api, &access(false), WRITE, &|| false).unwrap_err();
            assert!(!said.contains('\u{1b}') && titles(&api).is_empty(), "{call}: {said}");
        }
        // The host stopped waiting after both keys were there.
        let (api, asked) = (with(true), std::cell::Cell::new(0));
        let late = || {
            asked.set(asked.get() + 1);
            asked.get() > 3
        };
        assert!(give(&api, &access(false), WRITE, &late).unwrap_err().contains("too slow"));
        assert!(titles(&api).is_empty());
        // And what could not be removed is said.
        let stuck = Fake { breaks: vec![("DELETE", 500)], ..with(true) };
        asked.set(0);
        let said = give(&stuck, &access(false), WRITE, &late).unwrap_err();
        let both = "remove these keys at GitHub, if they are there: nedry/keeper/write, nedry/host-a/bot/read";
        assert!(said.contains(both), "{said}");
    }

    #[test]
    fn a_key_that_may_be_there_is_said() {
        // GitHub adds the key, its answer is lost, and it does not answer any more.
        struct Gone(Fake, std::cell::Cell<bool>);
        impl Calls for Gone {
            fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
                if self.1.get() {
                    return Err("GitHub did not answer".into());
                }
                let said = self.0.call(who, method, path, body);
                if method == "POST" && path.ends_with("/keys") {
                    self.1.set(true);
                    return Err("GitHub did not answer".into());
                }
                said
            }
        }
        let api = Gone(with(true), std::cell::Cell::new(false));
        let said = give(&api, &access(false), WRITE, &|| false).unwrap_err();
        assert!(said.contains("if they are there: nedry/keeper/write"), "{said}");
        assert_eq!(titles(&api.0), [("nedry/keeper/write".to_owned(), false)]);
    }

    #[test]
    fn a_repository_that_moved_is_another_one() {
        let api = with(true);
        api.repos.borrow_mut()[0].0 = "example/web".into();
        assert_eq!(main_branch(&api, &"github:example/web".parse().unwrap()).unwrap(), "main");
        assert!(main_branch(&api, &"github:example/other".parse().unwrap()).unwrap_err().contains("no access"));
        struct Moved(Fake);
        impl Calls for Moved {
            fn call(&self, who: As, method: &str, path: &str, body: &Value) -> Result<(u16, Value)> {
                let (status, mut said) = self.0.call(who, method, path, body)?;
                if said.get("full_name").is_some() {
                    said["full_name"] = "example/new-name".into();
                }
                Ok((status, said))
            }
        }
        assert!(main_branch(&Moved(api), &"github:example/web".parse().unwrap()).unwrap_err().contains("another name"));
    }
}
