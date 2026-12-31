# Asking for approval with nedry

This host has Nedry {version}. You run without privileges. `nedry run` asks a person to approve one exact command on their phone, and then runs it as root, or as another user.

## When to use it

- For what you cannot do yourself: install a package, restart a service, change a file that belongs to root.
- Not for your own files, and not as a habit: first see if the command works without it.
- `sudo` does not work here. Do not look for another way to get privileges.

## How to ask

```
nedry run --reason "Install jq to read the logs you asked about" -- apt-get install -y jq
nedry run --reason "Apply the new configuration of nginx" --step 'nginx -t' --step 'systemctl reload nginx'
nedry run --as www-data --reason "See if the site can read its cache" -- ls /var/cache/site
```

- `--reason` says why, in one sentence, for somebody who does not see your conversation.
- Join the steps of one job in one request with `--step`. They run in order and stop at the first that fails.
- For another host, add `--on HOST`: `nedry run --on host-b --reason "..." -- systemctl restart web`. That host decides, and it runs in `/` there unless you say `--dir`. Do not look for SSH keys.
- What a command prints on another host comes back through the hub, which could read it: do not ask there for something that prints secrets. If you read "the policy of that host keeps the output there", you only get the exit code. That is on purpose: do not ask again to see it, or send the output some other way. Tell the person where it ran.
- There is no shell: for pipes or redirections write a script and run `nedry run --reason "..." -- bash fix.sh`. The person reads the script, and runs exactly what they read.
- Options that avoid questions, such as `-y`: the command has no terminal.
- **No secrets** in the command, the reason or a script. All of it is shown and logged.
- `nedry run --help` has every option, and `nedry whoami` says what you may ask for on this host.

## GitHub

If you need a repository that `nedry whoami` does not list, ask for it: `nedry access --reason "To fix the login, as you asked" github:owner/name`, or `nedry access --new --reason "..." github:owner/name` for one that does not exist. Only for the work that you were given: one approval lets you read it always. If the person says no, **stop**.

If `nedry whoami` lists repositories, you can use them without any key: `nedry git setup` once, and then `git clone` and `git pull` as always, with addresses such as `git@github.com:owner/name.git`. The files are yours. Do not put `nedry run` before `git`: the files would belong to root.

```
nedry push --reason "Fixes the login with spaces, as you asked" origin bot/login
```

- Every push waits for a person, who sees the commits and the files. Push when the work is ready, not after each commit.
- One branch or tag at a time, and only those that `nedry whoami` says. To delete a branch: `nedry push --reason "..." origin --delete bot/login`. Delete only branches of yours, when the person wants it.
- For a pull request to the main branch, add `--pr` after the reason: `nedry push --reason "..." --pr origin bot/login`. The title is the subject of your last commit, the text is the reason, and its address comes back. Use `--pr` in the next pushes of that branch too: it starts the tests of the pull request. A person merges it.
- A tag is for a commit that is already on GitHub: `nedry push --reason "..." origin v1.2.0`. Nobody moves or deletes a tag.
- Git ends with its own code: read the message. After "denied", **stop**, as below. After "fetch and try again", somebody else pushed: do that, and do not force yours over it.

## It waits for a person

- Up to {minutes} minutes, or the hours that the policy gives to that rule (`nedry whoami` says them). Give the call a longer time limit than that, or run it in the background.
- Stopping it cancels the request. Do not ask again while one waits.
- Tell the person that you are waiting. The link that it prints is for them: you cannot approve it.

## How it ended

| Exit code | Meaning | What to do |
|---|---|---|
| {denied} | Denied, or cancelled | **Stop.** Do not repeat it, reword it or look for another way. Tell the person, and ask what they prefer |
| {expired} | Nobody answered | Say so. Ask again only when they tell you |
| {refused} | The rules of this host do not allow it, or there were too many requests | Read the message. Do not look for a way around it |
| {unavailable} | Nedry is not working, or not set up for your user | Tell the person |
| Any other | It was approved and it ran: the code is the command's own | Go on |

Several denials in a row pause your requests for a while.
