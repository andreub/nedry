# Changelog

What changes for whoever uses Nedry. The newest version is first. Update the hub first, and then the hosts.

## 0.8.0 (not published yet)

### New

- **Agents read pull requests without asking**: `nedry pr list`, `view` (with comments and reviews), `checks` and `log`. Only in the repositories that they can read already, and with a token that can only read.
- **Agents write on pull requests, each time with your approval**: `nedry pr comment`, `review`, `edit`, `close` and `reopen`. The phone shows the pull request as GitHub has it, and the whole text. Nedry never approves or merges one.
- **The title of a pull request can be chosen**: `nedry push --pr --title "feat: …"`. The phone shows it before you approve, also when it comes from the last commit. It needs the hub and the keeper of this version.
- **The name of the GitHub App says where a push comes from**: Nedry proposes `nedry-HOST-agents`, and says before you create it that GitHub shows that name as the author.

### Fixed

- If you change the name of the App at GitHub, the button to choose its repositories goes on working.

### When you update

- Update the hub and the keeper first, and then the hosts.
- Whoever has a `git-push` rule for a repository can also ask to write on its pull requests. The same people approve it, one by one, so the policies stay as they are.
- To read checks and logs, a GitHub App that you made before needs three more permissions, only to read: *Checks*, *Commit statuses* and *Actions*. You give them in its settings at GitHub, and accept them where it is installed. Without them the rest works, and `nedry pr` says what is missing.

## 0.7.0 (2027-01-01)

### New

Git and GitHub for agents that have no credential that writes. It is an **optional module, off until you turn it on**: [README](README.md#git-and-github-optional).

- **Clone and pull without asking**, only the repositories in the policy. Each requester has its own key for each one, and that key can only read.
- **`git push` with your approval**: the phone shows the repository, the branch, the commits and the files, as the host saw them. A push that does not only add commits, or that changes the workflows of GitHub, is red and has to be held. Never to `main`.
- **Open the pull request too**, with `nedry push --pr`. Merging it is still yours.
- **Ask for a repository** with `nedry access`: one approval makes the keys and the rules.
- **Delete a branch, or make a tag**, in the same way. Nobody moves or deletes a tag.
- **The keeper**, the only part that can write to GitHub. It needs the signature of the host and the one of your passkey. You choose where it runs, inside the hub or in a container of its own, and `examples/hub/github-setup` says the risk of each.

To explore it, with a pretend GitHub: `demo/demo.sh tour 0.7`.

### When you update

- Update the hub first: an older one does not know the page of a push.
- To run the keeper in its own container, install the new `nedry-hub-update` first: the one of 0.6.0 would leave the keeper in the old version.
- Access to a repository changes two of its settings: workflows that do not say their `permissions` can only read, and the main branch of a public one only takes pull requests.
- Agents that use the skill need the new one: `nedry skill setup`, as their user.
- A policy with `can: git-push` is not valid for an older host, which then refuses everything: update the host before you write it.

## 0.6.0 (2026-12-31)

### New

- **Nedry asks on the phone for its own updates.** One host looks once a day for a new version and asks for the hub, then for each host. A newer version takes the place of the one that waits, and one that you deny is not asked for again. It is off until you turn it on ([README](README.md#install-on-a-host)).
- **A rule can allow updates and nothing else**: `can: updates`.
- **A rule can wait longer than 5 minutes** for an answer: `wait_hours`, up to 24.
- **A notification when the policy of a host is not the one of your repository**, with `policy_folder` in `nedryd.yaml`. It opens the page of that host, which shows the lines that are different.
- `nedry status --hosts` says the version of the hub and of every host, for root and for whoever may ask for updates.
- The images also have the tag `latest`, for new installations. An update still asks for an exact version.

### Better

- The phone and Telegram say how long a request really waits.
- The notification of a request is kept for a phone that is off for as long as the request waits.
- The updater of the hub goes back to the exact image that was running, also if it was installed with `latest`.

### When you update

- **Update the hub first.** With an older hub, a request still waits 5 minutes, and nobody hears about the policy. An older hub cannot show a proposal with `can: updates` or `wait_hours` in words: it shows it as data.
- Before you write `can: updates` or `wait_hours` in the policy of a host, that host needs 0.6.0: an older one refuses the whole file, and with it everything. The same for `policy_folder` in `nedryd.yaml`: with it, an older `nedryd` does not start.

## 0.5.1 (2026-12-31)

### Better

- **News that the browser loses are told again**: if the notification of a new host or passkey is missing right after it was shown, the next push tells it once more. One that is lost later is not repeated.
- **An iPhone removes the notification of what was answered.** It ignores that during the first 30 seconds of a notification, so Nedry asks again later. On another iPhone, "Already handled" takes its place until Nedry is opened.
- **A Mac with Safari gets no push any more when a request is answered**: Safari cannot remove the old notification there, so "Already handled" was one more. The old one has to be closed by hand. "Already handled" can still come if the answer is faster than the notification.
- **After an update of the hub, an open list loads itself again**, so a phone does not go on with the old page.
- **The settings say which version the hub has.**
- **"There is more below" never skips a part**, not even in a very low window: it goes on by less than what is in view.

### When you update

- Works together with 0.5.0, in both directions.
- The notifications of an iPhone or a Mac change the next time that the list of requests is opened there: the page of one request is not enough. This one time, load the list again by hand: the one of 0.5.0 does not do it alone.

## 0.5.0 (2026-12-30)

### New

- **New pages for the phone**, on their whole width. Who asks, where it runs, why and what are seen at once, with names such as `bot@web`. The details are below, short, and the code of the request is at the end.
- **Each kind of request has its icon and colour**: run a command, update Nedry (from which version to which one), change the policy. Only the updater itself is called an update.
- **The buttons are always in view**, and they say so when there is a warning further down that has not been on the screen.
- **The history stays after the hub restarts or is updated**: the last 200 requests, up to 32 MiB. It can be filtered, and each row opens its whole request. The hub keeps them in `data/requests`, with everything they had, also the reason, the variables and the attached files: only the user of the hub can read that folder, and a backup of `data` includes it.

### Better

- **Less red**: the folder of the requester is a warning only when the command reads it, as with `make`, `docker compose`, `npm` or `git`. If not, it is in the details. A file of the requester that the command names is still a warning.

To explore it: `demo/demo.sh tour 0.5`.

### When you update

- Works together with 0.4.1, in both directions. A host with 0.4 still shows the old warning about its folder until it is updated.
- The requests that the hub had before the update are not in the new history: older versions only had them in memory.

## 0.4.1 (2026-12-30)

- **An update of a host never loses its own answer** when another host asked for it and the hub is slow: it waits until the hub has it, for up to a minute. `sudo nedry status` says how many are left.
- **A new policy that gives more permissions has to be held to approve it**, like a command as root, or as each device chose in the settings. One that only takes permissions away still needs one tap.

## 0.4.0 (2026-12-30)

### New

- **Ask on one host for another**: `nedry run --on HOST`. Nobody needs SSH keys between them. The other host decides with its own policy, in a rule with `from`, and the exit code comes back, with the output: up to about 1 MiB, through the hub, which could read it. `return_output: false` in the rule keeps the output on its host. It goes on if the hub starts again in the middle.
- **Update the hub from the phone**: `nedry-hub-update`, a script for its machine. If the new version does not work, the one before comes back by itself, with its data. The README says how to install it.
- **Update a host from the phone**: `nedry-update`, which `nedry install` puts on each host. It goes back by itself too.
- **One file for the policy**: the requesters (which Unix user is behind each name) can be a `requesters:` section of `policy.yaml`, so `requesters.yaml` is not needed. `nedry policy set` accepts either form, and a host with both the section and the file refuses everything until one of them goes.

### Better

- **A notification goes away when the request does not wait any more**: answered on another device, cancelled or expired. The iPhone does not allow a push that shows nothing, so for a moment it may say "Already handled", without a sound.

To explore it: `demo/demo.sh tour 0.4`.

### When you update

- `nedry-update` comes with 0.4.0, so the update to 0.4.0 itself is still by hand.
- `--on` needs 0.4.0 on the hub and on both hosts. The rest works with 0.2.0 or newer.
- A policy with `from` is not valid for an older host, which then refuses everything: update the host before you write it.
- Nothing has to be done for the two files: a host with `policy.yaml` and `requesters.yaml` keeps working, and `install` does not touch them. To change to one file, put the requesters in a `requesters:` section of `policy.yaml`, and remove `requesters.yaml`: `sudo nedry policy set DIR` does both at once, and shows that nobody gains or loses anything. An older `nedryd` does not understand the section, so update the host before you write it.
- After updating the hub, open Nedry once on each device with notifications. Until then, they may say "There is something new" instead of which host asks.

## 0.3.1 (2026-12-29)

### New

- [`llms.txt`](https://andreub.github.io/nedry/llms.txt) on the project page: give that address to your assistant, and it finds how to set up a hub and a host, and which steps are only for you.
- **Public images**, so you do not have to build anything: `ghcr.io/andreub/nedry-hub` and `ghcr.io/andreub/nedry-host`, for amd64 and arm64. GitHub signs that this repository made them, and they carry the licences of the libraries inside. The host image has the example policy too, in `/my-host`.
- The project page has a demonstration of changing the policy from the phone. In the one of approving, you hold the button for what runs as root, as in the real page.

### Better

- The button that you hold to approve does not move or get smaller under the finger. With large letters, or right after a tap that was too short, holding it could do nothing.
- A hub that accepts a connection and never answers cannot hold a change of the policy for more than a few seconds.

### When you update

- It works with 0.2.0 and 0.3.0, hub or host. If yours is running well, there is no hurry.

## 0.3.0 (2026-12-29)

To explore it: `demo/demo.sh tour 0.3`.

### New

- **Change the policy from the phone.** You edit it on the page of the hub, the host works out what each requester would gain and lose, and you sign it. The hub cannot change it alone. It is off until you turn it on, on each host.
- **Each host shows its own page of a request**, to compare it with the one of the hub.
- **Stop everything at once** with `nedry lock`, or only one requester.
- **`nedry status` and `nedry whoami`**: if Nedry works here, what is waiting, and what this user may ask for.
- `nedry policy show`, `check` and `set`, to do the same by hand, and `nedry version`.

### Better

- The hub and the hosts know if their versions work together, and say what to update. The settings show the version of each host.
- The messages are for any phone: they no longer send Android users to the iCloud Keychain. An Android phone that has nowhere to save the passkey is told what to check.
- `nedry --help` has groups, and every command has its own `--help`.
- **Approving a dangerous command takes more than a tap**: the ones that run as root or have a serious warning. You press and hold the button for a second. In the settings of each device you can change it to pressing twice, or once as before.
- Deny and Approve have the same size, the reason is next to the command, and the warning about files that can still change says which ones.
- `demo/demo.sh down` says that the Tailscale node has to be deleted by hand.
- A finished request shows its exit code.
- How to run a hub, and the files of a host ready to copy, in `examples`.
- Clearer messages: for a user who may not ask, and for a hub that does not answer while a host is being installed. A notifier that is off is said once in the log, and not for every request.

### When you update

- The name of a requester can have 32 letters at most.
- A hub with 0.3.0 works with hosts with 0.2.0, and the other way round.

## 0.2.0 (2026-12-29)

### New

- **One passkey for every host.** You create it once, on the page of the hub. A new one goes to all your hosts with one signature of the old one.
- **Add a host from the phone**, with the QR code that `nedry install` shows. You can remove hosts and passkeys there too, with a signature.
- **History** of what was approved, denied, failed or expired, with colours, and of the hosts and passkeys that were added.
- Push notifications when somebody wants to add a host or a passkey.
- **`nedry skill`** teaches Claude Code and other agents how to ask.
- Several requests can wait at the same time.

### Better

- Ctrl+C in the terminal cancels the request, also on the phone.

## 0.1.0 (2026-12-28)

The first version: the hub, the hosts, the approval page in English and Spanish with a passkey and two signatures (one of them post-quantum), push notifications, Telegram and webhooks, and `nedry install`, `verify` and `uninstall`.
