// The look of a request, the same in the list and on its page: its state on top, what kind it is, and one place for each
// question: who, where, what and why.
import { T } from './texts.js';
import { TONE, el, icon, safe } from './ui.js';

/** Shows a name such as user@host. It may break before the @, and nowhere else if it fits. */
const address = (user, host) => [...safe(user), el('wbr'), '@', ...safe(host)];
/** A requester of another host already says from where: `bot@web`. One of this host does not. */
export const asker = (requester, host) => { const at = requester.lastIndexOf('@'); return at < 0 ? address(requester, host) : address(requester.slice(0, at), requester.slice(at + 1)); };
export const target = (user, host) => address(user, host);
const TAGS = 'refs/tags/';
export const isTag = (branch) => branch.startsWith(TAGS);
/** What a push does, in words. */
export const pushes = ([, branch, gone]) => (gone ? T.deletes : isTag(branch) ? T.newTag : T.pushTo);
/** The repository, without the name of the site, and the branch or the tag. */
export const repository = (repo, branch) => [...safe(repo.replace(/^github:/, '')), el('wbr'), ' ', el('span', { class: 'branch' }, icon(isTag(branch) ? 'tag' : 'branch'), ...safe(isTag(branch) ? branch.slice(TAGS.length) : branch))];

/** What is done with a pull request, in words. */
export const pullDoes = (what) => T.pullActs[what] ?? what;
export const pullName = ([repo, number]) => [...safe(repo.replace(/^github:/, '')), el('wbr'), ` #${number}`];

const UPDATE = /^\/usr\/local\/sbin\/nedry-(hub-)?update$/, VERSION = /^(\d+\.\d+\.\d+)(@sha256:[0-9a-f]{64})?$/;
/** Only the updater itself, with one version and nothing else, is called an update. The whole command is shown as well. */
export function update(argv, more) {
  const [, hub] = UPDATE.exec(argv[0] ?? '') ?? [undefined, null], [, to] = VERSION.exec(argv[1] ?? '') ?? [];
  return hub !== null && to && argv.length === 2 && !more ? { hub: Boolean(hub), to } : undefined;
}

const ICONS = { run: 'term', git: 'branch', update: 'up', policy: 'shield', host: 'server', passkey: 'key', access: 'key', pull: 'speech' };
export const kindOf = ({ policy, push, access, pull, command: argv, more_steps: more }) => (access ? 'access' : policy ? 'policy' : push ? 'git' : pull ? 'pull' : update(argv, more) ? 'update' : 'run');
export function heading(item) {
  const what = kindOf(item);
  return what === 'update' ? (update(item.command, item.more_steps).hub ? T.updateHub : T.updateHost) : what === 'access' ? T.giveAccess : what === 'policy' ? T.changePolicy : what === 'git' ? pushes(item.push) : what === 'pull' ? pullDoes(item.pull[2]) : T.runs(item.more_steps + 1);
}
export const tile = (kind) => el('span', { class: 'tile' }, icon(ICONS[kind]));
export const tag = (kind) => el('p', { class: 'tag' }, tile(kind), T.kinds[kind]);

const LAMPS = { wait: 'clock', yes: 'tick', no: 'cross', broke: 'bang', late: 'clock', off: 'cross' };
export const mark = (phase) => icon(LAMPS[TONE[phase]] ?? 'cross');
/** The colour is the state. `expires` makes it count down. */
export function lamp(phase, expires = '', text = T.short[phase]) {
  return el('div', { class: `lamp ${TONE[phase] ?? 'off'}` }, mark(phase), el('span', { class: 'state' }, text), el('span', { class: 'clock', 'data-expires': phase === 'pending' ? expires : '' }));
}
const timeLeft = (left) => (left >= 3600 ? `${Math.floor(left / 3600)} h ${Math.floor((left % 3600) / 60)} min` : `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`);
/** Only for display: the host decides with its own clock. */
export function clocks() {
  for (const clock of document.querySelectorAll('.clock[data-expires]')) {
    const left = Number(clock.dataset.expires) - Math.floor(Date.now() / 1000);
    clock.textContent = !clock.dataset.expires ? '' : left > 0 ? timeLeft(left) : T.expiredNow;
  }
}

/** `name` is an icon and the question that this place answers. Without it the content speaks for itself. */
export const cell = (name, extra, ...children) => el('section', { class: `cell ${extra}` }, ...(name ? [el('h2', {}, icon(name[0]), name[1])] : []), ...children);
export const panel = (kind, title, ...cells) => el('div', { class: `panel k-${kind}` }, el('div', { class: 'kind' }, tile(kind), el('h2', {}, title)), ...cells);
export const whoCell = (requester, host, ...note) => cell(['person', T.who], 'who', el('p', { class: 'name' }, ...asker(requester, host)), ...note);
export const whereCell = (nodes, extra = '') => cell(['server', T.where], `target ${extra}`, el('p', { class: 'name' }, ...nodes));
export const pushCell = ([repo, branch], ...note) => cell(['branch', T.where], 'wide target', el('p', { class: 'name' }, ...repository(repo, branch)), ...note);
export const accessCell = (repo) => cell(['branch', T.where], 'wide target', el('p', { class: 'name' }, ...safe(repo.replace(/^github:/, ''))));
export const pullCell = (pull, ...note) => cell(['branch', T.where], 'wide target', el('p', { class: 'name' }, ...pullName(pull)), ...note);
export const whyCell = (...children) => cell(['speech', T.why], 'wide why', ...children);
/** From which version to which one. `from` is what the hub knew when it was asked. */
export const versions = (from, to) => el('p', { class: 'versions' }, ...(from && from !== to ? [el('span', {}, ...safe(from)), icon('next')] : []), el('b', {}, to));
export const fold = (name, note, open, ...children) => {
  const node = el('details', { class: 'fold' }, el('summary', {}, icon('page'), el('span', {}, ...[name].flat()), el('span', { class: 'note' }, ...[note].flat())), ...children);
  node.open = open;
  return node;
};
