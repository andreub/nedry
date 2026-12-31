// The page that gives access to repositories. It is on an address of its own, and never talks to a hub nor to a host: what it
// needs comes in the part of the address after `#`, that no server sees, and goes back to the hub in the same way.
import { T, spanish } from '../src/texts.js';
import { NoPrf, b64, challenge, createPasskey, hex, hmac, join, sha256, sign, unb64 } from '../src/sign.js';
import { cell, clocks, lamp, panel, whoCell, whyCell } from '../src/panel.js';
import { card, el, icon, oddSeen, safe, section, small, title } from '../src/ui.js';
import { settingsOf } from './gate.js';
import { Stop, appFrom, give, installPage, manifest, stateFor } from './github.js';
import { verified } from './sealed.js';
import { A } from './texts.js';
import { Vault, vaultKey } from './vault.js';

const app = document.getElementById('app'), text = new TextEncoder(), HERE = location.origin + location.pathname.replace(/\/$/, '');
document.documentElement.lang = spanish ? 'es' : 'en';
const pack = (o) => b64(text.encode(JSON.stringify(o))), unpack = (s) => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(unb64(s)));
/** Only the start of an https address: it is where this page sends the person back. */
function hubOf(address) { const url = new URL(address); if (url.protocol !== 'https:' || url.origin !== address) throw new Error('hub'); return address; }
const back = (hub, ...parts) => location.replace(`${hubOf(hub)}/back#${parts.join('.')}`);

// What this visit is about. It has to stay while the person goes to the hub or to GitHub, and only in this tab.
const task = { get: () => { try { return JSON.parse(sessionStorage.getItem('task')); } catch { return null; } }, set: (t) => sessionStorage.setItem('task', JSON.stringify(t)), end: () => sessionStorage.removeItem('task') };

function show(heading, ...nodes) {
  const h = title('');
  h.append(...[heading].flat());
  document.title = 'Nedry';
  app.replaceChildren(el('nav', { class: 'bar' }, h), ...nodes);
}
/** One button that uses the passkey, and what it says. */
function action(label, work) {
  const button = el('button', { class: 'go', type: 'button' }, label), status = el('p', { class: 'status', role: 'status' });
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  button.onclick = async () => { button.disabled = true; say(A.signing); try { await work(say); } catch (e) { button.disabled = false; say(explain(e), 'bad'); } };
  return { button, say, nodes: [el('div', { class: 'actions' }, button), status] };
}
function explain(e) {
  if (e instanceof Stop) return A.stops[e.code](e.detail);
  if (e instanceof NoPrf) return A.noPrf;
  if (e.name === 'NotAllowedError' || e.name === 'AbortError') return A.cancelled;
  return e.name === 'OperationError' || e.message === 'not of this passkey' ? A.wrongKey : A.failed;
}

/** Signs, and with the same touch opens the vault, or makes one. */
async function touch(context, bytes, ids, sealed) {
  let vault;
  const signed = await sign(context, bytes, ids, async (prf, id) => { const key = await vaultKey(prf); vault = sealed ? await Vault.open(sealed, id, key) : await Vault.create(id, key); });
  return { ...signed, vault };
}
const open = async (sealed) => (await touch('nedry/v1/unlock', crypto.getRandomValues(new Uint8Array(32)), Vault.ids(sealed), sealed)).vault;

// The link of a terminal: this page learns the host, and the host the passkey of this page.
function addPage({ secret, tells, vault: sealed }) {
  const place = `${tells.hub} ${tells.host}`, about = section([], card('', el('p', {}, A.addWhat), small(`${A.hub} `, ...safe(tells.hub))), card('claim', el('p', {}, A.addOnlyIf)));
  const name = [`${A.addTitle} `, ...safe(tells.host)];
  let sure = false;
  const join_ = async (ids, fresh) => {
    const key = unb64(secret), id = b64(await sha256(join(text.encode('nedry/v1/pair-id'), new Uint8Array(1), key)));
    const { assertion, mldsa65Public, vault } = await touch('nedry/v1/pair', text.encode([location.hostname, tells.host, tells.host_key, tells.approver, id].join('\n')), ids, sealed);
    const inside = vault.inside, had = inside.hosts[place];
    if (had && had.host_key !== tells.host_key && !sure) { vault.close(); show(name, about, card('bad', el('p', {}, A.changed)), ...action(A.changedSure, () => { sure = true; return join_(ids, fresh); }).nodes); return; }
    inside.passkeys = { ...inside.passkeys, ...(fresh ? { [fresh.id]: fresh.es256 } : {}) };
    inside.hosts[place] = { hub: tells.hub, approver: tells.approver, keys: tells.keys, host_key: tells.host_key };
    const passkey = { es256: inside.passkeys[assertion.credential_id], mldsa65: b64(mldsa65Public), assertion };
    const mac = b64(await hmac(key, text.encode([assertion.credential_id, passkey.es256, passkey.mldsa65].join('\n'))));
    const out = await vault.seal(), has = inside.app ? '1' : '0';
    vault.close(); task.end();
    back(tells.hub, 'add', id, pack({ passkey, mac }), out, has, b64(text.encode(HERE)));
  };
  if (sealed) { show(name, about, ...action(A.use, () => join_(Vault.ids(sealed))).nodes); return; }
  // Its public key comes only once, so this tab keeps it until the passkey is used.
  const second = (fresh) => show(name, about, el('p', {}, A.oneMore), ...action(A.check, () => join_([fresh.id], fresh)).nodes);
  const left = task.get()?.fresh;
  if (left) { second(left); return; }
  show(name, about, ...action(A.create, async () => {
    const made = await createPasskey('Nedry GitHub', []), fresh = { id: made.id, es256: b64(made.es256) };
    task.set({ ...task.get(), fresh });
    second(fresh);
  }).nodes);
}

// The App of the owner. GitHub makes it from what this form says, and gives its key only to this page.
async function appPage(now) {
  const state = b64(crypto.getRandomValues(new Uint8Array(32)));
  task.set({ ...now, kind: 'app', state });
  const form = el('form', { method: 'post', action: `https://github.com/settings/apps/new?state=${await stateFor(state)}` },
    el('input', { type: 'hidden', name: 'manifest', value: JSON.stringify(manifest(`${HERE}/`, `nedry-${hex(crypto.getRandomValues(new Uint8Array(4)))}`)) }), el('div', { class: 'actions' }, el('button', { class: 'go', type: 'submit' }, A.appGo)));
  show(A.appTitle, section([], card('', el('p', {}, A.appWhat), small(A.appKey))), form);
}
async function savePage(code, state) {
  const now = task.get();
  if (!now?.state || state !== await stateFor(now.state)) { show(A.appTitle, section([], el('p', {}, A.otherVisit))); return; }
  let made;
  show(A.saveTitle, section([], card('', el('p', {}, A.saveWhat))), ...action(A.save, async () => {
    // First the passkey: the code is good only once.
    const vault = await open(now.vault);
    made ??= await appFrom(code);
    vault.inside.app = made;
    const out = await vault.seal(), { slug } = made;
    vault.close(); task.end();
    back(now.hub, 'app', out, slug, b64(text.encode(HERE)));
  }).nodes);
}

// A request. Until the passkey is used, nobody has checked that the host wrote it.
async function givePage({ id, hub, sealed, vault: kept, credentials }) {
  const bytes = unb64(sealed.access), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge('nedry/v1/access', bytes)).slice(0, 8), ids = Vault.ids(kept).filter((k) => credentials.includes(k));
  const rules = settingsOf(r.gate)?.rules ?? [], all = [...new Set(rules.flatMap((x) => [...(x.branches ?? []), ...(x.tags ?? [])]))].map(String), others = all.filter((b) => !r.branches.includes(b));
  const list = (names) => names.flatMap((n, i) => [...(i ? [', '] : []), el('b', {}, ...safe(n))]);
  const reason = r.reason ? safe(r.reason, '\n') : [A.noReason];
  const top = lamp('pending', r.expires_at);
  const body = panel('access', r.create ? A.giveNew : A.give, whoCell(r.requester.name, r.host), cell(['branch', A.repo], 'wide target', el('p', { class: 'name' }, ...safe(r.repo.replace(/^github:/, ''))), ...(r.create ? [small(A.newPrivate)] : [])),
    whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...reason)),
    cell(['key', A.will], 'wide what', el('ul', {}, el('li', {}, A.reads), el('li', {}, ...(r.branches.length ? [`${A.writes} `, ...list(r.branches), '. ', A.writesNote] : [A.none])), ...(others.length ? [el('li', {}, `${A.also} `, ...list(others))] : []), el('li', {}, A.sets), el('li', {}, A.setsAll))),
    ...(oddSeen ? [cell(null, 'wide bad warn', el('ul', {}, el('li', {}, icon('warn'), el('div', {}, A.odd))))] : []));

  let opened, repo = {}, sure = false;
  const status = el('p', { class: 'status', role: 'status' }), more = el('div'), approve = el('button', { class: 'go', type: 'button' }, A.approve), deny = el('button', { class: 'no', type: 'button' }, A.deny);
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  deny.onclick = () => { opened?.vault.close(); back(hub, 'deny', id); };
  approve.onclick = async () => {
    approve.disabled = deny.disabled = true; more.replaceChildren(); say(A.signing);
    try {
      opened ??= await touch('nedry/v1/access', bytes, ids, kept);
      const { inside } = opened.vault, host = inside.hosts[`${hub} ${r.host}`];
      if (!host) throw new Stop('stranger');
      if (!await verified(sealed, host) || r.id !== id) throw new Stop('forged');
      if (!/^github:[\w-]+\/[\w.-]+$/.test(r.repo) || !/^ssh-ed25519 [\w+/=]+( [\w./@-]+)?$/.test(r.read_key)) throw new Stop('forged');
      if (!inside.app) throw new Stop('noapp');
      // The host does not wait for this any more, and would not keep its key: nothing is made for nobody.
      if (Date.now() / 1000 >= r.expires_at && !repo.adding) throw new Stop('late');
      const peers = Object.values(inside.hosts).filter((h) => h.hub === host.hub).flatMap((h) => h.keys);
      await give(inside.app, host, r, { sure, peers, already: repo.made, lost: repo.lost, adding: repo.adding, attempt: () => { repo.adding = true; }, until: r.expires_at - 5, made: () => { repo.made = true; }, say: (step) => say(A.steps[step]) });
      const { assertion } = opened;
      opened.vault.close();
      back(host.hub, 'gave', id, pack(assertion));
    } catch (e) {
      const stop = e instanceof Stop ? e.code : e.message === 'rules' ? 'rules' : null;
      say(stop === 'rules' ? A.stops.rules() : explain(e), 'bad');
      deny.disabled = false;
      if (['stranger', 'forged', 'rules', 'key', 'othergate', 'late', 'full'].includes(stop)) return;
      approve.disabled = false;
      repo.lost ||= stop === 'lost';
      // The next press is the yes to that repository.
      repo.made ||= stop === 'maybe';
      if (opened) approve.textContent = ['writers', 'maybe'].includes(stop) ? A.sure : A.retry;
      sure = stop === 'writers' || sure;
      if (stop === 'install') more.replaceChildren(el('a', { class: 'button', target: '_blank', rel: 'noopener noreferrer', href: installPage(opened.vault.inside.app) }, A.atGithub));
      if (stop === 'noapp') more.replaceChildren(el('a', { class: 'button', href: `#app.${kept}.${b64(text.encode(hub))}` }, A.makeApp));
    }
  };
  show(A.giveTitle, top, body, el('footer', {}, el('span', { id: 'code' }, `${T.code} ${code}`)), small(A.unsigned), el('div', { class: 'dock' }, status, more, el('div', { class: 'actions answer' }, deny, approve)));
  document.body.dataset.phase = 'pending';
  clocks(); setInterval(clocks, 1000);
}

async function start() {
  // In a frame, somebody else could choose what the person believes to press.
  if (window.top !== window) { show(A.framed); return; }
  const [what, ...parts] = location.hash.slice(1).split('.'), asked = new URLSearchParams(location.search);
  // The address has secrets of one use, and stays in the history.
  history.replaceState(null, '', location.pathname);
  const nothing = () => show(A.nothing, section([], el('p', {}, A.nothingHow)));
  try {
    if (what === 'add') {
      const tells = unpack(parts[1]);
      if (tells.v !== 1 || unb64(parts[0]).length !== 32) throw new Error('link');
      task.set({ kind: 'add', secret: parts[0], tells });
      // What this page kept is in the hub.
      back(tells.hub, 'ask', b64(text.encode(HERE)));
    } else if (what === 'vault') {
      const now = task.get();
      if (now?.kind !== 'add') { nothing(); return; }
      task.set({ ...now, vault: parts[0] || null });
      addPage(task.get());
    } else if (what === 'app') await appPage({ vault: parts[0], hub: hubOf(new TextDecoder().decode(unb64(parts[1]))) });
    else if (what === 'give') { const now = unpack(parts[0]); hubOf(now.hub); await givePage(now); } else if (asked.get('code')) await savePage(asked.get('code'), asked.get('state'));
    else if (task.get()?.kind === 'add' && 'vault' in task.get()) addPage(task.get());
    else nothing();
  } catch { nothing(); }
}
addEventListener('hashchange', () => location.reload());
start();
