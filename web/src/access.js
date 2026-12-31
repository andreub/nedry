// Access to a repository is given on another page, with a passkey that this hub cannot use. This side only takes the person
// there, and brings the answer to the host.
import { T } from './texts.js';
import { accessCell, clocks, heading, lamp, panel, whoCell, whyCell } from './panel.js';
import { pageFoot } from './policy.js';
import { b64, challenge, hex, unb64 } from './sign.js';
import { bar, card, el, follow, post, safe, section, small, title } from './ui.js';

const text = new TextEncoder(), VAULT = '/api/v1/access/vault';
const unpack = (s) => JSON.parse(new TextDecoder().decode(unb64(s)));
/** What the hub keeps for that page: `{page, vault}`, or null. */
async function kept() { const answer = await fetch(VAULT, { cache: 'no-store' }); if (!answer.ok) throw new Error(String(answer.status)); return answer.status === 204 ? null : answer.json(); }
/** Only to a web page, never to a script. */
const pageOf = (address) => { if (new URL(address).protocol !== 'https:') throw new Error('page'); return address; };

export async function accessRequestPage(app, data) {
  const sealed = unpack(data.request), bytes = unb64(sealed.access), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge('nedry/v1/access', bytes)).slice(0, 8), what = [r.repo, r.create];
  let top = lamp('pending', r.expires_at, T.yourTurn), gone = false;
  const status = el('p', { class: 'status', role: 'status' }), more = el('div', { class: 'actions' });
  const body = panel('access', heading({ access: what }), whoCell(r.requester.name, r.host), accessCell(what), whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...(r.reason ? safe(r.reason, '\n') : [T.noReason]))));
  app.replaceChildren(bar(title(T.request)), top, status, body, more, pageFoot(code, r));
  const show = (s) => {
    document.body.dataset.phase = s.phase;
    if (s.phase === 'pending') { if (!gone) { gone = true; go(); } return; }
    const now = lamp(s.phase); top.replaceWith(now); top = now;
    more.replaceChildren(); status.textContent = T.accessPhases[s.phase];
    status.className = `status ${{ succeeded: 'good', denied: 'bad', rejected: 'bad', failed: 'bad' }[s.phase] ?? ''}`;
  };
  const go = async () => {
    status.textContent = T.opening;
    const has = await kept().catch(() => undefined);
    if (has === undefined) { status.textContent = T.failedSend; status.className = 'status bad'; return; }
    if (!has) { status.textContent = T.noGiver; more.replaceChildren(small(T.noGiverHow), el('code', { class: 'command' }, 'sudo nedry approver access admin')); return; }
    const to = `${pageOf(sealed.page)}/#give.${b64(text.encode(JSON.stringify({ id: r.id, hub: location.origin, sealed, vault: has.vault, credentials: data.credentials })))}`;
    // For a browser that does not go by itself. With `replace`, the way back is the list and not here again.
    more.replaceChildren(el('a', { class: 'go button', href: to }, T.openIt));
    location.replace(to);
  };
  clocks(); setInterval(clocks, 1000);
  show(data);
  const stop = follow(`/r/${r.id}/stream`, (s) => { show(s); if (!['pending', 'answered', 'running'].includes(s.phase)) stop(); });
  addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
}

const ID = /^[\w-]{43}$/;
export async function backPage(app, { github }) {
  const [what, ...parts] = location.hash.slice(1).split('.'), page = (s) => pageOf(new TextDecoder().decode(unb64(s)));
  const status = el('p', { class: 'status', role: 'status' }, T.saving), body = el('div');
  const say = (message, kind = 'bad') => { status.textContent = message; status.className = `status ${kind}`; };
  const over = (phase, name, ...nodes) => { document.body.dataset.phase = phase; history.replaceState(null, '', '/back'); app.replaceChildren(bar(title(T.backTitle)), section(name, ...nodes)); };
  app.replaceChildren(bar(title(T.backTitle)), status, body);
  const save = async (vault, from) => { const answer = await post(VAULT, { page: from, vault }); if (answer.status === 409) throw new Error('other'); if (!answer.ok) throw new Error(String(answer.status)); };

  let paired = null;
  const work = {
    // That page asks for what it kept here. It is encrypted, and only goes to the page that wrote it.
    async ask([from]) {
      const has = await kept(), to = page(from);
      if (has && has.page !== to) throw new Error('other');
      location.replace(`${to}/#vault.${has?.vault ?? ''}`);
    },
    async add([id, answer, vault, app_, from]) {
      if (!ID.test(id)) throw new Error('id');
      // First the host: another web page could send somebody here, but not with the number of a terminal that waits.
      paired ??= await post(`/api/v1/pairings/${id}`, unpack(answer));
      if ([404, 504].includes(paired.status)) { over('failed', T.badLink, el('p', {}, T.badLinkHow)); return; }
      if (paired.status === 202) { over('failed', T.badLink, el('p', {}, T.lookThere)); return; }
      if (paired.status === 422) { over('failed', T.badLink, el('p', {}, T.hostRefused)); return; }
      if (!paired.ok) { const { status: code } = paired; paired = null; throw new Error(String(code)); }
      await save(vault, page(from));
      if (app_ === '1') over('added', `${T.passkeys}: ${T.giver}`, el('p', {}, T.giverNext), el('div', { class: 'actions' }, el('a', { class: 'go button', href: '/' }, T.all)));
      else over('app', `${T.passkeys}: ${T.giver}`, card('', el('p', {}, T.oneLeft)), el('div', { class: 'actions' }, el('a', { class: 'go button', href: `${page(from)}/#app.${vault}.${b64(text.encode(location.origin))}` }, T.makeApp)));
    },
    async app([vault, slug, from]) {
      if (!/^[\w-]+$/.test(slug)) throw new Error('slug');
      await save(vault, page(from));
      over('ready', T.appSaved, el('p', {}, T.appSavedNext), el('div', { class: 'actions' }, el('a', { class: 'go button', href: `https://github.com/apps/${slug}/installations/new`, target: '_blank', rel: 'noopener noreferrer' }, T.chooseRepos)),
        ...(github ? [] : [el('p', {}, T.thenSecond), el('div', { class: 'actions' }, el('a', { class: 'go button', href: '/github' }, T.secondApp))]));
    },
    async gave([id, assertion]) { await end(id, 'assertion', unpack(assertion)); },
    async deny([id]) { await end(id, 'deny'); },
  };
  async function end(id, how, answer) {
    if (!ID.test(id)) throw new Error('id');
    const sent = await post(`/api/v1/requests/${id}/${how}`, answer);
    // It has its answer already, for example after going back: its page says which one.
    if (!sent.ok && ![404, 409].includes(sent.status)) throw new Error(String(sent.status));
    location.replace(`/r/${id}`);
  }
  const run = async () => {
    body.replaceChildren(); say(T.saving, '');
    try { await work[what](parts); } catch (e) {
      document.body.dataset.phase = 'failed';
      if (e.message === 'other') { say(T.otherVault); return; }
      say(e.message === '503' ? T.offline : T.notSaved);
      body.replaceChildren(el('div', { class: 'actions' }, el('button', { class: 'go', type: 'button', onclick: run }, T.again2)));
    }
  };
  if (Object.hasOwn(work, what)) run(); else location.replace('/');
  addEventListener('hashchange', () => location.reload());
}
