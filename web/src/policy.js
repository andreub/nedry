// The policy of a host: see it, propose another one, and sign it. The host decides and compares; this page only shows.
import { T, spanish } from './texts.js';
import { answer } from './answer.js';
import { challenge, hex, unb64 } from './sign.js';
import { cell, fold, panel, whereCell } from './panel.js';
import { bar, card, el, icon, post, safe, section, small, title } from './ui.js';

/** What only helps to look into a problem, at the end of a request. */
export function pageFoot(code, { expires_at }) {
  const today = expires_at - Date.now() / 1000 <= 3600;
  const when = new Date(expires_at * 1000).toLocaleString(spanish ? 'es' : 'en', { timeStyle: 'short', ...(today ? {} : { dateStyle: 'short' }) });
  return el('footer', {}, el('span', { id: 'code' }, `${T.code} ${code}`), el('span', {}, `${today ? T.expires : T.expiresOn} ${when}`));
}

const name = (text) => el('strong', {}, ...safe(text));

/** One difference in words. One that this page does not know is shown as it came. */
function change({ gain, serious, what }) {
  const say = { requester: () => [name(what.name), ` ${T.hasRules}`], 'run-as': () => [name(what.requester), ` ${T.runsAs} `, name(what.user)],
    account: () => [name(what.requester), ` ${T.isAccount} `, name(what.account)],
    updates: () => [name(what.requester), ` ${T.asksUpdates}`],
    waits: () => [name(what.requester), ` ${T.asksAs} `, name(what.user), ` ${T.andWaits(what.hours)}`],
    output: () => [name(what.requester), ` ${T.getsOutput} `, name(what.user)],
    approver: () => [name(what.approver), ` ${T.approvesFor} `, name(what.requester), ` ${T.asksAs} `, name(what.user)] }[what.kind];
  return el('li', { class: gain && serious ? 'serious' : '' }, ...(say ? say() : safe(JSON.stringify(what))));
}

export async function policyRequestPage(app, data) {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge('nedry/v1/policy', bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;
  const list = (gain) => r.changes.filter((c) => c.gain === gain).map(change), gains = list(true), losses = list(false);
  // Only an address of the host's own page: nothing that could run here.
  const view = r.view.startsWith('https://') ? [el('p', { class: 'small' }, T.compare), el('a', { class: 'button no', href: `${r.view}/${r.id}.html`, target: '_blank', rel: 'noreferrer', id: 'view' }, T.openView)] : [];
  const body = panel('policy', T.changePolicy, whereCell(safe(r.host), 'wide'),
    gains.length ? el('section', { class: 'cell wide bad warn gains' }, el('h2', {}, icon('warn'), T.gains), el('ul', {}, gains)) : cell(null, 'wide', el('p', {}, losses.length ? T.noGains : T.onlyText)),
    ...(losses.length ? [cell(null, 'wide', el('h2', {}, T.losses), el('ul', { class: 'losses' }, losses))] : []));
  const { controls, start } = answer({ data, bytes, request: r, context: 'nedry/v1/policy', phases: T.policyPhases, panel: body });
  app.replaceChildren(bar(title(T.request)), body, ...(view.length ? [section(T.secondView, ...view)] : []),
    ...[['policy.yaml', r.policy], ['requesters.yaml', r.requesters]].filter(([, text]) => text).map(([file, text]) => fold(file, T.whole, false, el('pre', {}, ...safe(text, '\n')))),
    pageFoot(code, r), ...controls);
  start();
}

/** The lines that only one of two texts has, in order, as [which, line]: '-' for the first one, '+' for the second one. */
export function lines(first, second) {
  const a = first.split('\n'), b = second.split('\n');
  let start = 0, end = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  while (end < a.length - start && end < b.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end++;
  const x = a.slice(start, a.length - end), y = b.slice(start, b.length - end);
  // The longest common part, from the end. It is small: both texts have a limit of 16 KB.
  const longest = Array.from({ length: x.length + 1 }, () => new Uint16Array(y.length + 1));
  for (let i = x.length - 1; i >= 0; i--) for (let j = y.length - 1; j >= 0; j--) longest[i][j] = x[i] === y[j] ? longest[i + 1][j + 1] + 1 : Math.max(longest[i + 1][j], longest[i][j + 1]);
  const found = [];
  let i = 0, j = 0;
  while (i < x.length || j < y.length) {
    if (i < x.length && j < y.length && x[i] === y[j]) { i++; j++; }
    else if (j >= y.length || (i < x.length && longest[i + 1][j] >= longest[i][j + 1])) found.push(['-', x[i++]]);
    else found.push(['+', y[j++]]);
  }
  return found;
}

/** What is not the same in the folder where the files come from. */
function difference(now, folder, use) {
  const named = (place) => { place.id = 'differs'; return place; };
  if (!folder) return named(section(T.differs, small(T.differsNoText), el('code', { class: 'command' }, 'sudo nedry status')));
  const files = [['policy.yaml', now.policy, folder.policy], ['requesters.yaml', now.requesters, folder.requesters]].filter(([, a, b]) => a !== b);
  const shown = files.map(([file, a, b]) => {
    const found = lines(a, b);
    return el('div', { class: 'diff', 'data-file': file }, el('b', {}, file), ...(found.length ? found.map(([which, line]) => el('div', { class: which === '-' ? 'here' : 'there' }, el('span', {}, which === '-' ? '\u2212' : '+'), el('code', {}, ...(line ? safe(line) : [T.emptyLine])))) : [small(T.onlyEnds)]));
  });
  return named(section(T.differs, small(T.differsWhat), el('p', { class: 'legend' }, el('span', { class: 'here' }, `\u2212 ${T.onlyHere}`), el('span', { class: 'there' }, `+ ${T.onlyThere}`)), ...shown,
    ...(use ? [el('button', { class: 'plain', type: 'button', id: 'folder', onclick: use }, T.useFolder)] : [small(T.differsFile)])));
}

export function policyPage(app, { host, signed, differs, folder, versions }) {
  document.title = `Nedry: ${host}`;
  const heading = bar(title(T.policyOf(host))), now = versions[0];
  if (!now) return app.replaceChildren(heading, section(T.policy, small(T.noPolicy)));
  if (!signed) {
    return app.replaceChildren(heading, ...(differs ? [difference(now, folder)] : []), section(T.policy, small(T.policyFile)),
      ...[['policy.yaml', now.policy], ['requesters.yaml', now.requesters]].filter(([, text]) => text).map(([file, text]) => card('file', el('p', { class: 'cmd' }, el('b', {}, file)), el('pre', {}, ...safe(text, '\n')))));
  }
  // Only on this device, until the host has it.
  const key = `policy:${host}`, same = (a) => a.policy === now.policy && a.requesters === now.requesters;
  let draft = null;
  try { draft = JSON.parse(localStorage.getItem(key)); } catch { /* same as no draft */ }
  const box = (label, id) => el('textarea', { id, 'aria-label': label, rows: 14, spellcheck: 'false', autocapitalize: 'off', autocomplete: 'off', autocorrect: 'off', wrap: 'off' });
  const policy = box('policy.yaml', 'policy'), requesters = box('requesters.yaml', 'requesters');
  requesters.rows = 7;
  // Without requesters in the policy and in any version seen here, the box stays hidden and nothing is sent for it.
  const requestersSection = section('requesters.yaml', small(T.requestersWhat), requesters);
  let seen = Boolean(now.requesters || draft?.requesters);
  const reveal = () => { seen = true; requestersSection.hidden = false; };
  const propose = el('button', { class: 'go', type: 'button', id: 'propose' }, T.propose), discard = el('button', { class: 'no plain', type: 'button', id: 'discard' }, T.undo);
  const status = el('p', { class: 'status', role: 'status' });
  const texts = () => ({ policy: policy.value, requesters: seen ? requesters.value : '' });
  const changed = () => {
    const is = !same(texts());
    if (is) localStorage.setItem(key, JSON.stringify(texts())); else localStorage.removeItem(key);
    propose.disabled = !is;
    discard.hidden = !is;
  };
  const load = (version) => { if (version.requesters) reveal(); policy.value = version.policy; requesters.value = version.requesters; status.textContent = ''; changed(); };
  policy.oninput = requesters.oninput = changed;
  discard.onclick = () => load(now);
  propose.onclick = async () => {
    propose.disabled = true;
    status.className = 'status';
    status.textContent = T.proposing;
    try {
      const reply = await post('/api/v1/policies/propose', { host, ...texts() });
      if (reply.ok) { location.href = `/r/${encodeURIComponent(await reply.json())}`; return; }
      // The words of the host, which is who knows what is wrong.
      status.replaceChildren(...(reply.status === 422 ? [T.hostSaysNo, el('pre', {}, ...safe(await reply.json(), '\n'))] : [reply.status === 503 ? T.offline : T.failedSend]));
    } catch { status.textContent = T.failedSend; }
    status.className = 'status bad';
    propose.disabled = false;
  };
  const when = (at) => new Date(at * 1000).toLocaleString(spanish ? 'es' : 'en', { dateStyle: 'medium', timeStyle: 'short' });
  const before = versions.slice(1).map((v) => el('button', { class: 'no plain', type: 'button', onclick: () => { load(v); scrollTo(0, 0); } }, when(v.at)));
  const use = () => { load(folder); propose.scrollIntoView({ block: 'center' }); propose.focus({ preventScroll: true }); };
  app.replaceChildren(heading, ...(differs ? [difference(now, folder, use)] : []), section('policy.yaml', small(T.policyWhat), policy), requestersSection,
    small(T.proposeMeans), el('div', { class: 'actions' }, propose, discard), status,
    ...(before.length ? [section(T.earlier, small(T.earlierWhat), ...before)] : []));
  requestersSection.hidden = !seen;
  load(draft?.policy !== undefined && draft.requesters !== undefined ? draft : now);
}
