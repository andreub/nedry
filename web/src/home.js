// Every request, live.
import { T, spanish } from './texts.js';
import { refreshPush, tidyNotifications } from './settings.js';
import { accessCell, cell, clocks, pullCell, pullName, pushCell, pushes, repository, heading, kindOf, lamp, mark, panel, tag, target, asker, update, versions, whereCell, whoCell, whyCell } from './panel.js';
import { TONE, card, command, el, follow, safe, section, small, bar, title } from './ui.js';

const waits = (item) => ['pending', 'answered', 'running'].includes(item.phase);
const quiet = (text) => el('span', { class: 'quiet' }, text);

/** One that waits, with everything that matters to decide if it is worth to open it. */
function asking(item) {
  const kind = kindOf(item);
  const what = ['policy', 'git', 'access', 'pull'].includes(kind) ? [] : [cell(null, 'wide', ...(kind === 'update' ? [versions(item.host_version, update(item.command, item.more_steps).to)] : [command(item.command)]), ...(item.more_steps ? [small(T.moreSteps(item.more_steps))] : []))];
  return el('a', { class: 'item ask', href: `/r/${item.id}` }, lamp(item.phase, item.expires_at, item.phase === 'pending' ? T.yourTurn : T.short[item.phase]),
    panel(kind, heading(item), ...(item.policy ? [whereCell(safe(item.host), 'wide')] : [whoCell(item.requester, item.host), item.access ? accessCell(item.access) : item.push ? pushCell(item.push) : item.pull ? pullCell(item.pull) : whereCell(target(item.run_as, item.host))]),
      ...(item.reason ? [whyCell(el('p', { class: 'clamp' }, ...safe(item.reason)))] : []), ...what));
}

/** A host that shows its QR code. It opens nothing: the secret of the link is only in that terminal. */
const joinCard = ({ host, device, expires_at }) => el('div', { class: 'item ask' }, lamp('pending', expires_at, T.wantsIn),
  panel('host', safe(host), cell(null, 'wide', el('p', {}, T.scan),
    // The hub does not know the device of a host without its own Tailscale node.
    ...(device === 'unknown device' ? [] : [small(`${T.from} `, ...safe(device))]))));

function when(at) {
  const date = new Date(at * 1000), today = date.toDateString() === new Date().toDateString();
  return el('time', {}, date.toLocaleString(spanish ? 'es' : 'en', today ? { timeStyle: 'short' } : { day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit' }));
}
const dot = (state, text) => el('span', { class: 'dot', title: text }, mark(state), quiet(text));

/** One that ended. The square is how, and the small icon is what it was. */
function ended(item) {
  const kind = kindOf(item), to = kind === 'update' && update(item.command, item.more_steps);
  const words = item.policy ? [T.newPolicy] : to ? [`${heading(item)}: ${to.to}`] : item.push?.[2] ? [T.deletes] : item.reason ? safe(item.reason) : item.push ? [pushes(item.push)] : item.access || item.pull ? [heading(item)] : [command(item.command)];
  return el('a', { class: `item old k-${kind} ${TONE[item.phase] ?? 'off'}`, href: `/r/${item.id}` }, dot(item.phase, T.short[item.phase]), tag(kind), when(item.created_at),
    el('div', { class: 'clamp' }, ...words), small(...(item.policy ? safe(item.host) : [...asker(item.requester, item.host), ' → ', ...(item.access ? safe(item.access.replace(/^github:/, '')) : item.push ? repository(...item.push) : item.pull ? pullName(item.pull) : target(item.run_as, item.host))])));
}

/** A host or a passkey that came in or left. */
function eventRow({ at, what, name, from }) {
  const kind = what.startsWith('passkey') ? 'passkey' : 'host';
  // What is different is on the page of that host.
  const page = what === 'policy-differs' ? ['a', { href: `/policy/${encodeURIComponent(name)}` }] : ['div', {}];
  return el(page[0], { class: `item old event k-${kind} ${TONE[what] ?? 'off'}`, ...page[1] }, dot(what, T.events[what] ?? what), tag(kind), when(at),
    el('div', { class: 'clamp' }, `${T.events[what] ?? what}: `, ...safe(name)), small(...(from ? [`${T.from} `, ...safe(from)] : [T.onHub])));
}

const FILTERS = { all: () => true, yes: (tone) => tone === 'yes', no: (tone) => tone === 'no', other: (tone) => !['yes', 'no'].includes(tone) };

export async function homePage(app, data) {
  if (location.search === '?next') {
    const pending = data.items.filter((i) => i.phase === 'pending');
    if (pending.length === 1) return location.replace(`/r/${pending[0].id}`);
    history.replaceState(null, '', '/');
  }
  const waiting = el('div'), recent = el('div'), filters = el('div', { class: 'filters' }), status = el('p', { class: 'status', role: 'status' });
  const old = section(T.recent, filters, recent);
  old.classList.add('recent');
  // The first visit: without a passkey nobody can approve.
  const first = data.passkeys.length ? [] : [section(T.firstVisit, el('p', {}, T.createWhy), el('div', { class: 'actions' }, el('a', { class: 'go button', href: '/passkey' }, T.create)))];
  first[0]?.classList.add('first');
  app.replaceChildren(bar(title(T.requests), true), ...first, waiting, status, old);
  let asked, live, filter = 'all';
  const show = (news) => {
    live = news;
    const { items, joining, history } = live;
    const pending = items.filter((i) => i.phase === 'pending').map((i) => i.id).join();
    if (pending !== asked) tidyNotifications();
    asked = pending;
    const now = [...joining.map(joinCard), ...items.filter(waits).map(asking)];
    // Hosts and passkeys are not requests, so they are only in the whole list.
    const before = [...items.filter((i) => !waits(i)).map((i) => [i.created_at, TONE[i.phase], () => ended(i)]), ...history.map((e) => [e.at, null, () => eventRow(e)])].sort((a, b) => b[0] - a[0]);
    const of = (f) => before.filter(([, tone]) => f === 'all' || (tone !== null && FILTERS[f](tone)));
    const button = (f) => el('button', { type: 'button', 'aria-pressed': String(f === filter), 'data-filter': f, onclick: () => { filter = f; show(live); filters.querySelector(`[data-filter=${f}]`).focus(); } }, el('b', {}, String(of(f).length)), T.filters[f]);
    // The rows are new ones each time, so the keyboard goes back to the same place, without moving the page.
    const place = (node) => node?.dataset.filter ?? node?.getAttribute('href');
    const was = [filters, waiting, recent].some((n) => n.contains(document.activeElement)) ? place(document.activeElement) : null;
    filters.replaceChildren(...Object.keys(FILTERS).map(button));
    waiting.replaceChildren(...(now.length ? now : [el('p', { class: 'calm' }, el('b', {}, T.nothing), ' ', T.appear)]));
    recent.replaceChildren(...of(filter).map(([, , node]) => node()));
    if (was) [filters, waiting, recent].flatMap((n) => [...n.querySelectorAll('button, a')]).find((n) => place(n) === was)?.focus({ preventScroll: true });
    old.hidden = !before.length;
    document.title = now.length ? `(${now.length}) Nedry` : 'Nedry';
    document.body.dataset.waiting = now.length;
    clocks();
  };
  show(data);
  setInterval(clocks, 1000);
  // After an update of the hub, a phone that kept this page open would go on with the old one for days.
  follow('/api/v1/list/stream', (live) => { if (live.page !== data.page) { location.reload(); return; } status.textContent = ''; show(live); }, () => { status.textContent = T.lost; });
  if (data.push_key) refreshPush();
  // iOS freezes the page in the background and may show an old one later.
  addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
}

export function strangerPage(app, { device }) {
  app.replaceChildren(bar(title(T.stranger)), section([], card('', ...(device ? [small(T.strangerHow), el('p', { class: 'cmd' }, ...safe(device.id)), small(...safe(device.name))] : [small(T.unknown)]))));
}
