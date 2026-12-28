// Every request, live.
import { T, spanish } from './texts.js';
import { refreshPush } from './settings.js';
import { card, command, el, safe, section, small, bar, title } from './ui.js';

// Orange: waiting. Green: approved. Red: denied, or an answer that is not valid. Black: the command failed. White: expired.
// What was cancelled or removed is grey.
const TONE = { succeeded: 'yes', 'host-added': 'yes', 'host-trusts': 'yes', 'passkey-created': 'yes', denied: 'no', rejected: 'no', failed: 'broke', expired: 'late', running: 'yes' };
const waits = (item) => ['pending', 'answered', 'running'].includes(item.phase);

function row(item) {
  const open = waits(item), href = `/r/${item.id}`;
  const state = el('span', { class: 'clock state', 'data-expires': item.phase === 'pending' ? item.expires_at : '' }, T.short[item.phase]);
  if (!open) return el('a', { class: `item ${TONE[item.phase] ?? ''}`, href }, el('div', { class: 'top' }, el('span', {}, ...safe(item.host)), state), command(item.command));
  return el('a', { class: `item ask ${TONE[item.phase] ?? ''}`, href }, el('div', { class: 'top' }, el('span', { class: 'name' }, ...safe(item.host)), state),
    el('div', { class: 'run' }, command(item.command), ...(item.more_steps ? [el('p', { class: 'where' }, T.moreSteps(item.more_steps))] : [])),
    el('div', { class: 'foot' }, el('span', {}, ...safe(item.requester), ` ${T.as} `, ...safe(item.run_as)), el('span', {}, `${T.code} ${item.code}`)));
}

/** A host that shows its QR code. It opens nothing: the secret of the link is only in that terminal. */
const joinCard = ({ host, device, expires_at }) => el('div', { class: 'item ask' },
  el('div', { class: 'top' }, el('span', { class: 'name' }, ...safe(host)), el('span', { class: 'clock state', 'data-expires': expires_at }, '')),
  el('div', { class: 'run' }, el('p', {}, T.scan)),
  // The hub does not know the device of a host without its own Tailscale node.
  ...(device === 'unknown device' ? [] : [el('div', { class: 'foot' }, el('span', {}, `${T.from} `, ...safe(device)))]));

/** A host or a passkey that came in or left, with the same look as a finished request. */
function eventRow({ at, what, name, from }) {
  const when = new Date(at * 1000).toLocaleString(spanish ? 'es' : 'en', { dateStyle: 'medium', timeStyle: 'short' });
  return el('div', { class: `item event ${TONE[what] ?? ''}` }, el('div', { class: 'top' }, el('span', {}, ...safe(name)), el('span', { class: 'state' }, T.events[what] ?? what)),
    small(...(from ? [`${T.from} `, ...safe(from)] : [T.onHub]), `, ${when}`));
}

/** Only for display: the host decides with its own clock. */
function clocks() {
  for (const state of document.querySelectorAll('.state[data-expires]')) {
    const left = Number(state.dataset.expires) - Math.floor(Date.now() / 1000);
    if (state.dataset.expires) state.textContent = left > 0 ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : T.short.expired;
  }
}

export async function homePage(app, data) {
  if (location.search === '?next') {
    const pending = data.items.filter((i) => i.phase === 'pending');
    if (pending.length === 1) return location.replace(`/r/${pending[0].id}`);
    history.replaceState(null, '', '/');
  }
  const waiting = el('div'), recent = el('div'), heading = title(''), status = el('p', { class: 'status', role: 'status' });
  const old = section(T.recent, recent);
  old.classList.add('recent');
  // The first visit: without a passkey nobody can approve.
  const first = data.passkeys.length ? [] : [section(T.firstVisit, el('p', {}, T.createWhy), el('div', { class: 'actions' }, el('a', { class: 'go button', href: '/passkey' }, T.create)))];
  first[0]?.classList.add('first');
  app.replaceChildren(bar(), ...first, heading, waiting, status, old);
  const show = ({ items, joining, history }) => {
    const now = [...joining.map(joinCard), ...items.filter(waits).map(row)];
    const ended = items.filter((i) => !waits(i)).map((i) => [i.created_at, row(i)]);
    const before = [...ended, ...history.map((e) => [e.at, eventRow(e)])].sort((a, b) => b[0] - a[0]).slice(0, 30).map(([, node]) => node);
    heading.textContent = now.length ? T.waiting : T.nothing;
    waiting.replaceChildren(...(now.length ? now : [small(T.appear)]));
    recent.replaceChildren(...before);
    old.hidden = !before.length;
    document.title = now.length ? `(${now.length}) Nedry` : 'Nedry';
    document.body.dataset.waiting = now.length;
    clocks();
  };
  show(data);
  setInterval(clocks, 1000);
  const events = new EventSource('/api/v1/list/stream');
  events.onmessage = (e) => { status.textContent = ''; show(JSON.parse(e.data)); };
  events.onerror = () => { status.textContent = T.lost; };
  if (data.push_key) refreshPush();
  // iOS freezes the page in the background and may show an old one later.
  addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
}

export function strangerPage(app, { device }) {
  app.replaceChildren(bar(), title(T.stranger), section([], card('', ...(device ? [small(T.strangerHow), el('p', { class: 'cmd' }, ...safe(device.id)), small(...safe(device.name))] : [small(T.unknown)]))));
}
