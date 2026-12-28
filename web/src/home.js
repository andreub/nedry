// Every request, live, and the switch for push notifications.
import { T } from './texts.js';
import { unb64 } from './sign.js';
import { card, command, el, hostColour, post, safe, section, small, bar, title } from './ui.js';

const waits = (item) => ['pending', 'answered', 'running'].includes(item.phase);

async function row(item) {
  const link = el('a', { class: 'card item', href: `/r/${item.id}` },
    el('div', { class: 'meta' }, el('span', {}, ...safe(item.host)), el('span', { class: 'state', 'data-expires': item.phase === 'pending' ? item.expires_at : '' }, T.short[item.phase])),
    command(item.command), small(...safe(item.requester), ` · ${item.code}`, item.more_steps ? ` · +${item.more_steps} ${T.moreSteps}` : ''));
  link.style.setProperty('--host', await hostColour(item.host));
  return link;
}

/** Only for display: the host decides with its own clock. */
function clocks() {
  for (const state of document.querySelectorAll('.state[data-expires]')) {
    const left = Number(state.dataset.expires) - Math.floor(Date.now() / 1000);
    if (state.dataset.expires) state.textContent = left > 0 ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}` : T.short.expired;
  }
}

function pushSwitch(key) {
  const phone = /iPhone|iPad/.test(navigator.userAgent), installed = navigator.standalone || matchMedia('(display-mode: standalone)').matches;
  const box = el('section');
  if (!key) return box;
  if (!('PushManager' in window) || !('serviceWorker' in navigator)) {
    if (phone && !installed) box.append(small(T.install));
    return box;
  }
  const button = el('button', { class: 'go wide', type: 'button', id: 'push' }, T.pushOn), say = small('');
  const register = async () => {
    await navigator.serviceWorker.register('/sw.js');
    const worker = await navigator.serviceWorker.ready;
    const subscription = await worker.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64(key) });
    if (!(await post('/api/v1/push', { endpoint: subscription.endpoint })).ok) throw new Error('refused');
    button.hidden = true;
    say.textContent = T.pushDone;
  };
  button.onclick = async () => {
    button.disabled = true;
    try {
      if ((await Notification.requestPermission()) !== 'granted') say.textContent = T.pushBlocked;
      else await register();
    } catch { say.textContent = T.pushFailed; }
    button.disabled = false;
  };
  box.append(button, say);
  // Again on each visit: the address may change, and the hub may have lost it.
  if (Notification.permission === 'granted') register().catch(() => { say.textContent = T.pushFailed; });
  return box;
}

export async function homePage(app, data) {
  if (location.search === '?next') {
    const pending = data.items.filter((i) => i.phase === 'pending');
    if (pending.length === 1) return location.replace(`/r/${pending[0].id}`);
    history.replaceState(null, '', '/');
  }
  const waiting = el('div'), recent = el('div'), status = el('p', { class: 'status', role: 'status' });
  const old = section(T.recent, recent);
  old.classList.add('recent');
  app.replaceChildren(bar(), title(T.waiting), el('section', {}, waiting), status, pushSwitch(data.push_key), old);
  let turn = 0;
  const show = async (items) => {
    const mine = ++turn;
    const [now, before] = await Promise.all([items.filter(waits), items.filter((i) => !waits(i))].map((l) => Promise.all(l.map(row))));
    if (mine !== turn) return;
    waiting.replaceChildren(...(now.length ? now : [small(T.nothing)]));
    recent.replaceChildren(...before);
    old.hidden = !before.length;
    document.title = now.length ? `(${now.length}) Nedry` : 'Nedry';
    document.body.dataset.waiting = now.length;
    clocks();
  };
  await show(data.items);
  setInterval(clocks, 1000);
  const events = new EventSource('/api/v1/list/stream');
  events.onmessage = (e) => { status.textContent = ''; show(JSON.parse(e.data)); };
  events.onerror = () => { status.textContent = T.lost; };
  // iOS freezes the page in the background and may show an old one later.
  addEventListener('pageshow', (e) => { if (e.persisted) location.reload(); });
}

export function strangerPage(app, { device }) {
  app.replaceChildren(bar(), title(T.stranger), section([], card('', ...(device ? [small(T.strangerHow), el('p', { class: 'cmd' }, ...safe(device.id)), small(...safe(device.name))] : [small(T.unknown)]))));
}
