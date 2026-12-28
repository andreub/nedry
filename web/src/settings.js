// The settings: notifications of this device, the hosts and the passkeys.
import { T } from './texts.js';
import { passkeyList } from './passkey.js';
import { unb64 } from './sign.js';
import { bar, card, el, post, safe, section, small, title } from './ui.js';

const tell = async (action, subscription) => {
  if (!(await post(`/api/v1/push/${action}`, { endpoint: subscription.endpoint })).ok) throw new Error('refused');
};
const current = async () => (await navigator.serviceWorker?.getRegistration())?.pushManager?.getSubscription();

/** If they are on, says it again on each visit: the hub may have lost it, and the worker may have a new version. */
export async function refreshPush() {
  try {
    const subscription = await current();
    if (!subscription) return;
    await navigator.serviceWorker.register('/sw.js');
    await tell('on', subscription);
  } catch { /* Settings shows it. */ }
}

/** What happened before turning them on is not news. The worker reads this mark. */
async function markSeen() {
  const [last] = await (await fetch('/api/v1/news')).json();
  await (await caches.open('news')).put('/seen', new Response(last ? JSON.stringify(last) : 'none'));
}

async function notifications(key) {
  const phone = /iPhone|iPad/.test(navigator.userAgent), installed = navigator.standalone || matchMedia('(display-mode: standalone)').matches;
  if (!key) return [small(T.pushNotHere)];
  if (!('PushManager' in window) || !('serviceWorker' in navigator)) return [small(phone && !installed ? T.install : T.pushNoBrowser)];

  const toggle = el('button', { class: 'switch', type: 'button', role: 'switch', id: 'push' }), say = small('');
  say.setAttribute('role', 'status');
  const test = el('button', { class: 'no plain', type: 'button', id: 'test' }, T.pushTest);
  toggle.setAttribute('aria-label', T.pushOnThis);
  let subscription = await current();
  const show = () => { toggle.setAttribute('aria-checked', String(Boolean(subscription))); test.hidden = !subscription; };
  const doing = (work) => async () => {
    toggle.disabled = test.disabled = true;
    say.textContent = '';
    try { await work(); } catch { say.textContent = T.pushFailed; }
    toggle.disabled = test.disabled = false;
    show();
  };
  toggle.onclick = doing(async () => {
    if (subscription) {
      const old = subscription;
      await old.unsubscribe();
      subscription = null;
      await tell('off', old);
      return;
    }
    if ((await Notification.requestPermission()) !== 'granted') { say.textContent = T.pushBlocked; return; }
    await navigator.serviceWorker.register('/sw.js');
    const worker = await navigator.serviceWorker.ready;
    const fresh = await worker.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: unb64(key) });
    await markSeen().catch(() => {});
    await tell('on', fresh);
    subscription = fresh;
  });
  test.onclick = doing(async () => { await tell('test', subscription); say.textContent = T.pushTested; });
  show();
  return [card('row', el('span', {}, T.pushOnThis), toggle), small(T.pushPrivate), test, say];
}

export async function settingsPage(app, data) {
  document.title = `Nedry: ${T.settings}`;
  app.replaceChildren(bar(title(T.settings)), section(T.notifications, ...(await notifications(data.push_key))),
    section(T.hosts, ...(data.hosts.length ? data.hosts.map((h) => card('row host', el('span', {}, ...safe(h.name)), el('span', {}, h.connected ? T.connected : T.notConnected))) : [small(T.noHosts)])),
    passkeyList(data.passkeys, data.removals),
    section(T.thisDevice, card('', el('p', {}, ...safe(data.device.name)), small(...safe(data.device.id)))));
}
