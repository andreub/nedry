// The settings: notifications of this device, the hosts and the passkeys.
import { T } from './texts.js';
import { choice } from './confirm.js';
import { hostList, passkeyList } from './passkey.js';
import { unb64 } from './sign.js';
import { bar, card, command, el, post, safe, section, settingsNow, small, title } from './ui.js';

/** When this browser removes a notification that is closed. Safari on a phone ignores it in the first 30 seconds, and on a Mac
 * it always stays on the screen. An iPad says that it is a Mac, but one with a touch screen. */
function closes({ endpoint }) {
  if (!new URL(endpoint).hostname.endsWith('.push.apple.com')) return 'now';
  return /Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints < 2 ? 'never' : 'later';
}
const tell = async (action, subscription) => {
  if (!(await post(`/api/v1/push/${action}`, { endpoint: subscription.endpoint, closes: closes(subscription) })).ok) throw new Error('refused');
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

/** The push address of this page, if its notifications are on. */
export const pushAddress = async () => (await current())?.endpoint;

async function tidy() {
  try { (await navigator.serviceWorker?.getRegistration())?.active?.postMessage('tidy'); } catch { /* It stays until somebody touches it. */ }
}
let again;
/** Something was answered: the worker removes the notification of what does not wait any more. And once more later, because an
 * iPhone ignores it in the first 30 seconds. */
export function tidyNotifications() {
  tidy();
  clearTimeout(again);
  again = setTimeout(tidy, 31000);
}
// A phone stops the page when it is not in front.
document.addEventListener('visibilitychange', () => { if (again && !document.hidden) tidy(); });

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
  test.onclick = doing(async () => { await (await caches.open('news')).put('/test', new Response('')); await tell('test', subscription); say.textContent = T.pushTested; });
  show();
  return [card('row', el('span', {}, T.pushOnThis), toggle), small(T.pushPrivate), test, say];
}

/** Only when the hub has the module of GitHub on. */
function gitCard({ level, app, hosts, error }) {
  const state = error ? [el('p', { class: 'status bad' }, `${T.gitError} `, ...safe(error))]
    : [el('p', {}, app ? T.gitHas : T.gitNone), el('p', {}, el('a', { class: 'more', href: '/github' }, app ? T.gitSee : T.gitStart)),
      ...(hosts.length ? [el('p', {}, `${T.gitHosts} `, ...safe(hosts.join(', ')))] : [el('p', {}, T.gitNoHosts), command(['sudo', 'nedry', 'keeper', 'trust'])])];
  return card('', ...state, small(T.gitLevel[level]));
}

export async function settingsPage(app, data) {
  document.title = `Nedry: ${T.settings}`;
  const lists = () => [hostList(data.hosts, data.passkeys, again, data.version), passkeyList(data.passkeys, data.removals, data.hosts, again)];
  const draw = () => {
    const open = [...document.querySelectorAll('.host[open]')].map((h) => h.dataset.name);
    const fresh = lists();
    shown.forEach((old, i) => old.replaceWith(fresh[i]));
    shown = fresh;
    for (const h of document.querySelectorAll('.host')) if (open.includes(h.dataset.name)) h.open = true;
  };
  /** After each change everything is drawn again: what can be done with one passkey depends on the others. */
  async function again(message = '') {
    data = await settingsNow();
    draw();
    document.querySelector('.gone').textContent = message;
  }
  let shown = lists();
  app.replaceChildren(bar(title(T.settings)), section(T.notifications, ...(await notifications(data.push_key))), choice(), ...shown,
    ...(data.keeper ? [section(T.gitTitle, gitCard(data.keeper))] : []),
    section(T.thisDevice, card('', el('p', {}, ...safe(data.device.name)), small(...safe(data.device.id)))),
    // The AGPL asks to offer the source to whoever uses this over the network. Whoever changes Nedry points it to their own.
    el('p', { class: 'small source' }, `${T.freeSoftware} `, el('a', { href: 'https://github.com/andreub/nedry', rel: 'noreferrer' }, T.source)));

  // Somebody may change it on another device, or on a terminal. Not in the middle of a signature.
  const busy = () => document.hidden || shown.some((s) => s.querySelector('button:disabled'));
  const look = async () => {
    if (busy()) return;
    const now = await settingsNow().catch(() => null);
    if (!now || busy() || JSON.stringify(now) === JSON.stringify(data)) return;
    data = now;
    draw();
  };
  setInterval(look, 4000);
  document.addEventListener('visibilitychange', look);
}
