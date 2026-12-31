// Push messages have no content: they only say that there is something to see.
const es = (self.navigator.language || 'en').toLowerCase().startsWith('es');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
// They follow the name, which goes first because the phone cuts long titles.
const WHAT = es
  ? { 'host-added': ' añadido', 'host-trusts': ': passkey añadida', 'host-removed': ' quitado', 'policy-differs': ': la política no es la de su carpeta', 'passkey-created': ': passkey creada', 'passkey-removed': ': passkey quitada' }
  : { 'host-added': ' added', 'host-trusts': ': passkey added', 'host-removed': ' removed', 'policy-differs': ': the policy is not the one of its folder', 'passkey-created': ': passkey created', 'passkey-removed': ': passkey removed' };
// `done` of the two below writes down that it was told. Call it only after showing it, or a failure would lose it.
/** Asks the hub, and not the push service, what it is about. */
async function ask(path) {
  const answer = await fetch(path, { signal: AbortSignal.timeout(2500) });
  if (!answer.ok) throw new Error();
  return answer.json();
}
/** Hosts that show their QR code and were not notified yet. The link has a secret, so only the camera can open it. */
async function joining() {
  const hosts = await ask('/api/v1/joining'), box = await caches.open('news');
  const told = JSON.parse((await (await box.match('/joining'))?.text()) ?? '[]');
  const names = (list) => list.map((h) => h.host);
  const remember = () => box.put('/joining', new Response(JSON.stringify(hosts.map((h) => h.id))));
  return { all: names(hosts), fresh: names(hosts.filter((h) => !told.includes(h.id))), done: remember };
}
/** Requests that wait for an answer, and if one of them was not notified yet. */
async function waiting() {
  const all = await ask('/api/v1/waiting'), box = await caches.open('news');
  const told = JSON.parse((await (await box.match('/told'))?.text()) ?? '[]');
  const write = (list) => box.put('/told', new Response(JSON.stringify(list.map((r) => r.id))));
  const old = all.filter((r) => told.includes(r.id));
  return { hosts: all.map((r) => r.host), fresh: old.length < all.length, done: () => write(all), forget: () => write(old) };
}
/** The settings write this mark before they ask for a test, because the push does not say that it is one. */
async function isTest() {
  return (await caches.open('news')).delete('/test');
}
const joinText = (hosts) => (es ? [`¿Añadir ${hosts.join(', ')}?`, 'Escanea el QR de su terminal. Hasta entonces no se añade.'] : [`Add ${hosts.join(', ')}?`, 'Scan the QR code in its terminal. It is not added until then.']);
/** Hosts and passkeys that came in or left and were not notified yet. The settings write the first mark; without one,
 * it is not known what is new, so nothing old is told as if it were. */
async function unseen() {
  const news = await ask('/api/v1/news'), box = await caches.open('news');
  const mark = await (await box.match('/seen'))?.text(), known = news.findIndex((e) => JSON.stringify(e) === mark);
  const done = () => box.put('/seen', new Response(news.length ? JSON.stringify(news[0]) : 'none'));
  if (mark === undefined) { await done(); return { news: [], done }; }
  return { news: known < 0 ? news : news.slice(0, known), done };
}
/** Some browsers take a notification and do not keep it, and then the next push tells it again. Only once: a browser that
 * never lists them, or a person who is quick to close them, must not hear the same news with every push. */
async function lost(tag, [title, body], what) {
  const there = await self.registration.getNotifications({ tag });
  if (there.some((n) => n.title === title && n.body === body)) return false;
  const box = await caches.open('news'), id = JSON.stringify(what);
  if (await (await box.match('/again'))?.text() === id) return false;
  await box.put('/again', new Response(id));
  return true;
}
// Each text is the title and the body.
function newsText([one, ...more]) {
  if (more.length) return es ? [`${more.length + 1} cambios`, 'En los servidores o las passkeys. Ábrelo para verlos.'] : [`${more.length + 1} changes`, 'In the hosts or passkeys. Open it to see them.'];
  const time = new Date(one.at * 1000).toLocaleTimeString(es ? 'es' : 'en', { timeStyle: 'short' });
  const where = one.from ? (es ? `Desde ${one.from}` : `From ${one.from}`) : (es ? 'En el propio hub' : 'On the hub itself');
  const title = `${one.name}${WHAT[one.what] ?? `: ${one.what}`}`;
  if (one.what === 'policy-differs') return [title, es ? 'Ábrelo para ver qué es distinto.' : 'Open it to see what is different.'];
  return [title, `${where}, ${time}. ${es ? '¿No has sido tú? Míralo ya.' : 'Was it not you? Check it now.'}`];
}
function pendingText(hosts) {
  if (!hosts.length) return es ? ['No hay nada pendiente', 'Los avisos funcionan.'] : ['Nothing is waiting', 'Notifications work.'];
  if (hosts.length > 1) return es ? [`${hosts.length} peticiones`, 'Esperan tu respuesta.'] : [`${hosts.length} requests`, 'They are waiting for your answer.'];
  return es ? [`${hosts[0]} pide permiso`, 'Espera tu respuesta.'] : [`${hosts[0]} asks for permission`, 'It is waiting for your answer.'];
}
const HANDLED = es ? ['Ya gestionada', 'No queda nada pendiente.'] : ['Already handled', 'Nothing is waiting any more.'];
const show = (tag, [title, body], renotify, silent = false, to) => self.registration.showNotification(title, { body, icon: '/icon.png', tag, renotify, silent, data: { to } });
/** The page that explains it, if there is only one thing to explain. */
const about = ([one, ...more]) => (!more.length && one.what === 'policy-differs' ? `/policy/${encodeURIComponent(one.name)}` : '/');
/** Not every phone replaces a notification with the same tag, so the old one is closed first. */
async function close(tag, title) {
  for (const old of await self.registration.getNotifications({ tag })) if (!title || old.title === title) old.close();
}
/** Always shows something, because iOS takes the permission away from a page that does not. True if it only says that
 * nothing is left to do. */
async function notify() {
  try {
    const none = () => {};
    const [{ news, done }, joins, { hosts, fresh, done: told }, test] = await Promise.all([unseen().catch(() => ({ news: [], done: none })), joining().catch(() => ({ all: [], fresh: [], done: none })), waiting(), isTest().catch(() => false)]);
    const quiet = !news.length && !hosts.length && joins.all.length;
    if (joins.fresh.length || quiet) await show('join', joinText(joins.all), joins.fresh.length > 0, !joins.fresh.length);
    await joins.done();
    if (news.length) {
      if (!joins.all.length) await close('join');
      await show('news', newsText(news), true, false, about(news));
    }
    if (!news.length || !await lost('news', newsText(news), news[0]).catch(() => false)) await done();
    const other = news.length || joins.fresh.length || quiet;
    // One push may be about everything.
    const loud = fresh || test, handled = !hosts.length && !other && !test;
    await close('pending');
    if (handled) await show('pending', HANDLED, false, true);
    else if (hosts.length || !other) await show('pending', pendingText(hosts), loud && !other, !loud);
    await told();
    return handled;
  } catch { await show('pending', es ? ['Hay algo nuevo', 'Ábrelo para verlo.'] : ['There is something new', 'Open it to see it.'], true); return false; }
}
/** A page of this device says that something was answered. No push came, so nothing has to be shown. */
async function tidy() {
  const [{ hosts, forget }, { news }, shown] = await Promise.all([waiting(), unseen(), self.registration.getNotifications({ tag: 'pending' })]);
  await forget();
  const text = pendingText(hosts);
  // Without an answer of the hub, the notification may be about news that nobody was told yet.
  if (!hosts.length) { if (!news.length) await close('pending'); return; }
  if (!shown.length || shown.every((n) => n.title === text[0])) return;
  await close('pending');
  await show('pending', text, false, true);
}
// One after the other: what an older one heard from the hub must not remove what a newer one shows. Each question has a time limit.
let last = Promise.resolve();
function inTurn(work) {
  const mine = last.then(work);
  last = mine.catch(() => {});
  return mine;
}
let closing;
self.addEventListener('push', (e) => {
  // The last push must not remove what this one shows.
  clearTimeout(closing);
  const work = inTurn(notify);
  e.waitUntil(work);
  // Later and outside of the event: a browser looks at its end if there is a notification. If the worker stops before, it stays, without a sound.
  work.then((handled) => { if (handled) closing = setTimeout(() => close('pending', HANDLED[0]).catch(() => {}), 3000); }, () => {});
});
self.addEventListener('message', (e) => { if (e.data === 'tidy') e.waitUntil(inTurn(tidy).catch(() => {})); });
// The notification does not know which request it is about, so the home page decides: /?next opens the only one waiting.
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const to = e.notification.tag === 'pending' ? '/?next' : e.notification.data?.to ?? '/';
  e.waitUntil((async () => {
    const [open] = await self.clients.matchAll({ type: 'window' });
    if (!open) return self.clients.openWindow(to);
    await open.navigate(to).catch(() => {});
    return open.focus();
  })());
});
