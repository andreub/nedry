// Push messages have no content: they only say that there is something to see.
const es = (self.navigator.language || 'en').toLowerCase().startsWith('es');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
// They follow the name, which goes first because the phone cuts long titles.
const WHAT = es
  ? { 'host-added': ' añadido', 'host-trusts': ': passkey añadida', 'host-removed': ' quitado', 'passkey-created': ': passkey creada', 'passkey-removed': ': passkey quitada' }
  : { 'host-added': ' added', 'host-trusts': ': passkey added', 'host-removed': ' removed', 'passkey-created': ': passkey created', 'passkey-removed': ': passkey removed' };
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
// Each text is the title and the body.
function newsText([one, ...more]) {
  if (more.length) return es ? [`${more.length + 1} cambios`, 'En los servidores o las passkeys. Ábrelo para verlos.'] : [`${more.length + 1} changes`, 'In the hosts or passkeys. Open it to see them.'];
  const time = new Date(one.at * 1000).toLocaleTimeString(es ? 'es' : 'en', { timeStyle: 'short' });
  const where = one.from ? (es ? `Desde ${one.from}` : `From ${one.from}`) : (es ? 'En el propio hub' : 'On the hub itself');
  return [`${one.name}${WHAT[one.what] ?? `: ${one.what}`}`, `${where}, ${time}. ${es ? '¿No has sido tú? Míralo ya.' : 'Was it not you? Check it now.'}`];
}
function pendingText(hosts) {
  if (!hosts.length) return es ? ['No hay nada pendiente', 'Los avisos funcionan.'] : ['Nothing is waiting', 'Notifications work.'];
  if (hosts.length > 1) return es ? [`${hosts.length} peticiones`, 'Esperan tu respuesta.'] : [`${hosts.length} requests`, 'They are waiting for your answer.'];
  return es ? [`${hosts[0]} pide permiso`, 'Espera tu respuesta.'] : [`${hosts[0]} asks for permission`, 'It is waiting for your answer.'];
}
const show = (tag, [title, body], renotify) => self.registration.showNotification(title, { body, icon: '/icon.png', tag, renotify });
/** Always shows something, because iOS takes the permission away from a page that does not. */
async function notify() {
  try {
    const none = () => {};
    const [{ news, done }, joins, hosts] = await Promise.all([unseen().catch(() => ({ news: [], done: none })), joining().catch(() => ({ all: [], fresh: [], done: none })), ask('/api/v1/pending')]);
    const quiet = !news.length && !hosts.length && joins.all.length;
    if (joins.fresh.length || quiet) await show('join', joinText(joins.all), joins.fresh.length > 0);
    await joins.done();
    if (news.length) {
      for (const old of joins.all.length ? [] : await self.registration.getNotifications({ tag: 'join' })) old.close();
      await show('news', newsText(news), true);
    }
    await done();
    const other = news.length || joins.fresh.length || quiet;
    // One push may be about everything.
    if (hosts.length || !other) await show('pending', pendingText(hosts), !other);
  } catch { await show('pending', es ? ['Hay algo nuevo', 'Ábrelo para verlo.'] : ['There is something new', 'Open it to see it.'], true); }
}
self.addEventListener('push', (e) => e.waitUntil(notify()));
// The notification does not know which request it is about, so the home page decides: /?next opens the only one waiting.
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  const to = e.notification.tag === 'pending' ? '/?next' : '/';
  e.waitUntil((async () => {
    const [open] = await self.clients.matchAll({ type: 'window' });
    if (!open) return self.clients.openWindow(to);
    await open.navigate(to).catch(() => {});
    return open.focus();
  })());
});
