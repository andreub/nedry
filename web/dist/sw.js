// Push messages have no content: they only say that there is something to see.
const es = (self.navigator.language || 'en').toLowerCase().startsWith('es');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
const WHAT = es
  ? { 'host-added': 'Servidor añadido', 'host-trusts': 'Passkey añadida al servidor', 'host-removed': 'Servidor quitado', 'passkey-created': 'Passkey creada', 'passkey-removed': 'Passkey quitada' }
  : { 'host-added': 'Host added', 'host-trusts': 'Passkey added to the host', 'host-removed': 'Host removed', 'passkey-created': 'Passkey created', 'passkey-removed': 'Passkey removed' };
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
  await box.put('/joining', new Response(JSON.stringify(hosts.map((h) => h.id))));
  return hosts.filter((h) => !told.includes(h.id)).map((h) => h.host);
}
const joinText = (hosts) => (es ? `${hosts.join(', ')}: escanea el QR de su terminal para añadirlo.` : `${hosts.join(', ')}: scan the QR code in its terminal to add it.`);
/** Hosts and passkeys that came in or left and were not notified yet. The settings write the same mark. */
async function unseen() {
  const news = await ask('/api/v1/news'), box = await caches.open('news');
  const mark = await (await box.match('/seen'))?.text(), known = news.findIndex((e) => JSON.stringify(e) === mark);
  if (news.length) await box.put('/seen', new Response(JSON.stringify(news[0])));
  return known < 0 ? news : news.slice(0, known);
}
function newsText([one, ...more]) {
  if (more.length) return es ? `${more.length + 1} cambios en los servidores o las passkeys. Ábrelo para verlos.` : `${more.length + 1} changes in the hosts or passkeys. Open it to see them.`;
  const where = one.from ? (es ? `, desde ${one.from}` : `, from ${one.from}`) : (es ? ', en el propio hub' : ', on the hub itself');
  return `${WHAT[one.what] ?? one.what}: ${one.name}${where}. ${es ? '¿No has sido tú? Míralo ya.' : 'Was it not you? Check it now.'}`;
}
function pendingText(hosts) {
  if (!hosts.length) return es ? 'Los avisos funcionan. No hay nada pendiente.' : 'Notifications work. Nothing is waiting.';
  if (hosts.length > 1) return es ? `${hosts.length} peticiones esperan tu respuesta.` : `${hosts.length} requests are waiting for your answer.`;
  return es ? `${hosts[0]} espera tu respuesta.` : `${hosts[0]} is waiting for your answer.`;
}
const show = (tag, body, renotify) => self.registration.showNotification('Nedry', { body, icon: '/icon.png', tag, renotify });
/** Always shows something, because iOS takes the permission away from a page that does not. */
async function notify() {
  try {
    const [news, joins, hosts] = await Promise.all([unseen().catch(() => []), joining().catch(() => []), ask('/api/v1/pending')]);
    if (joins.length) await show('join', joinText(joins), true);
    if (news.length) {
      for (const old of joins.length ? [] : await self.registration.getNotifications({ tag: 'join' })) old.close();
      await show('news', newsText(news), true);
    }
    const other = news.length || joins.length;
    // One push may be about everything.
    if (hosts.length || !other) await show('pending', pendingText(hosts), !other);
  } catch { await show('pending', es ? 'Hay algo nuevo. Ábrelo para verlo.' : 'There is something new. Open it to see it.', true); }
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
