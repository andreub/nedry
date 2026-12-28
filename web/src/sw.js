// Push messages have no content: they only say that there is something to see.
const es = (self.navigator.language || 'en').toLowerCase().startsWith('es');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
/** Asks the hub, and not the push service, what it is about. Without an answer, a fixed text. */
async function text() {
  try {
    const answer = await fetch('/api/v1/pending', { signal: AbortSignal.timeout(2500) });
    if (!answer.ok) throw new Error();
    const hosts = await answer.json();
    if (!hosts.length) return es ? 'Los avisos funcionan. No hay nada pendiente.' : 'Notifications work. Nothing is waiting.';
    if (hosts.length > 1) return es ? `${hosts.length} peticiones esperan tu respuesta.` : `${hosts.length} requests are waiting for your answer.`;
    return es ? `${hosts[0]} espera tu respuesta.` : `${hosts[0]} is waiting for your answer.`;
  } catch { return es ? 'Hay una petición esperando tu respuesta.' : 'A request is waiting for your answer.'; }
}
self.addEventListener('push', (e) => e.waitUntil(text().then((body) => self.registration.showNotification('Nedry', { body, icon: '/icon.png', tag: 'pending', renotify: true }))));
// The notification does not know which request it is about, so the home page decides: /?next opens the only one waiting.
self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const [open] = await self.clients.matchAll({ type: 'window' });
    if (!open) return self.clients.openWindow('/?next');
    await open.navigate('/?next').catch(() => {});
    return open.focus();
  })());
});
