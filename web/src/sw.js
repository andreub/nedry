// Push messages have no content: they only say that there is something to see.
const es = (self.navigator.language || 'en').toLowerCase().startsWith('es');
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('push', (e) => e.waitUntil(self.registration.showNotification('Nedry', {
  body: es ? 'Hay una petición esperando tu respuesta.' : 'A request is waiting for your answer.', icon: '/icon.png', tag: 'pending', renotify: true,
})));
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
