/* Cipher service worker — generic notifications only. */
const TITLE = 'Cipher';
const BODY = 'New sealed message';

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('push', (event) => {
  event.waitUntil(
    self.registration.showNotification(TITLE, {
      body: BODY,
      icon: '/favicon.svg',
      badge: '/favicon.svg',
      data: { url: '/' }
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
      const existing = windows.find((client) => {
        try {
          return new URL(client.url).origin === self.location.origin;
        } catch {
          return false;
        }
      });
      if (existing) {
        try {
          await existing.focus();
          return;
        } catch {
          /* fall through to opening a window */
        }
      }
      await self.clients.openWindow('/');
    })()
  );
});
