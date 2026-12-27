// Never put a transfer URL or access key in a notification.
self.addEventListener('message', event => {
  const { tag, title } = event.data ?? {};
  if (!event.source?.id || typeof tag !== 'string') return;
  event.waitUntil((async () => {
    if (title) {
      await self.registration.showNotification(title, {
        tag, silent: true, data: { client: event.source.id },
      });
    } else {
      for (const note of await self.registration.getNotifications({ tag })) note.close();
    }
  })());
});

self.addEventListener('notificationclick', event => {
  const note = event.notification;
  note.close();
  event.waitUntil((async () => {
    if (note.tag === 'hop-push') {
      const binding = await caches.open('hop-push-v1').then(cache => cache.match(bindingKey))
        .then(response => response?.json()).catch(() => null);
      const client = binding && binding.watch === note.data?.watch && await self.clients.get(binding.client);
      if (client) {
        await client.focus();
        client.postMessage({ push: binding.watch });
      } else {
        const view = note.data?.file ? '#push-file' : '#push-text';
        await self.clients.openWindow(self.registration.scope + view);
      }
      return;
    }
    const client = await self.clients.get(note.data.client);
    if (!client) return;
    client.postMessage({ show: note.tag });
    await client.focus();
  })());
});

// Apple requires a visible notification for every delivered push. Foreground
// suppression happens on the server before dispatch, never in the worker.
self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

const bindingKey = new URL('./push-client', self.registration.scope).href;
self.addEventListener('message', event => {
  const watch = event.data?.bind;
  if (!event.source?.id || typeof watch !== 'string' || !/^[a-f0-9]{32}$/.test(watch)) return;
  event.waitUntil(caches.open('hop-push-v1').then(cache =>
    cache.put(bindingKey, Response.json({ watch, client: event.source.id }))));
});

self.addEventListener('push', event => {
  let message;
  try { message = event.data?.json(); } catch { /* Show the generic notice. */ }
  const title = message?.kind === 'file' ? 'Новый файл в Hop'
    : message?.kind === 'text' ? 'Новый текст в Hop' : 'Обновление в Hop';
  const watch = message?.watch;
  event.waitUntil(self.registration.showNotification(title, {
    tag: 'hop-push', data: { watch, file: message?.kind === 'file' },
    body: 'Открой Hop, чтобы посмотреть обновление.',
  }));
});
