// Only notify for an open client. Never store a transfer URL in the notification.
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
    const client = await self.clients.get(note.data.client);
    if (!client) return;
    client.postMessage({ show: note.tag });
    await client.focus();
  })());
});
