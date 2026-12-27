import { chmodSync, closeSync, openSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { StorageError } from './storage.mjs';
import { applePush, validEndpoint, validKeys } from './web-push.mjs';

const watchId = /^[a-f0-9]{32}$/;
const kinds = ['text', 'file', 'update'];
const invalid = () => { throw new StorageError('invalid'); };

export function openPushStore(directory, { origin, now = Date.now, request, access }) {
  const apple = applePush(directory, origin, request);
  const path = join(directory, 'push.sqlite');
  closeSync(openSync(path, 'a', 0o600));
  chmodSync(path, 0o600);
  const db = new DatabaseSync(path);
  try {
    db.exec(`PRAGMA secure_delete=ON;
      CREATE TABLE IF NOT EXISTS watches (
        endpoint TEXT PRIMARY KEY, auth TEXT NOT NULL, p256dh TEXT NOT NULL,
        watch TEXT NOT NULL, target TEXT NOT NULL, fingerprint TEXT, locator TEXT,
        background INTEGER NOT NULL, deadline INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS watches_by_target ON watches(target);
      DELETE FROM watches WHERE locator IS NULL`);
    const get = db.prepare('SELECT * FROM watches WHERE endpoint=?');
    const list = db.prepare('SELECT * FROM watches WHERE target=?');
    const drop = db.prepare('DELETE FROM watches WHERE endpoint=? AND watch=?');
    const forgetTarget = db.prepare('DELETE FROM watches WHERE target=?');
    const removeExpired = db.prepare('DELETE FROM watches WHERE deadline<=?');
    const total = db.prepare('SELECT COUNT(*) AS n FROM watches');
    const bind = db.prepare('INSERT OR REPLACE INTO watches VALUES (?,?,?,?,?,?,?,?,?)');
    const activity = db.prepare('UPDATE watches SET background=? WHERE endpoint=? AND watch=?');
    const pending = new Set();
    let closed = false;

    function authorized(row) {
      if (row.deadline <= now()) return false;
      if (!row.locator) return true;
      return access(row.locator, row.fingerprint, row.target)?.id === row.target;
    }

    function sweep() {
      removeExpired.run(now());
      for (const row of db.prepare('SELECT * FROM watches WHERE locator IS NOT NULL').all()) {
        if (!authorized(row)) drop.run(row.endpoint, row.watch);
      }
    }

    function subscribe(body, target) {
      const { subscription, watch, background } = body;
      if (!validEndpoint(subscription?.endpoint) || !validKeys(subscription.keys) ||
          typeof watch !== 'string' || !watchId.test(watch) || typeof background !== 'boolean') invalid();
      const { endpoint, keys } = subscription;
      const previous = get.get(endpoint);
      if (previous?.target !== target.id && (list.all(target.id).length >= 8 ||
          (!previous && total.get().n >= 4096))) throw new StorageError('full');
      bind.run(endpoint, keys.auth, keys.p256dh, watch, target.id, target.fingerprint ?? null,
        target.locator ?? null, Number(background), target.deadline);
    }

    function state({ endpoint, watch, background, remove }) {
      if (!validEndpoint(endpoint) || typeof watch !== 'string' || !watchId.test(watch)) invalid();
      if (remove === true) drop.run(endpoint, watch);
      else {
        if (typeof background !== 'boolean') invalid();
        if (!activity.run(Number(background), endpoint, watch).changes) throw new StorageError('missing');
      }
    }

    async function deliver(row, kind) {
      const ttl = Math.min(120, Math.floor((row.deadline - now()) / 1000));
      if (ttl < 1) return;
      const status = await apple.send(row, kind, ttl);
      if (!closed && (status === 404 || status === 410)) drop.run(row.endpoint, row.watch);
      else if (status >= 400) console.warn('Web Push HTTP', status);
    }

    function notify(id, sender, kind) {
      // A failure at the push service cannot turn a committed upload into a failed one.
      if (closed || !kinds.includes(kind)) return;
      for (const row of list.all(id)) {
        if (!authorized(row)) { drop.run(row.endpoint, row.watch); continue; }
        if (row.fingerprint === sender || !row.background || pending.size >= 64) continue;
        const task = deliver(row, kind).catch(() => console.warn('Web Push unavailable'))
          .finally(() => pending.delete(task));
        pending.add(task);
      }
    }
    sweep();
    return {
      publicKey: apple.publicKey, subscribe, state, notify, sweep,
      forget(id) { forgetTarget.run(id); },
      close() { closed = true; db.close(); },
    };
  } catch (error) {
    db.close();
    throw error;
  }
}
