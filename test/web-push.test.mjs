import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes, webcrypto } from 'node:crypto';
import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { startServer } from '../src/server.mjs';
import { newTransfer } from '../src/envelope.mjs';
import { validEndpoint } from '../src/web-push.mjs';

const { subtle } = webcrypto;
const b64 = data => Buffer.from(data, 'base64url');

async function browser() {
  const keys = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const auth = randomBytes(16);
  const ua = Buffer.from(await subtle.exportKey('raw', keys.publicKey));
  const subscription = {
    endpoint: 'https://web.push.apple.com/' + randomBytes(48).toString('base64url'),
    keys: { auth: auth.toString('base64url'), p256dh: ua.toString('base64url') },
  };
  // Independently decode the RFC 8188 record with the browser's Web Crypto API.
  async function decode({ body }) {
    assert.equal(body.readUInt32BE(16), 4096);
    assert.equal(body[20], 65);
    const raw = body.subarray(21, 86);
    const server = await subtle.importKey('raw', raw, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const secret = await subtle.deriveBits({ name: 'ECDH', public: server }, keys.privateKey, 256);
    async function derive(input, salt, info, length) {
      const key = await subtle.importKey('raw', input, 'HKDF', false, ['deriveBits']);
      return subtle.deriveBits({ name: 'HKDF', salt, info, hash: 'SHA-256' }, key, length);
    }
    const ikm = await derive(secret, auth, Buffer.concat([Buffer.from('WebPush: info\0'), ua, raw]), 256);
    const salt = body.subarray(0, 16);
    const aes = await derive(ikm, salt, Buffer.from('Content-Encoding: aes128gcm\0'), 128);
    const iv = await derive(ikm, salt, Buffer.from('Content-Encoding: nonce\0'), 96);
    const key = await subtle.importKey('raw', aes, 'AES-GCM', false, ['decrypt']);
    const clear = Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv }, key, body.subarray(86)));
    const end = clear.lastIndexOf(2);
    assert.ok(end > 0 && clear.subarray(end + 1).every(byte => byte === 0));
    return JSON.parse(clear.subarray(0, end).toString());
  }
  return { subscription, watch: randomBytes(16).toString('hex'), decode };
}

async function fixture(t) {
  const directory = await mkdtemp(join(tmpdir(), 'hop-push-'));
  let time = Date.now();
  let app;
  const calls = [];
  let status = 201;
  const origin = 'https://test.invalid';
  async function restart() {
    await app?.close();
    app = await startServer(directory, {
      now: () => time, publicOrigin: origin, diskHeadroom: 0,
      async pushRequest(endpoint, options) {
        calls.push({ endpoint, ...options });
        if (!status) throw Error('Transport unavailable');
        return new Response(null, { status });
      },
    });
  }
  await restart();
  t.after(async () => { await app.close(); await rm(directory, { recursive: true }); });
  const api = (path, body, credential, source = origin) => fetch(app.origin + '/api/v1/' + path,
    { method: body ? 'POST' : 'GET', headers: { origin: source, 'content-type': 'application/json',
      ...(credential && { authorization: 'Bearer ' + credential }) }, body: body && JSON.stringify(body) });
  const { id, secret } = newTransfer();
  let version = 0;
  async function publish(credential = secret, notice = 'file', cancel = false) {
    const reserve = await api('reservations', { id, version, track: true, notice, bytes: 42, hasFiles: true }, credential);
    assert.equal(reserve.status, 201);
    const url = app.origin + '/api/v1/uploads/' + (await reserve.json()).token;
    if (cancel) return fetch(url, { method: 'DELETE' });
    const upload = await fetch(url, { method: 'PUT', body: new Uint8Array(42) });
    assert.equal(upload.status, 201);
    version++;
  }
  await publish();
  const client = await browser();
  const { subscription, watch } = client;
  const bind = { locator: id, subscription, watch, background: true };
  const state = { endpoint: subscription.endpoint, watch };
  return { directory, api, restart, publish, id, secret, calls, client, bind, state,
    tick: ms => { time += ms; }, respond: next => { status = next; } };
}

test('Apple push survives restart, authenticates the origin and carries only a padded type and random watch', async t => {
  const f = await fixture(t);
  const { key } = await (await f.api('push/key')).json();
  assert.equal((await f.api('push/subscribe', f.bind)).status, 200);
  await f.restart();
  assert.equal((await (await f.api('push/key')).json()).key, key);
  for (const name of ['push.sqlite', 'push-key.pem']) assert.equal((await stat(join(f.directory, name))).mode & 0o777, 0o600);
  await f.publish();
  await f.publish(undefined, 'text');
  assert.equal(f.calls.length, 2);
  const [first, second] = f.calls;
  assert.equal(first.redirect, 'error');
  assert.equal(first.method, 'POST');
  assert.equal(first.headers['content-encoding'], 'aes128gcm');
  assert.equal(first.headers.ttl, '120');
  assert.ok(first.endpoint === f.bind.subscription.endpoint);
  const [, header, payload, signature, publicKey] = /^vapid t=([\w-]+)\.([\w-]+)\.([\w-]+), k=([\w-]+)$/.exec(first.headers.authorization);
  assert.equal(key, publicKey);
  const jwt = JSON.parse(b64(payload));
  assert.equal(jwt.aud, 'https://web.push.apple.com');
  assert.equal(jwt.sub, 'https://test.invalid');
  assert.ok(jwt.exp > Date.now() / 1000 && jwt.exp < Date.now() / 1000 + 86400);
  const verifier = await subtle.importKey('raw', b64(key), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  assert.ok(await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, verifier, b64(signature), Buffer.from(header + '.' + payload)));
  assert.equal(first.body.length, second.body.length);
  for (const [request, kind, title] of [[first, 'file', 'Новый файл в Hop'], [second, 'text', 'Новый текст в Hop']]) {
    assert.deepEqual(await f.client.decode(request), {
      web_push: 8030, notification: { title, navigate: 'https://test.invalid/#push-' + kind, tag: 'hop-push', lang: 'ru' },
      kind, watch: f.bind.watch,
    });
  }
});

test('push only for other participants, in background, after commit, until disabled or revoked', async t => {
  const f = await fixture(t);
  const { api, bind, state, publish, calls, secret } = f;
  const subscribe = (credential, body = bind) => api('push/subscribe', body, credential);
  assert.equal((await subscribe(newTransfer().secret)).status, 403);
  assert.equal((await subscribe(secret)).status, 200);
  await publish();
  assert.equal(calls.length, 0);
  const writer = newTransfer().secret;
  const path = 'exchange/' + f.id;
  await api(path + '/invite', { fingerprint: createHash('sha256').update(writer).digest('hex') }, secret);
  await api(path + '/mode', { mode: 'exchange' }, secret);
  assert.equal((await subscribe(writer, { ...bind, background: false })).status, 200);
  await publish();
  assert.equal(calls.length, 0);
  assert.equal((await api('push/state', { ...state, background: true })).status, 200);
  await publish(writer);
  await publish(secret, 'none');
  await publish(secret, 'text', true);
  assert.equal(calls.length, 0);
  await publish();
  assert.equal(calls.length, 1);
  await api('push/state', { ...state, remove: true });
  await publish();
  assert.equal(calls.length, 1);
  await subscribe(writer);
  const { members } = await (await api(path, undefined, secret)).json();
  assert.equal((await api(path + '/revoke-write', { member: members[0].id }, secret)).status, 200);
  await publish();
  assert.equal(calls.length, 1);
});

test('subscription validation rejects foreign destinations, forged origins and malformed browser keys', async t => {
  const { api, bind } = await fixture(t);
  for (const endpoint of ['http://web.push.apple.com/token','https://web.push.apple.com.evil.invalid/abc',
    'https://web.push.apple.com@localhost/test','https://web.push.apple.com:7777/token','https://web.push.apple.com/../path']) {
    assert.equal(validEndpoint(endpoint), false);
    assert.equal((await api('push/subscribe', { ...bind, subscription: { ...bind.subscription, endpoint } })).status, 400);
  }
  assert.equal((await api('push/subscribe', bind, null, 'https://other.invalid')).status, 403);
  assert.equal((await api('push/subscribe', { ...bind, locator: newTransfer().id })).status, 403);
  assert.equal((await api('push/subscribe', { ...bind, subscription: { ...bind.subscription, keys: {} } })).status, 400);
  for (let i = 0; i < 23; ++i) await api('push/subscribe', bind);
  assert.equal((await api('push/subscribe', bind)).status, 429);
});

test('network failures do not affect delivery and expired Apple subscriptions are removed', async t => {
  const f = await fixture(t);
  await f.api('push/subscribe', f.bind);
  f.respond(0);
  await f.publish();
  f.respond(410);
  await f.publish();
  await f.publish();
  assert.equal(f.calls.length, 2);
  f.tick(3600001);
  assert.equal((await f.api('push/subscribe', f.bind)).status, 403);
});

test('a pair can wake only the other side after approval and before leave', async t => {
  const { api, bind, calls, tick, state } = await fixture(t);
  const { invitation, owner } = await (await api('pairing/offers', {})).json();
  const { recipient } = await (await api('pairing/joins', { invitation })).json();
  const subscribe = () => api('push/subscribe', { ...bind, pair: true }, recipient);
  const wake = token => api('push/wake', { kind: 'file' }, token);
  assert.equal((await subscribe()).status, 409);
  await api('pairing/decision', { state: 'approved' }, owner);
  assert.equal((await subscribe()).status, 200);
  await wake(recipient);
  assert.equal(calls.length, 0);
  assert.equal((await wake(owner)).status, 200);
  assert.equal(calls.length, 1);
  assert.equal((await wake(owner)).status, 429);
  tick(1100);
  await api('pairing/leave', {}, owner);
  assert.equal((await api('push/state', { ...state, background: true })).status, 404);
  assert.equal((await wake(owner)).status, 404);
  assert.equal(calls.length, 1);
});

test('worker always displays a safe title and focuses only the bound client', async () => {
  const events = new Map();
  const scope = 'https://test.invalid/';
  const cache = new Map();
  const messages = [];
  let notification;
  const client = {
    id: 'tab',
    focus() { messages.push('focus'); },
    postMessage(data) { messages.push(data.push); },
  };
  const self = {
    registration: {
      scope,
      showNotification(title, options) { notification = { title, ...options, close() {} }; },
    },
    clients: { get: id => id === client.id && client, openWindow: url => messages.push(url) },
    addEventListener(name, fn) {
      if (!events.has(name)) events.set(name, []);
      events.get(name).push(fn);
    },
  };
  const caches = { open: async () => ({
    put: (key, response) => cache.set(key, response), match: key => cache.get(key)?.clone(),
  }) };
  runInNewContext(await readFile(new URL('../web/notify-sw.js', import.meta.url), 'utf8'), {
    self, caches, URL, Response,
  });
  async function emit(name, event) {
    const tasks = [];
    for (const fn of events.get(name)) fn({ ...event, waitUntil: p => tasks.push(p) });
    await Promise.all(tasks);
  }
  const watch = randomBytes(16).toString('hex');
  await emit('message', { source: client, data: { bind: watch } });
  for (const [kind, title] of [['text', 'Новый текст в Hop'], ['file', 'Новый файл в Hop']]) {
    await emit('push', { data: { json: () => ({ watch, kind, name: 'private.txt' }) } });
    assert.equal(notification.title, title);
    assert.deepEqual(Object.keys(notification.data), ['watch', 'file']);
    assert.equal(notification.data.file, kind === 'file');
    assert.ok(!JSON.stringify(notification).includes('private.txt'));
    await emit('notificationclick', { notification });
  }
  await emit('push', { data: { json() { throw Error(); } } });
  assert.equal(notification.title, 'Обновление в Hop');
  await emit('notificationclick', { notification });
  assert.deepEqual(messages, ['focus', watch, 'focus', watch, scope + '#push-text']);
});

test('only an opted-in installed Apple app restores live access and evicts expired or denied access', async t => {
  const { lastTransfer } = await import('../web/push.mjs');
  const storage = new Map();
  const env = {
    navigator: { userAgent: 'iPhone', standalone: true, serviceWorker: {} },
    Notification: { permission: 'granted' }, window: { PushManager: class {} },
    localStorage: { getItem: key => storage.get(key) ?? null, removeItem: key => storage.delete(key) },
    matchMedia: () => ({ matches: false }),
  };
  for (const [key, value] of Object.entries(env)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { configurable: true, value });
    t.after(() => {
      if (original) Object.defineProperty(globalThis, key, original);
      else delete globalThis[key];
    });
  }
  const access = newTransfer();
  const save = expiresAt => storage.set('hop.push.last', JSON.stringify({ ...access, expiresAt }));
  save(Date.now() + 60000);
  assert.equal(lastTransfer(), undefined);
  assert.equal(storage.has('hop.push.last'), false);
  storage.set('hop.system', 'true');
  save(Date.now() + 60000);
  env.navigator.standalone = false;
  assert.equal(lastTransfer(), undefined);
  env.navigator.standalone = true;
  const restored = lastTransfer();
  assert.ok(restored?.id === access.id && restored.secret === access.secret);
  save(Date.now() - 1);
  assert.equal(lastTransfer(), undefined);
  assert.equal(storage.has('hop.push.last'), false);
  save(Date.now() + 60000);
  env.Notification.permission = 'denied';
  assert.equal(lastTransfer(), undefined);
  assert.equal(storage.has('hop.push.last'), false);
});
