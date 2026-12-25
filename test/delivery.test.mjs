import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as pause } from 'node:timers/promises';
import { startServer } from '../src/server.mjs';
import { newTransfer } from '../src/envelope.mjs';
import { HOUR } from '../src/expiry.mjs';
import { createPairing } from '../src/pairing.mjs';
import { changes } from '../web/updates.mjs';

test('progress, passive receipts and download clicks are bounded by the current publication', async t => {
  let now = 100_000;
  const dir = await mkdtemp(join(tmpdir(), 'hop-delivery-'));
  const server = await startServer(dir, { now: () => now, diskHeadroom: 0 });
  t.after(async () => { await server.close(); await rm(dir, { recursive: true }); });
  const url = server.origin + '/api/v1/';
  const { id, secret } = newTransfer();
  const auth = { authorization: 'Bearer ' + secret };
  const path = url + 'records/' + id;
  const post = (url, body, headers = {}) => fetch(url, { method: 'POST', headers, body: JSON.stringify(body) });
  const reserve = async (version, track = true) => {
    const response = await post(url + 'reservations', { id, version, bytes: 42, hasFiles: true, track }, auth);
    assert.equal(response.status, 201);
    return url + 'uploads/' + (await response.json()).token;
  };
  const put = async address => {
    const response = await fetch(address, { method: 'PUT', body: new Uint8Array(42) });
    assert.equal(response.status, 201);
    return response.json();
  };
  const status = async () => (await fetch(url + 'exchange/' + id, { headers: auth })).json();
  const progress = async () => (await fetch(path, { method: 'HEAD' })).headers.has('x-hop-uploading');
  const read = async () => {
    const response = await fetch(path);
    await response.arrayBuffer();
    return url + 'receipts/' + response.headers.get('x-hop-receipt');
  };
  // The last byte can reach this process before the server marks the read complete. Until then the
  // receipt answers 409 and stays valid.
  const confirm = async (address, headers) => {
    for (let attempt = 0; ; attempt += 1) {
      const response = await post(address, {}, headers);
      if (response.status !== 409 || attempt === 200) return response;
      await pause(5);
    }
  };
  const receipt = async (address, headers = {}) => confirm(address, { 'x-hop-delivery': 'passive', ...headers });
  const download = ticket => post(path + '/download', { ticket });
  await put(await reserve(0, false));
  assert.equal((await status()).delivery, undefined);
  const canceled = await reserve(1);
  assert.equal(await progress(), true);
  assert.equal((await status()).uploading, true);
  await fetch(canceled, { method: 'DELETE' });
  assert.equal(await progress(), false);
  await reserve(1);
  now += 31_000;
  assert.equal(await progress(), false);
  await put(await reserve(1));
  assert.equal((await status()).delivery, 'sent');
  const saved = await (await confirm(await read())).json();
  now += 1000;
  assert.equal((await (await receipt(await read(), auth)).json()).download, undefined);
  assert.equal((await status()).delivery, 'sent');
  const first = await read();
  const { download: ticket } = await (await receipt(first)).json();
  assert.ok(ticket);
  assert.equal((await receipt(first)).status, 404);
  assert.equal((await status()).delivery, 'received');
  assert.equal((await download('bad')).status, 404);
  assert.equal((await download(ticket)).status, 200);
  assert.equal((await download(ticket)).status, 200);
  await receipt(await read());
  assert.equal((await status()).delivery, 'download');
  assert.equal((await status()).expiresAt, saved.expiresAt);
  const stale = await read();
  await put(await reserve(2));
  assert.equal((await receipt(stale)).status, 404);
  assert.equal((await download(ticket)).status, 404);
  assert.equal((await status()).delivery, 'sent');
  const latest = await (await receipt(await read())).json();
  now += HOUR;
  assert.equal((await download(latest.download)).status, 404);
});

test('pair download clocks are monotone, one-way and require approval', () => {
  const pairing = createPairing();
  const { owner, invitation } = pairing.offer();
  const { recipient } = pairing.join(invitation);
  assert.throws(() => pairing.download(recipient, 1));
  pairing.decide(owner, 'approved');
  assert.throws(() => pairing.download(recipient, -1));
  pairing.download(recipient, 3);
  pairing.download(recipient, 2);
  assert.equal(pairing.takeRelay(owner).downloaded, 3);
  assert.equal(pairing.takeRelay(recipient).downloaded, undefined);
});

test('file changes include replacements with the same name, count and size', async () => {
  const version = value => ({ text: '', files: [{ name: 'test', blob: new Blob([value]) }] });
  assert.deepEqual((await changes(version('abc'), version('abc'))).files, []);
  assert.deepEqual((await changes(version('abc'), version('abd'))).files, [0]);
  assert.equal((await changes(version('abc'), { text: '', files: [] })).removed, true);
});
