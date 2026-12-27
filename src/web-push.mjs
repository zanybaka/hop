// ADR 009. A browser supplies the endpoint, so only contact Apple's Web Push service.
import { createCipheriv, createECDH, createPrivateKey, createPublicKey, ECDH, generateKeyPairSync,
  hkdfSync, randomBytes, sign } from 'node:crypto';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

export function validEndpoint(value) {
  return typeof value === 'string' && /^https:\/\/web\.push\.apple\.com\/[A-Za-z0-9_-]{16,1024}$/.test(value);
}

export function validKeys(keys) {
  if (typeof keys?.auth !== 'string' || typeof keys.p256dh !== 'string' ||
      !/^[\w-]{22}$/.test(keys.auth) || !/^[\w-]{87}$/.test(keys.p256dh)) return false;
  try {
    const point = Buffer.from(keys.p256dh, 'base64url');
    return point[0] === 4 && ECDH.convertKey(point, 'prime256v1').equals(point);
  } catch { return false; }
}

function signingKey(directory) {
  const path = join(directory, 'push-key.pem');
  try { return createPrivateKey(readFileSync(path)); }
  catch (error) {
    if (error.code !== 'ENOENT') throw error;
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    writeFileSync(path, privateKey.export({ type: 'pkcs8', format: 'pem' }), { flag: 'wx', mode: 0o600 });
    return privateKey;
  } finally {
    chmodSync(path, 0o600);
  }
}

// RFC 8291 §3.4 and RFC 8188: a fresh ECDH key for a single, padded final record.
function encrypt({ auth, p256dh }, message) {
  const peer = Buffer.from(p256dh, 'base64url');
  const ephemeral = createECDH('prime256v1');
  const sender = ephemeral.generateKeys();
  const info = Buffer.concat([Buffer.from('WebPush: info\0'), peer, sender]);
  const ikm = hkdfSync('sha256', ephemeral.computeSecret(peer), Buffer.from(auth, 'base64url'), info, 32);
  const salt = randomBytes(16);
  const key = hkdfSync('sha256', ikm, salt, 'Content-Encoding: aes128gcm\0', 16);
  const nonce = hkdfSync('sha256', ikm, salt, 'Content-Encoding: nonce\0', 12);
  const cipher = createCipheriv('aes-128-gcm', key, nonce);
  const header = Buffer.alloc(5);
  header.writeUInt32BE(4096);
  header[4] = sender.length;
  const data = Buffer.alloc(512);
  const json = Buffer.from(JSON.stringify(message));
  if (json.length >= data.length) throw Error('Push message too large');
  json.copy(data);
  data[json.length] = 2;
  return Buffer.concat([salt, header, sender, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');

export function applePush(directory, origin, request = fetch) {
  const key = signingKey(directory);
  const { x, y } = createPublicKey(key).export({ format: 'jwk' });
  const point = Buffer.concat([Buffer.of(4), Buffer.from(x, 'base64url'), Buffer.from(y, 'base64url')]);
  const publicKey = point.toString('base64url');
  return {
    publicKey,
    async send(subscription, kind, ttl) {
      if (!validEndpoint(subscription.endpoint)) throw Error('Invalid push destination');
      const aud = new URL(subscription.endpoint).origin;
      const exp = Math.floor(Date.now() / 1000) + 3600;
      const token = encode({ typ: 'JWT', alg: 'ES256' }) + '.' + encode({ aud, exp, sub: origin });
      const signature = sign('sha256', Buffer.from(token), { key, dsaEncoding: 'ieee-p1363' });
      // Declarative Web Push can display this even when iOS cannot run the worker.
      // Older workers read the same kind and watch from the top level.
      const title = kind === 'file' ? 'Новый файл в Hop'
        : kind === 'text' ? 'Новый текст в Hop' : 'Обновление в Hop';
      const message = {
        web_push: 8030, notification: {
          title, navigate: origin + (kind === 'file' ? '/#push-file' : '/#push-text'), tag: 'hop-push', lang: 'ru',
        },
        kind, watch: subscription.watch,
      };
      const response = await request(subscription.endpoint, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
        headers: {
          authorization: 'vapid t=' + token + '.' + signature.toString('base64url') + ', k=' + publicKey,
          'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream',
          ttl: String(ttl), urgency: 'high',
        },
        body: encrypt(subscription, message),
      });
      await response.body?.cancel();
      return response.status;
    },
  };
}
