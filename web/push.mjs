// ADR 009. Only the installed Apple web app uses server push. Other browsers
// keep their existing local notifications and do not share a subscription.
export function usesApplePush() {
  const apple = /iPhone|iPad/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  return apple && (navigator.standalone || matchMedia('(display-mode: standalone)').matches) &&
    'serviceWorker' in navigator && 'PushManager' in window;
}

// Only this installed app can resume the last saved publication. Never pass
// the reading secret to the worker or include it in a subscription request.
const last = 'hop.push.last';
function rememberTransfer(target) {
  try {
    if (!target?.access || !(target.expiresAt > Date.now())) localStorage.removeItem(last);
    else {
      const { id, secret } = target.access;
      localStorage.setItem(last, JSON.stringify({ id, secret, expiresAt: target.expiresAt }));
    }
  } catch { /* Without device storage, opening by code remains available. */ }
}

export function lastTransfer() {
  if (!usesApplePush()) return;
  try {
    const saved = JSON.parse(localStorage.getItem(last));
    if (Notification.permission === 'granted' && localStorage.getItem('hop.system') === 'true' &&
        saved?.expiresAt > Date.now() && /^[a-f0-9]{64}$/.test(saved.id) &&
        /^[a-f0-9]{64}$/.test(saved.secret)) return { id: saved.id, secret: saved.secret };
  } catch { /* Discard malformed state. */ }
  rememberTransfer(null);
}

async function post(path, body, credential) {
  const response = await fetch('./api/v1/push/' + path, {
    method: 'POST', keepalive: path !== 'subscribe', signal: AbortSignal.timeout(10000),
    headers: { 'content-type': 'application/json', ...(credential && { authorization: 'Bearer ' + credential }) },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Object.assign(Error('Push request failed'), { status: response.status });
}

async function bounded(promise) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DOMException('Timed out', 'TimeoutError')), 15000);
  });
  try { return await Promise.race([promise, timeout]); }
  finally { clearTimeout(timer); }
}

async function serverKey() {
  const response = await fetch('./api/v1/push/key', { signal: AbortSignal.timeout(10000) });
  if (!response.ok) throw Error('Push unavailable');
  const { key } = await response.json();
  return Uint8Array.from(atob(key.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
}

async function worker() {
  const registration = await navigator.serviceWorker.register('./notify-sw.js', { updateViaCache: 'none' });
  return registration.active ? registration : navigator.serviceWorker.ready;
}

function failure(stage, error) {
  if (stage === 'apple') {
    if (error.name === 'TimeoutError') return 'Служба уведомлений Apple не ответила. Смени сеть и попробуй ещё раз.';
    if (error.name === 'NotAllowedError') return 'Проверь разрешение на уведомления для Hop в настройках iPhone или iPad.';
    if (error.name === 'InvalidStateError') return 'Подписка устарела. Закрой Hop и запусти со значка ещё раз.';
    return 'Не удалось получить подписку у Apple. Проверь подключение к сети и повтори попытку.';
  }
  if (stage === 'worker') return 'Не удалось запустить фоновую службу Hop. Закрой приложение и открой со значка.';
  if (stage === 'key') return 'Не удалось получить ключ уведомлений Hop. Проверь интернет и повтори попытку.';
  if (error.status === 403 || error.status === 404) return 'Проверь доступ к передаче. Открой её заново и включи уведомления.';
  if (error.status === 429) return 'Слишком много попыток. Включи уведомления через минуту.';
  return 'Не удалось сохранить подписку в Hop. Попробуй ещё раз. Метки в Hop работают.';
}

export function setupPush(changed) {
  let key;
  let registration;
  let target;
  let active;
  let attempt;
  let errorMessage = '';

  function warm() {
    key ??= serverKey().catch(() => { key = undefined; return null; });
    registration ??= bounded(worker()).catch(() => { registration = undefined; return null; });
  }

  function state(binding, options) {
    return post('state', { endpoint: binding.subscription.endpoint, watch: binding.watch, ...options });
  }

  function detach() {
    rememberTransfer(null);
    attempt = undefined;
    const previous = active;
    active = undefined;
    if (previous) void state(previous, { remove: true }).catch(() => {});
  }

  async function connect(explicit) {
    if (!target || (!explicit && Notification.permission !== 'granted')) return;
    const current = target;
    const marker = {};
    attempt = marker;
    errorMessage = '';
    let stage = 'key';
    changed();
    try {
      warm();
      const bytes = await key;
      if (!bytes) throw Error();
      stage = 'worker';
      // On recent iOS the root worker and the installed window share the subscription.
      const direct = new URL('./', location.href).pathname === '/' && window.pushManager;
      const manager = direct || (await registration)?.pushManager;
      if (!manager) throw Error();
      if (attempt !== marker) return;
      stage = 'apple';
      const subscription = await bounded(explicit
        ? manager.subscribe({ applicationServerKey: bytes, userVisibleOnly: true })
        : manager.getSubscription());
      if (attempt !== marker || !subscription) return;
      stage = 'save';
      const watch = crypto.randomUUID().replaceAll('-', '');
      const background = document.hidden;
      const binding = { watch, subscription };
      await post('subscribe', {
        watch, subscription: subscription.toJSON(), background,
        ...(current.pair ? { pair: true } : { locator: current.locator }),
      }, current.credential);
      if (attempt !== marker) {
        await state(binding, { remove: true });
        return;
      }
      active = binding;
      rememberTransfer(target);
      bindWorker();
      if (document.hidden !== background) visibility();
    } catch (error) {
      if (attempt === marker) errorMessage = failure(stage, error);
    } finally {
      if (attempt === marker) {
        attempt = undefined;
        changed();
      }
    }
  }

  async function bindWorker() {
    const ready = await registration;
    if (active) ready?.active?.postMessage({ bind: active.watch });
  }

  function visibility(event) {
    const current = active;
    if (!current) return;
    const background = document.hidden || event?.type === 'pagehide';
    void state(current, { background }).catch(error => {
      if (active !== current) return;
      if (background && !document.hidden) return;
      errorMessage = failure('save', error);
      detach();
      changed();
    });
  }

  navigator.serviceWorker.addEventListener('controllerchange', bindWorker);
  document.addEventListener('visibilitychange', visibility);
  window.addEventListener('pagehide', visibility);
  window.addEventListener('pageshow', visibility);
  return {
    get enabled() { return Boolean(active); },
    get busy() { return Boolean(attempt); },
    get error() { return errorMessage; },
    matches(watch) { return active && active.watch === watch; },
    transfer(next, enabled) {
      if (!next) rememberTransfer(null);
      if (target?.locator === next?.locator && target?.credential === next?.credential &&
          target?.pair === next?.pair) {
        if (active && target?.expiresAt !== next?.expiresAt) rememberTransfer(next);
        target = next;
        return;
      }
      detach();
      target = next;
      errorMessage = '';
      if (target) {
        warm();
        if (enabled) void connect(false);
      }
      changed();
    },
    enable: () => connect(true),
    async disable() {
      const previous = active;
      detach();
      errorMessage = '';
      if (previous) await bounded(previous.subscription.unsubscribe()).catch(() => {});
      changed();
    },
  };
}

export function wakePair(credential, kind) {
  if (credential && kind !== 'none') void post('wake', { kind }, credential).catch(() => {});
}
