// ADR 009. Only the installed Apple web app uses server push. Other browsers
// keep their existing local notifications and do not share a subscription.
export function usesApplePush() {
  const apple = /iPhone|iPad/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  return apple && (navigator.standalone || matchMedia('(display-mode: standalone)').matches) &&
    'serviceWorker' in navigator && 'PushManager' in window;
}

async function post(path, body, credential) {
  const response = await fetch('./api/v1/push/' + path, {
    method: 'POST', keepalive: true, signal: AbortSignal.timeout(10000),
    headers: { 'content-type': 'application/json', ...(credential && { authorization: 'Bearer ' + credential }) },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw Error('Push request failed');
}

async function prepare() {
  const [response] = await Promise.all([
    fetch('./api/v1/push/key', { signal: AbortSignal.timeout(10000) }),
    navigator.serviceWorker.register('./notify-sw.js', { updateViaCache: 'none' }),
  ]);
  if (!response.ok) throw Error('Push unavailable');
  const { key } = await response.json();
  const bytes = Uint8Array.from(atob(key.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0));
  const registration = await navigator.serviceWorker.ready;
  return { registration, bytes };
}

export function setupPush(changed) {
  let preparation;
  let target;
  let active;
  let attempt;
  let failed = false;

  function warm() {
    return preparation ??= prepare().catch(error => { preparation = undefined; throw error; });
  }

  function state(binding, options) {
    return post('state', { endpoint: binding.subscription.endpoint, watch: binding.watch, ...options });
  }

  function detach() {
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
    failed = false;
    changed();
    try {
      const { registration, bytes } = await warm();
      if (attempt !== marker) return;
      const manager = registration.pushManager;
      const subscription = explicit
        ? await manager.subscribe({ applicationServerKey: bytes, userVisibleOnly: true })
        : await manager.getSubscription();
      if (attempt !== marker || !subscription) return;
      const watch = crypto.randomUUID().replaceAll('-', '');
      const background = document.hidden;
      const binding = { watch, subscription, registration };
      await post('subscribe', {
        watch, subscription: subscription.toJSON(), background,
        ...(current.pair ? { pair: true } : { locator: current.locator }),
      }, current.credential);
      if (attempt !== marker) {
        await state(binding, { remove: true });
        return;
      }
      active = binding;
      bindWorker();
      if (document.hidden !== background) visibility();
    } catch {
      if (attempt === marker) failed = true;
    } finally {
      if (attempt === marker) {
        attempt = undefined;
        changed();
      }
    }
  }

  function bindWorker() {
    if (active) active.registration.active?.postMessage({ bind: active.watch });
  }

  function visibility(event) {
    const current = active;
    if (!current) return;
    const background = document.hidden || event?.type === 'pagehide';
    void state(current, { background }).catch(() => {
      if (active !== current) return;
      if (background && !document.hidden) return;
      failed = true;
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
    get failed() { return failed; },
    matches(watch) { return active && active.watch === watch; },
    transfer(next, enabled) {
      if (target?.locator === next?.locator && target?.credential === next?.credential &&
          target?.pair === next?.pair) return;
      detach();
      target = next;
      failed = false;
      if (target) {
        void warm().catch(() => {});
        if (enabled) void connect(false);
      }
      changed();
    },
    enable: () => connect(true),
    async disable() {
      const previous = active;
      detach();
      failed = false;
      if (previous) await previous.subscription.unsubscribe().catch(() => {});
      changed();
    },
  };
}

export function wakePair(credential, kind) {
  if (credential && kind !== 'none') void post('wake', { kind }, credential).catch(() => {});
}
