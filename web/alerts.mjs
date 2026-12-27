function unsupportedMessage() {
  const ios = /iPhone|iPad/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  if (ios && !navigator.standalone && !matchMedia('(display-mode: standalone)').matches) {
    return 'Во вкладке уведомления недоступны. Метки работают. В Safari открой главную Hop, выбери «Поделиться», затем «На экран „Домой“». ' +
      'Включи «Открыть как веб-приложение», если есть такой пункт. Нажми «Добавить» и запусти Hop со значка.';
  }
  return 'Браузер не поддерживает уведомления. Метки в Hop работают.';
}

export function setupAlerts(controls, { remember, recall, show }) {
  const sound = controls.sound;
  const system = controls.system;
  const supported = typeof window.Notification?.requestPermission === 'function';
  const permission = () => supported && Notification.permission;
  let context;
  let worker;
  let notification;
  let tag;

  function enabled(button) {
    return button.getAttribute('aria-checked') === 'true';
  }

  function toggle(button, value) {
    button.setAttribute('aria-checked', String(value));
    remember('hop.' + button.id, String(value));
  }

  function settings() {
    sound.disabled = !window.AudioContext;
    system.disabled = !supported || permission() === 'denied';
    sound.setAttribute('aria-checked', String(!sound.disabled && recall('hop.sound') === 'true'));
    system.setAttribute('aria-checked', String(permission() === 'granted' && recall('hop.system') === 'true'));
    controls['alert-info'].textContent = !supported ? unsupportedMessage()
      : permission() === 'denied' ? 'Уведомления заблокированы в настройках браузера. Метки в Hop работают.'
      : 'Оставь Hop открытым. В уведомлении может появиться имя файла. Если браузер приостановит Hop, ты увидишь изменения после возврата.';
  }

  function unlock() {
    if (!enabled(sound)) return;
    try { context ??= new AudioContext(); }
    catch { toggle(sound, false); return; }
    if (context.state === 'suspended') void context.resume().catch(() => {});
  }

  function chime() {
    if (!enabled(sound) || context?.state !== 'running') return;
    const oscillator = context.createOscillator();
    const gain = context.createGain();
    const start = context.currentTime;
    oscillator.frequency.value = 740;
    gain.gain.setValueAtTime(0, start);
    gain.gain.linearRampToValueAtTime(.055, start + .012);
    gain.gain.exponentialRampToValueAtTime(.0001, start + .24);
    oscillator.connect(gain).connect(context.destination);
    oscillator.start();
    oscillator.stop(start + .25);
  }

  function clear() {
    if (tag) worker?.postMessage({ tag });
    notification?.close();
    notification = tag = undefined;
  }

  async function prepare() {
    if (!('serviceWorker' in navigator)) return;
    try {
      await navigator.serviceWorker.register('./notify-sw.js');
      worker = (await navigator.serviceWorker.ready).active;
    } catch { /* Some desktop browsers allow only page notifications. */ }
  }

  settings();
  if (enabled(system)) void prepare();
  controls['alerts-open'].addEventListener('click', settings);
  window.addEventListener('storage', event => {
    if (event.key && !['hop.sound', 'hop.system'].includes(event.key)) return;
    settings();
    if (!enabled(system)) clear();
    else if (!worker) void prepare();
  });
  document.addEventListener('pointerdown', unlock);
  document.addEventListener('keydown', unlock);
  sound.addEventListener('click', () => {
    toggle(sound, !enabled(sound));
    unlock();
    if (context) void context.resume().then(chime).catch(() => {});
  });
  system.addEventListener('click', async () => {
    if (enabled(system)) {
      toggle(system, false);
      clear();
      return;
    }
    system.disabled = true;
    try {
      if (permission() !== 'granted') await Notification.requestPermission();
      toggle(system, permission() === 'granted');
      if (enabled(system)) await prepare();
    } catch { toggle(system, false); }
    finally { settings(); }
  });
  navigator.serviceWorker?.addEventListener('message', event => {
    if (tag && event.data?.show === tag) show();
  });
  window.addEventListener('pagehide', clear);
  window.addEventListener('pageshow', settings);
  return {
    clear,
    announce(title, background) {
      chime();
      if (!background || !enabled(system) || permission() !== 'granted') return;
      clear();
      tag = crypto.randomUUID();
      try {
        if (worker) worker.postMessage({ tag, title });
        else {
          notification = new Notification(title, { silent: true, tag });
          notification.onclick = () => { window.focus(); show(); };
        }
      } catch { /* In-app indicators remain available. */ }
    },
  };
}
