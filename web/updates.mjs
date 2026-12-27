import { setupAlerts } from './alerts.mjs';

const sizeFormat = new Intl.NumberFormat('ru', { maximumFractionDigits: 2 });
const downloadActions = new WeakMap();

export function attachment(file, urls) {
  const item = document.createElement(urls ? 'a' : 'span');
  item.className = 'attachment';
  const bytes = file.blob.size;
  const unit = bytes >= 1e6 ? [1e6, ' МБ'] : bytes >= 1e3 ? [1e3, ' КБ'] : [1, ' Б'];
  const detail = document.createElement('small');
  detail.textContent = sizeFormat.format(bytes / unit[0]) + unit[1];
  item.append(file.name, detail);
  if (urls) {
    item.href = URL.createObjectURL(file.blob);
    urls.push(item.href);
    item.download = file.name;
    const action = document.createElement('span');
    action.className = 'download';
    action.textContent = 'Скачать';
    detail.prepend(action, ' · ');
    item.addEventListener('click', event => {
      if (!event.defaultPrevented) downloadActions.get(file)?.();
    });
  }
  return item;
}

export function bindDownloads(content, action) {
  if (action) for (const file of content.files) downloadActions.set(file, action);
}

async function sameFile(a, b) {
  if (!a || a.name !== b.name || a.blob.size !== b.blob.size) return false;
  if (a.blob === b.blob) return true;
  // Same name and size can hide a replacement. Bound the temporary allocations.
  const chunk = 256 * 1024;
  for (let i = 0; i < a.blob.size; i += chunk) {
    const [left, right] = await Promise.all([a, b].map(async file =>
      new Uint8Array(await file.blob.slice(i, i + chunk).arrayBuffer())));
    if (!left.every((byte, index) => byte === right[index])) return false;
  }
  return true;
}

export async function changes(previous, content) {
  const files = [];
  for (const [index, file] of content.files.entries()) {
    // The previous local file may have disappeared from its provider after sending.
    if (!await sameFile(previous.files[index], file).catch(() => false)) files.push(index);
  }
  return { text: previous.text !== content.text, files, removed: content.files.length < previous.files.length };
}

function dialog(controls, name, opener) {
  const panel = controls[name + '-dialog'];
  controls[name + '-close'].addEventListener('click', () => panel.close());
  panel.addEventListener('close', () => {
    if (opener.getClientRects().length) opener.focus({ preventScroll: true });
  });
  panel.addEventListener('keydown', event => {
    if (event.key !== 'Tab') return;
    const fields = [...panel.querySelectorAll('button:enabled, a')].filter(field => field.getClientRects().length);
    const index = fields.indexOf(document.activeElement);
    event.preventDefault();
    fields[(index + (event.shiftKey ? -1 : 1) + fields.length) % fields.length]?.focus();
  });
  return panel;
}

export function setupUpdates(c, { selectView, copy, report, remember, recall, refresh }) {
  const title = document.title;
  const unseen = new Map();
  const previewUrls = [];
  const button = c['show-update'];
  const preview = dialog(c, 'incoming', button);
  const alerts = setupAlerts(c, { remember, recall, show, refresh });
  const preferences = dialog(c, 'alerts', c['alerts-open']);
  const background = () => document.hidden || !document.hasFocus();
  const mobile = matchMedia('(max-width: 730px)');
  let pending;
  let displayed;
  let progress;
  let sent;
  let queued = false;
  const labels = { text: 'Текст', files: 'Файлы' };

  function flash(element) {
    if (!element) return;
    element.classList.add('fresh');
    setTimeout(() => element.classList.remove('fresh'), 2000);
  }

  function sync() {
    const active = !background() && !document.querySelector('dialog[open]');
    for (const name of Object.keys(labels)) {
      const tab = c['view-' + name];
      if (active && !pending && unseen.has(name) && (!mobile.matches || c.workspace.dataset.view === name)) {
        const indexes = unseen.get(name);
        if (name === 'text') flash(c.draft.hidden ? c['read-text'] : c.draft);
        else if (!indexes.length) flash(c['files-title'].parentElement);
        else for (const i of indexes) flash((c.draft.hidden ? c['received-files'] : c['draft-files']).children[i]);
        unseen.delete(name);
      }
      tab.toggleAttribute('data-new', unseen.has(name));
      if (unseen.has(name)) tab.setAttribute('aria-label', labels[name] +
        (name === 'files' ? ', ' + c['file-count'].textContent : '') + ', есть обновление');
      else tab.removeAttribute('aria-label');
    }
    button.hidden = !pending && (!unseen.size || !mobile.matches);
    if (!unseen.size) document.title = title;
    else if (background()) document.title = '● Новое в Hop';
    if (!unseen.size) alerts.clear();
    if (queued && active) show();
  }

  function show() {
    queued = Boolean(document.querySelector('dialog[open]'));
    if (queued) return;
    if (pending) {
      displayed = pending;
      c['incoming-text'].textContent = displayed.text || (displayed.files.length ? '' : 'Текст и файлы удалены.');
      c['incoming-copy'].hidden = !displayed.text;
      c['incoming-status'].textContent = '';
      c['incoming-files'].replaceChildren(...displayed.files.map(file => {
        const li = document.createElement('li');
        li.append(attachment(file, previewUrls));
        return li;
      }));
      preview.showModal();
      unseen.clear();
      sync();
    } else if (unseen.size && mobile.matches) {
      const name = unseen.has('files') ? 'files' : 'text';
      selectView(name);
      c['view-' + name].focus();
    }
  }

  c['alerts-open'].addEventListener('click', () => preferences.showModal());
  button.addEventListener('click', show);
  c['incoming-copy'].addEventListener('click', () => {
    void copy(displayed.text, 'Текст скопирован.', text => { c['incoming-status'].textContent = text; });
  });
  preview.addEventListener('close', () => {
    for (const url of previewUrls.splice(0)) URL.revokeObjectURL(url);
    c['incoming-files'].replaceChildren();
    c['incoming-text'].textContent = '';
    displayed = undefined;
  });
  for (const event of ['focus', 'blur', 'resize']) window.addEventListener(event, sync);
  document.addEventListener('visibilitychange', sync);
  document.addEventListener('close', sync, true);

  function reset() {
    queued = false;
    pending = progress = sent = undefined;
    unseen.clear();
    sync();
  }

  function sending(active, file = true) {
    if (active && !progress) {
      progress = file ? 'Идёт передача файла…' : 'Идёт передача…';
      report(progress);
    } else if (!active && progress) {
      if (c.status.textContent === progress) report('Передача прервана.');
      progress = undefined;
    }
  }

  function delivered(stage, dirty) {
    if (!sent || !['received', 'download'].includes(stage) || stage === sent || sent === 'download') return;
    sent = stage;
    const message = stage === 'download' ? 'Начато скачивание.' : 'Получено на другом устройстве.';
    report(message + (dirty ? ' Есть неотправленные изменения.' : ''));
  }

  function receive(content, change, conflict) {
    const { text, files, removed } = change;
    sent = progress = undefined;
    pending = conflict ? content : undefined;
    if (text) unseen.set('text', []);
    if (files.length || removed) unseen.set('files', files);
    const message = files.length === 1 && text && content.text ? 'Текст и файл получены.'
      : files.length && text && content.text ? 'Текст и файлы получены.'
      : files.length === 1 ? 'Файл получен.' : files.length ? 'Файлы получены.'
      : text && content.text ? 'Текст получен.' : 'Передача обновлена.';
    report(message + (conflict ? ' Черновик сохранён.' : ''));
    sync();
    if (files.length || removed || text) {
      const name = content.files[files[0]]?.name;
      alerts.announce(files.length === 1 ? 'Получен файл' + (name ? ' ' + name : '')
        : files.length ? 'Получены файлы' : text && content.text ? 'Получен текст' : 'Передача обновлена', background());
    }
  }

  return {
    reset, sync, receive, sending, delivered, transfer: alerts.transfer,
    startSend() { sent = undefined; },
    sent() { reset(); sent = 'sent'; },
  };
}
