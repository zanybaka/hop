import { newTransfer, parseTransferLink, transferLink } from './src/envelope.mjs';
import { compareRevision, openRevision, sealRevision } from './src/direct-revision.mjs';
import { createPublication, publishPublication, readPublication, inspectPublication, saveCheckpoint,
  claimWriter, claimShared, prepareShare, sharedLink, exchangeSettings, readWriterLink, prepareContinuation, saveContinuation,
  enrollRotationKey, rotatePublication } from './src/publication.mjs';
import { createRotationKeyPair, openRotationAccess, sealRotationAccess } from './src/rotation-client.mjs';
import { parseInvitationLink } from './src/pairing-client.mjs';
import { normalizeCode } from './src/short-code-crypto.mjs';
import { registerShortCode, resolveOpenCode, ShortCodeError } from './src/short-code.mjs';
import { createEditorState, editDraft, prepareSend, receiveVersion } from './src/editor-state.mjs';
import { PeerWriteDenied } from './src/local-channel.mjs';
import { qrImage } from './qr.mjs';
import { attachment, bindDownloads, changes, setupUpdates } from './updates.mjs';
import { lastTransfer, wakePair } from './push.mjs';
import { setupPairing } from './pair.mjs';

const controls = Object.fromEntries(Array.from(document.querySelectorAll('[id]'), node => [node.id, node]));
const editor = controls.draft;
const sharePanel = controls['share-dialog'];
const originPage = new URL(location.pathname, location.origin);
const expiryFormat = new Intl.DateTimeFormat('ru', { dateStyle: 'medium', timeStyle: 'short' });
const drafts = new Map();
let session;
let files = [];
let readFiles = [];
let downloads = [];
let busy = false;
let revision = 0;
let savedRevision = 0;
let generation = 0;
let qrGeneration = 0;
let qrUrl;
let shareTarget;
let peer;
const exchangeDialog = controls['exchange-dialog'];
const writable = current => Boolean(current?.pairOwner || current?.owner || current?.writer && current.canWrite);
const writerKey = id => 'hop.writer.' + id;
const groupFor = current => current.stableId ?? current.access.id;
const groupKey = locator => 'hop.group.' + locator;
const rotationKey = (group, owner) => 'hop.rotation.' + (owner ? 'owner.' : 'writer.') + group;
const enrolling = new Map();
let polling;
let conflictVersion;
let revocation;
const compose = () => ({ text: editor.value, files: Array.from(files) });

const updates = setupUpdates(controls, { selectView, copy, report, remember, recall, refresh: refreshExchange });

function remember(key, value) {
  try { localStorage.setItem(key, value); } catch { /* Storage may be disabled. */ }
}

function recall(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}

function ownerKey(id) {
  return 'hop.owner.' + id;
}

function localRotationKey(group, owner) {
  try { return JSON.parse(recall(rotationKey(group, owner))); }
  catch { return null; }
}

async function rotationKeyFor(group, credential, owner) {
  const key = rotationKey(group, owner);
  if (enrolling.has(key)) return enrolling.get(key);
  const task = async () => {
    const stored = localRotationKey(group, owner);
    if (stored?.credential === credential) return stored;
    const candidate = stored ?? await createRotationKeyPair();
    remember(key, JSON.stringify(candidate));
    if (!localRotationKey(group, owner)) throw Error('Browser storage is unavailable');
    await enrollRotationKey(group, credential, candidate.publicKey);
    const ready = { ...candidate, credential };
    remember(key, JSON.stringify(ready));
    return ready;
  };
  const pending = navigator.locks.request(key, task);
  enrolling.set(key, pending);
  try { return await pending; }
  finally { enrolling.delete(key); }
}

const shortCodeKey = id => 'hop.short-code.' + id;

function reportAt(id, text = '', error = false) {
  controls[id].textContent = text;
  controls[id].toggleAttribute('data-error', error);
  if (id === 'open-status') controls['open-url'].setAttribute('aria-invalid', String(error));
}

function report(text = '', error = false) {
  reportAt(controls.workspace.hidden ? 'open-status' : 'status', text, error);
}

function buttonIcon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  svg.classList.add('icon');
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', '#i-' + name);
  svg.append(use);
  return svg;
}

function explain(error) {
  if (error?.status === 404 && error.operation === 'upload') {
    return 'Загрузка прервалась. Попробуй отправить ещё раз.';
  }
  if (error?.name === 'NotReadableError' || error?.name === 'NotFoundError') {
    return 'Не удалось прочитать файл. Убери его и добавь копию с устройства.';
  }
  switch (error?.status) {
    case 404: return 'Передача не найдена или срок истёк. Проверь ссылку.';
    case 410: return 'Срок передачи истёк.';
    case 429: return 'Слишком много попыток. Подожди и попробуй ещё раз.';
    case 507: return 'Хранилище заполнено. Повтори позже.';
    case 413: return 'Передача слишком большая. Уменьши объём текста или файлов.';
    case 409: return 'Передача уже обновилась. Скопируй черновик и открой актуальную версию.';
    case 401:
    case 403: return 'Право на отправку недоступно. Создай новую передачу.';
    default:
      if (error?.name === 'OperationError') return 'Не удалось расшифровать передачу. Проверь полную ссылку.';
      return 'Не удалось обратиться к передаче. Проверь соединение и попробуй ещё раз.';
  }
}

function lock(value) {
  busy = value;
  for (const id of ['create', 'send', 'home-button']) controls[id].disabled = value;
  controls['open-form'].querySelector('button').disabled = value;
  renderMode(session?.mode);
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  controls.theme.setAttribute('aria-pressed', String(theme === 'dark'));
  controls.theme.querySelector('use').setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
  remember('hop.theme', theme);
}
applyTheme(recall('hop.theme') ?? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'));
controls.theme.addEventListener('click', () => {
  applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
});

const flightToggle = controls['flight-toggle'];
flightToggle.addEventListener('click', () => {
  const paused = controls.home.toggleAttribute('data-paused');
  const label = paused ? 'Продолжить анимацию' : 'Приостановить анимацию';
  flightToggle.setAttribute('aria-label', label);
  flightToggle.title = label;
  flightToggle.querySelector('path').setAttribute('d', paused ? 'M7 4L19 12L7 20Z' : 'M8 5v14M16 5v14');
});
const diagram = document.querySelector('.diagram');
new IntersectionObserver(([entry]) => {
  diagram.toggleAttribute('data-offscreen', !entry.isIntersecting);
}).observe(diagram);
document.addEventListener('visibilitychange', () => {
  diagram.toggleAttribute('data-background', document.hidden);
});

function showExpiry() {
  if (session) {
    updates.transfer(session.revoked || session.expired || session.expiresAt <= Date.now() ? null : session.direct
      ? { pair: true, credential: session.pairToken }
      : { locator: session.access.id, credential: session.owner ?? session.writer,
        access: session.access, expiresAt: session.expiresAt });
  }
  const time = controls.expires;
  if (!session?.expiresAt) {
    time.hidden = true;
    return;
  }
  const minutes = Math.max(0, Math.ceil((session.expiresAt - Date.now()) / 60_000));
  time.dateTime = new Date(session.expiresAt).toISOString();
  time.title = 'До ' + expiryFormat.format(session.expiresAt);
  time.textContent = minutes > 0 ? 'Осталось ' + new Intl.NumberFormat('ru', {
    style: 'unit', unit: minutes >= 60 ? 'hour' : 'minute', unitDisplay: 'long',
  }).format(minutes >= 60 ? Math.ceil(minutes / 60) : minutes) : 'Срок истёк';
  time.hidden = false;
}
setInterval(showExpiry, 30_000);

function clearDownloads() {
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads = [];
}

function showFiles(editable) {
  clearDownloads();
  const selected = editable ? files : readFiles;
  controls['file-count'].textContent = selected.length;
  const list = editable ? controls['draft-files'] : controls['received-files'];
  const other = editable ? controls['received-files'] : controls['draft-files'];
  other.replaceChildren();
  other.hidden = true;
  list.hidden = false;
  list.replaceChildren();
  for (const [index, file] of selected.entries()) {
    const item = document.createElement('li');
    item.append(attachment(file, editable && file.local && !session.direct ? null : downloads));
    if (editable) {
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'button quiet square';
      remove.append(buttonIcon('close'));
      remove.title = 'Убрать файл';
      remove.setAttribute('aria-label', 'Убрать файл ' + file.name);
      remove.addEventListener('click', () => {
        files.splice(index, 1);
        reportAt('file-status');
        ++revision;
        showFiles(true);
        (list.children[index]?.querySelector('button') ?? list.lastElementChild?.querySelector('button') ?? controls.attachments).focus();
      });
      item.append(remove);
    }
    list.append(item);
  }
  controls['drop-hint'].hidden = !editable;
  controls['no-files'].hidden = editable;
  controls['files-empty'].hidden = selected.length !== 0;
}

function showWorkspace(current, content) {
  saveDraft();
  const sameTransfer = session?.access.id === current.access.id;
  if (!sameTransfer) {
    updates.reset();
    reportAt('create-status');
    reportAt('open-status');
    reportAt('status');
    reportAt('file-status');
    reportAt('mode-status');
  }
  session = current;
  current.content = content;
  bindDownloads(content, current.download);
  controls['alerts-open'].hidden = false;
  if (current.owner && !current.direct) current.mode ??= 'read';
  controls.home.hidden = true;
  controls.workspace.hidden = false;
  controls.brand.hidden = true;
  controls['home-button'].hidden = false;
  if (!sameTransfer) selectView('text');
  controls.share.hidden = Boolean(current.revoked || (current.direct && !current.continuation));
  const editable = writable(current);
  controls['transfer-title'].textContent = current.revoked ? 'Доступ закрыт' : editable ? 'Передача' : 'Только чтение';
  controls['exchange-open'].hidden = !current.owner || Boolean(current.direct);
  renderMode(current.mode);
  conflictVersion = undefined;
  controls['send-label'].textContent = 'Отправить';
  editor.hidden = !editable;
  controls['read-text'].hidden = editable;
  controls.send.hidden = !editable;
  controls['copy-text'].hidden = false;
  controls['copy-text'].disabled = !content.text;
  controls['attach-control'].hidden = !editable;
  if (editable) {
    const unsent = drafts.get(current.access.id);
    const draft = unsent ?? content;
    editor.value = draft.text;
    controls['copy-text'].disabled = !draft.text;
    files = Array.from(draft.files);
    savedRevision = revision;
    if (unsent) ++revision;
    controls['draft-label'].htmlFor = 'draft';
  } else {
    controls['read-text'].textContent = content.text;
    controls['copy-text'].disabled = !content.text;
    controls['draft-label'].removeAttribute('for');
    readFiles = content.files;
  }
  showFiles(editable);
  showExpiry();
  if (editable && controls.workspace.dataset.view !== 'files' && sharePanel.hidden) editor.focus();
  else if (current.revoked) (content.text ? controls['copy-text'] : controls['home-button']).focus();
  else controls.share.focus();
}

function saveDraft() {
  if (!writable(session)) return;
  if (revision === savedRevision) drafts.delete(session.access.id);
  else drafts.set(session.access.id, { text: editor.value, files: Array.from(files) });
}

function showHome({ preserveHash = false } = {}) {
  saveDraft();
  peer = undefined;
  pairing.close();
  if (!sharePanel.hidden) closeShare(false);
  if (exchangeDialog.open) exchangeDialog.close();
  clearDownloads();
  updates.reset();
  updates.transfer(null);
  controls['alerts-open'].hidden = true;
  session = undefined;
  files = [];
  readFiles = [];
  editor.value = '';
  controls['read-text'].textContent = '';
  controls.attachments.value = '';
  controls['open-url'].value = '';
  controls.workspace.hidden = true;
  controls.brand.hidden = false;
  controls['home-button'].hidden = true;
  controls.share.hidden = true;
  controls.home.hidden = false;
  if (location.hash && !preserveHash) history.replaceState(null, '', originPage.href);
  reportAt('create-status');
  report();
  controls.create.focus();
}

controls['home-button'].addEventListener('click', showHome);

function selectView(view) {
  controls.workspace.dataset.view = view;
  for (const name of ['text', 'files']) controls['view-' + name].setAttribute('aria-pressed', String(view === name));
  updates.sync();
}

controls['view-text'].addEventListener('click', () => selectView('text'));
controls['view-files'].addEventListener('click', () => selectView('files'));

controls.create.addEventListener('click', async () => {
  if (busy) return;
  const request = ++generation;
  lock(true);
  reportAt('open-status');
  reportAt('create-status', 'Создаём ссылку…');
  try {
    const created = await createPublication({ text: '', files: [] });
    if (request !== generation) return;
    remember(ownerKey(created.access.id), created.owner);
    history.replaceState(null, '', transferLink(originPage, created.access));
    showWorkspace(created, { text: '', files: [] });
    report('Черновик только в этой вкладке.');
  } catch (error) {
    if (request === generation) reportAt('create-status', explain(error), true);
  } finally {
    if (request === generation) {
      lock(false);
      if (!controls.home.hidden) controls.create.focus();
    }
  }
});

async function registerRecipient(access, group, offeredWriter, shared, rejectedWriter) {
  return navigator.locks.request(rotationKey(group, false), async () => {
    const knownGroup = recall(groupKey(access.id)) ?? group;
    const claimed = recall(writerKey(knownGroup));
    if (claimed && claimed !== rejectedWriter) return { writer: claimed, stableId: knownGroup };
    const pendingKey = 'hop.claim.' + knownGroup;
    const key = rotationKey(knownGroup, false);
    const device = recall(pendingKey) ?? newTransfer().secret;
    const candidate = localRotationKey(knownGroup, false) ?? await createRotationKeyPair();
    remember(pendingKey, device);
    remember(key, JSON.stringify(candidate));
    if (!localRotationKey(knownGroup, false)) throw Error('Browser storage is unavailable');
    let stableId = knownGroup;
    try {
      if (shared) ({ id: stableId } = await claimShared(access.id, shared, device, candidate.publicKey));
      else await claimWriter(stableId, offeredWriter, device, access.id, candidate.publicKey);
    } catch (error) {
      if (error.status === 403 || shared && error.status === 507) {
        return { writer: null, stableId, full: error.status === 507 };
      }
      throw error;
    }
    remember(groupKey(access.id), stableId);
    remember(writerKey(stableId), device);
    remember(rotationKey(stableId, false), JSON.stringify({ ...candidate, credential: device }));
    try { localStorage.removeItem(pendingKey); } catch { /* Storage may be disabled. */ }
    return { writer: device, stableId };
  });
}

async function open(access, { writer: offeredWriter, code: shortCode, stableId: offeredGroup, shared } = {}) {
  peer = undefined;
  pairing.close();
  const request = ++generation;
  if (!sharePanel.hidden) closeShare(false);
  if (exchangeDialog.open) exchangeDialog.close();
  lock(true);
  report('Открываем передачу…');
  try {
    if (shortCode) {
      const resolved = await resolveOpenCode(shortCode);
      if (request !== generation) return;
      if (resolved.invitation) {
        lock(false);
        showHome();
        pairing.openCode(resolved.invitation);
        return;
      }
      const { invite, ...publication } = resolved.access;
      access = publication;
      shared = invite;
    }
    let stableId = offeredGroup ?? recall(groupKey(access.id)) ?? access.id;
    const owner = recall(ownerKey(stableId));
    let writer = owner ? null : recall(writerKey(stableId));
    let rejectedWriter;
    let settings;
    if (owner || writer) {
      try {
        settings = await exchangeSettings(stableId, owner ?? writer);
        if (settings.locator && settings.locator !== access.id) {
          const keys = localRotationKey(stableId, Boolean(owner));
          access = await openRotationAccess(stableId, settings.locator, settings.recovery, keys?.privateKey);
        }
      } catch (error) {
        if (error.status !== 403 || owner) throw error;
        rejectedWriter = writer;
        writer = null;
      }
    }
    const incoming = await readPublication(access, { notify: true, credential: owner ?? writer });
    let full;
    if ((offeredWriter || shared) && !owner && !writer) {
      ({ writer, stableId, full } = await registerRecipient(access, stableId, offeredWriter, shared, rejectedWriter));
    }
    if (writer) {
      try { settings ??= await exchangeSettings(stableId, writer); }
      catch (error) { if (error.status !== 403) throw error; writer = null; }
    }
    if (request !== generation) return;
    if (writer) {
      remember(writerKey(stableId), writer);
      void rotationKeyFor(stableId, writer, false).catch(() => {});
    }
    if (owner || writer) remember(groupKey(access.id), stableId);
    if (offeredWriter || shared || shortCode || settings?.locator === access.id) {
      history.replaceState(null, '', transferLink(originPage, access));
    }
    showWorkspace({ ...incoming, access, stableId, owner, writer, mode: settings?.mode, canWrite: settings?.canWrite }, incoming.content);
    report(full ? 'Все места в обмене заняты. Передачу можно читать.'
      : !incoming.content.text && !incoming.content.files.length ? 'Данные ещё не отправлены.'
      : settings?.delivery ? '' : incoming.content.files.length === 1 ? 'Файл получен.'
      : incoming.content.files.length ? 'Файлы получены.' : 'Текст получен.');
  } catch (error) {
    if (request !== generation) return;
    showHome();
    if (shortCode) {
      controls['open-url'].value = shortCode;
      report(shortCodeError(error), true);
    } else report(explain(error), true);
  } finally {
    if (request === generation) {
      lock(false);
      if (!controls.home.hidden) controls['open-url'].focus();
    }
  }
}

function shortCodeError(error) {
  if (error.status === 404) return 'Код не найден или срок передачи истёк. Проверь код или открой полную ссылку.';
  if (error.status === 429) return 'Слишком много попыток. Подожди минуту или открой полную ссылку.';
  if (error instanceof ShortCodeError && error.code === 'registered') return 'Код уже создан в другом окне. Можно скопировать полную ссылку.';
  return 'Код сейчас недоступен. Попробуй ещё раз или воспользуйся полной ссылкой.';
}

controls['open-form'].addEventListener('submit', event => {
  event.preventDefault();
  if (busy) return;
  const input = controls['open-url'].value.trim();
  const code = normalizeCode(input);
  if (code) {
    void open(null, { code });
    return;
  }
  let access;
  let invite;
  let openedUrl;
  try {
    const url = new URL(input);
    if (url.origin !== location.origin || url.pathname !== originPage.pathname) throw Error();
    if (url.hash.startsWith('#pair/')) {
      const invitation = parseInvitationLink(url);
      history.replaceState(null, '', url.href);
      openPair(invitation);
      return;
    }
    invite = readWriterLink(url);
    openedUrl = url;
    access = parseTransferLink(invite.url);
  } catch {
    report('Введи 8 символов кода или вставь полную ссылку на передачу.', true);
    controls['open-url'].focus();
    return;
  }
  controls['open-url'].value = '';
  history.replaceState(null, '', openedUrl);
  void open(access, invite);
});

controls['open-url'].addEventListener('input', () => {
  if (controls['open-status'].hasAttribute('data-error')) reportAt('open-status');
});

controls.attachments.addEventListener('change', event => {
  addFiles(event.target.files);
  event.target.value = '';
});

const dropZone = controls['drop-zone'];
dropZone.addEventListener('dragover', event => {
  if (!event.dataTransfer.types.includes('Files')) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = writable(session) ? 'copy' : 'none';
});
dropZone.addEventListener('drop', event => {
  event.preventDefault();
  addFiles(event.dataTransfer.files);
});

function addFiles(selection) {
  if (!writable(session)) return;
  const added = Array.from(selection, blob => ({ name: blob.name, blob, local: true }));
  if (!added.length) return;
  const next = [...files, ...added];
  const bytes = next.reduce((sum, { blob }) => sum + blob.size, 0);
  if (next.length > 10) return reportAt('file-status', 'Можно добавить до 10 файлов. Убери лишние и повтори.', true);
  if (bytes > 100_000_000) return reportAt('file-status', 'Файлы превышают общий лимит 100 МБ. Выбери файлы меньшего размера.', true);
  files = next;
  ++revision;
  showFiles(true);
  reportAt('file-status');
}

editor.addEventListener('input', () => { ++revision; controls['copy-text'].disabled = !editor.value; });

controls.send.addEventListener('click', async () => {
  if (busy || !writable(session)) return;
  const text = editor.value;
  if (new TextEncoder().encode(text).length > 1_048_576) {
    report('Текст слишком большой. Уменьши объём до 1 МиБ.', true);
    return;
  }
  if (session.direct) return sendToPeer();
  if (conflictVersion === session.version) {
    conflictVersion = undefined;
    report('Нажми «Отправить» ещё раз, чтобы заменить полученную версию.');
    return;
  }
  const request = ++generation;
  const sentRevision = revision;
  lock(true);
  updates.startSend();
  report('Отправляем…');
  try {
    const content = compose();
    const notice = await noticeKind(session.content, content);
    if (request !== generation) return;
    const result = await publishPublication({ ...session, notice, track: true, owner: session.owner ?? session.writer }, content);
    if (request !== generation) return;
    session = { ...session, ...result, content, contentVersion: result.contentVersion ?? result.version, download: null };
    updates.sent();
    savedRevision = sentRevision;
    showExpiry();
    report(revision === savedRevision ? 'Отправлено.' : 'Отправлено. Новые изменения ещё не отправлены.');
  } catch (error) {
    if (request === generation) report(explain(error), true);
  } finally {
    if (request === generation) {
      lock(false);
      if (document.activeElement === document.body) controls.send.focus();
    }
  }
});

async function copy(text, message, output = report) {
  try {
    await navigator.clipboard.writeText(text);
    output(message);
  } catch {
    output('Не удалось скопировать. Выдели и скопируй вручную.', true);
  }
}

controls['copy-text'].addEventListener('click', () => {
  void copy(writable(session) ? editor.value : controls['read-text'].textContent, 'Текст скопирован.');
});
controls['copy-link'].addEventListener('click', () => {
  void copy(controls['share-url'].value, 'Ссылка скопирована.', (text, error) => reportAt('copy-link-status', text, error));
});

function savedShortCode(id) {
  try {
    const saved = JSON.parse(recall(shortCodeKey(id)));
    return normalizeCode(saved?.code ?? '') && Number.isSafeInteger(saved.epoch) ? saved : null;
  } catch { return null; }
}

function showShortCode(code) {
  controls['enable-short-code'].hidden = Boolean(code);
  controls['short-code-row'].hidden = !code;
  controls['copy-short-code'].hidden = controls['short-code'].hidden = !code;
  controls['short-code'].value = code ? code.slice(0, 4) + ' ' + code.slice(4) : '';
  if (code) controls['share-instruction'].textContent = 'Сканируй QR или введи код на главной Hop.';
}

controls['enable-short-code'].addEventListener('click', async () => {
  const current = session;
  const target = shareTarget;
  if (sharePanel.hidden || !target?.owner || !target.access.invite || current.creatingCode) return;
  const button = controls['enable-short-code'];
  const key = shortCodeKey(target.access.id);
  const stillSharing = () => !sharePanel.hidden && shareTarget?.access.id === target.access.id &&
    shareTarget.access.invite === target.access.invite;
  const save = value => {
    current.shortCode = value;
    if (session?.access.id === current.access.id) session.shortCode = value;
    remember(key, JSON.stringify(value));
  };
  let pending = savedShortCode(target.access.id);
  current.creatingCode = true;
  button.disabled = true;
  reportAt('short-code-status', 'Создаём код…');
  try {
    let matchesShare;
    const code = await registerShortCode(target.access, target.owner, pending, value => {
      pending = value;
      save(value);
    }, stored => {
      matchesShare = stored.invite === target.access.invite;
    });
    save({ ...pending, ready: true, ...(matchesShare && { shareGeneration: target.generation }) });
    if (!stillSharing()) return;
    showShortCode(code);
    controls['short-code-mode'].hidden = matchesShare;
    reportAt('short-code-status');
    controls['short-code'].focus();
  } catch (error) {
    if (!stillSharing()) return;
    reportAt('short-code-status', shortCodeError(error), true);
  } finally {
    current.creatingCode = false;
    if (session?.access.id === current.access.id) session.creatingCode = false;
    if (stillSharing()) button.disabled = false;
  }
});

controls.share.addEventListener('click', async () => {
  const current = session;
  if (!current) return;
  if (!sharePanel.hidden) return closeShare();
  const initialAccess = current.continuation ?? current.access;
  const canManage = Boolean(current.owner || current.pairOwner && peer);
  let access = initialAccess;
  const request = ++qrGeneration;
  const active = () => !sharePanel.hidden && request === qrGeneration;
  controls['short-code-controls'].hidden = !canManage;
  showShortCode(null);
  controls['short-code-mode'].hidden = true;
  controls['enable-short-code'].disabled = true;
  controls['copy-link'].disabled = true;
  reportAt('short-code-status');
  controls['share-url'].value = '';
  reportAt('copy-link-status', '');
  const continuationNote = current.direct && !peer?.checkpointSaved
    ? 'По этой ссылке данные откроются после сохранения передачи.' : '';
  reportAt('qr-status', continuationNote);
  controls['qr-box'].replaceChildren();
  controls['share-instruction'].textContent = 'Сканируй QR камерой или скопируй ссылку.';
  controls['share-mode'].textContent = canManage ? 'Готовим ссылку…' : '';
  sharePanel.hidden = false;
  sharePanel.showModal();
  controls.share.setAttribute('aria-expanded', 'true');
  controls['close-share'].focus();
  let mode = 'read';
  let shareGeneration;
  let owner = current.owner;
  if (canManage) {
    try {
      const connection = current.direct ? peer : null;
      const group = current.direct ? initialAccess.id : groupFor(current);
      const settings = connection ? await pairExchangeSettings(connection) : await exchangeSettings(group, owner);
      if (!active()) return;
      owner ??= connection.owner;
      access = await prepareShare(initialAccess, owner, group, settings);
      mode = settings.mode;
      shareGeneration = settings.shareGeneration;
    } catch {
      if (!active()) return;
      reportAt('short-code-status', 'Код сейчас недоступен. Можно открыть ссылку для чтения.', true);
    }
  }
  if (!active()) return;
  const link = sharedLink(originPage, access);
  shareTarget = { access, owner, generation: shareGeneration };
  controls['share-url'].value = link;
  controls['copy-link'].disabled = false;
  renderShareMode(mode);
  if (canManage) {
    const saved = savedShortCode(access.id);
    showShortCode(saved?.ready ? saved.code : null);
    controls['enable-short-code'].disabled = Boolean(current.creatingCode || !access.invite);
    if (access.invite && current.creatingCode) reportAt('short-code-status', 'Создаём код…');
    controls['short-code-mode'].hidden = !saved?.ready || (access.invite && saved.shareGeneration === shareGeneration);
    controls['short-code-mode'].textContent = 'Ранее созданный код открывает только чтение.';
  }
  try {
    const image = await qrImage(link);
    if (sharePanel.hidden || request !== qrGeneration) return;
    if (qrUrl) URL.revokeObjectURL(qrUrl);
    qrUrl = URL.createObjectURL(image);
    const qr = document.createElement('img');
    qr.id = 'qr-image';
    qr.width = qr.height = 240;
    qr.alt = 'QR со ссылкой на передачу';
    qr.src = qrUrl;
    controls['qr-box'].replaceChildren(qr);
  } catch {
    if (!sharePanel.hidden && request === qrGeneration) reportAt('qr-status', 'QR недоступен. Скопируй ссылку.', true);
  }
});

controls['close-share'].addEventListener('click', () => closeShare());
controls['copy-short-code'].addEventListener('click', () => {
  void copy(controls['short-code'].value, 'Код скопирован.', (text, error) => reportAt('short-code-status', text, error));
});
sharePanel.addEventListener('cancel', event => {
  event.preventDefault();
  closeShare();
});
sharePanel.addEventListener('keydown', event => {
  if (event.key !== 'Tab') return;
  const fields = Array.from(sharePanel.querySelectorAll('button, input'))
    .filter(field => !field.disabled && !field.closest('[hidden]'));
  const index = fields.indexOf(document.activeElement);
  const step = event.shiftKey ? -1 : 1;
  event.preventDefault();
  fields[(index + step + fields.length) % fields.length]?.focus();
});

function closeShare(restore = true) {
  ++qrGeneration;
  shareTarget = null;
  sharePanel.close();
  sharePanel.hidden = true;
  controls.share.setAttribute('aria-expanded', 'false');
  if (qrUrl) URL.revokeObjectURL(qrUrl);
  qrUrl = undefined;
  controls['qr-box'].replaceChildren();
  controls['share-url'].value = '';
  controls['short-code'].value = '';
  if (restore && !controls.share.hidden) controls.share.focus();
}

const pairing = setupPairing({
  onConnected({ channel, role, access, continuation: recovery, pairToken }) {
    const empty = { text: '', files: [] };
    const { access: continuation, writer } = recovery;
    const current = { channel, role, access, continuation, writer, state: createEditorState(0, empty),
      latest: null, order: { clock: 0, role }, checkpointVersion: 1 };
    peer = current;
    showWorkspace({ direct: true, pairToken, pairOwner: role === 'owner', access, continuation,
      writer: role === 'recipient' ? writer : null, canWrite: false }, empty);
    history.replaceState(null, '', transferLink(originPage, continuation));
    current.preparation = role === 'owner'
      ? prepareContinuation(continuation, writer, owner => {
        current.owner = owner;
        remember(ownerKey(continuation.id), owner);
      }).catch(() => null)
      : null;
    if (role === 'recipient') remember(writerKey(continuation.id), writer);
    report('Устройства соединены.');
    void refreshExchange();
  },
  onReceiving({ access }, active, hasFiles) {
    // The header has only a byte count. Large payloads cannot be text alone.
    if (peer?.access.id === access.id) updates.sending(active, hasFiles);
  },
  onDownload({ access }, clock) {
    if (peer?.access.id === access.id && peer.order.role === peer.role &&
        peer.order.clock === clock && peer.latest?.files.length) {
      updates.delivered('download', revision !== savedRevision);
    }
  },
  async onEnvelope(blob, { access, download }) {
    const current = peer;
    if (!current || current.access.id !== access.id) throw Error('Pair is closed');
    const other = current.role === 'owner' ? 'recipient' : 'owner';
    const received = await openRevision(access, blob, other);
    if (peer !== current) throw Error('Pair is closed');
    if (other === 'recipient') {
      if (current.changingMode) return false;
      const modeChange = current.modeChange;
      let settings;
      try { settings = await pairExchangeSettings(current, current.writer); }
      catch { return false; }
      if (peer !== current || current.changingMode || current.modeChange !== modeChange || !settings.canWrite ||
          settings.locator !== current.continuation.id) return false;
      received.checkpointVersion = settings.version;
    }
    received.change = await changes(current.latest ?? session.content, received.content);
    if (peer !== current) throw Error('Pair is closed');
    bindDownloads(received.content, () => download(received.revision.clock));
    if (compareRevision(received.revision, current.order) <= 0) return;
    if (current.pending && compareRevision(received.revision, current.pending.order) < 0) {
      current.pending.fallback = received;
      return;
    }
    applyIncoming(current, received);
  },
  onDisconnected({ access }) {
    if (!peer || peer.access.id !== access.id) return;
    peer.channel = null;
    updates.sending(false);
    controls['send-label'].textContent = 'Сохранить по ссылке';
    report('Соединение прервано. Можно сохранить данные по ссылке.');
    void saveAfterDisconnect(peer);
  },
});

function applyIncoming(current, { revision: order, content, checkpointVersion, change }) {
  const supersedesConcurrentSend = order.clock === current.order.clock && current.order.role === current.role;
  current.order = order;
  current.latest = content;
  current.checkpointVersion = checkpointVersion ?? current.checkpointVersion;
  if (supersedesConcurrentSend && revision === savedRevision) ++revision;
  const state = revision === savedRevision ? current.state : editDraft(current.state, compose());
  current.state = receiveVersion(state, state.version + 1, content);
  presentIncoming(content, change, writable(session) && current.state.dirty);
}

function presentIncoming(content, change, conflict) {
  session.content = content;
  if (!conflict) {
    const editable = writable(session);
    if (change.text) {
      if (editable) editor.value = content.text;
      else controls['read-text'].textContent = content.text;
      controls['copy-text'].disabled = !content.text;
    }
    if (editable) files = Array.from(content.files);
    else readFiles = content.files;
    showFiles(editable);
  }
  updates.receive(content, change, conflict);
}

async function pairExchangeSettings(current, credential) {
  await current.preparation;
  return exchangeSettings(current.continuation.id, credential ?? current.owner ?? current.writer);
}

function syncPairMode(current, settings) {
  if (peer !== current || !session?.direct) return;
  const canWrite = settings.canWrite && settings.locator === current.continuation.id;
  if (current.role === 'recipient' && canWrite !== writable(session)) {
    const content = current.latest ?? { text: '', files: [] };
    showWorkspace({ ...session, canWrite }, content);
    report(canWrite ? 'Владелец разрешил редактирование.' : 'Владелец включил режим чтения.');
  }
}

async function storePairSnapshot(current, content, version) {
  const stored = await publishPublication({
    access: current.continuation, owner: current.owner, version,
  }, content);
  current.checkpointVersion = stored.version;
  current.checkpointContent = content;
  return stored;
}

async function saveAfterDisconnect(current) {
  if (busy || peer !== current || current.channel || current.checkpointSaved) return;
  lock(true);
  try {
    const access = current.continuation;
    let settings;
    try { settings = await pairExchangeSettings(current); }
    catch (error) { if (error.status !== 404 && error.status !== 403) throw error; }
    if (!settings && !current.latest) return;
    const stored = !settings ? await saveCheckpoint(access, current.latest)
      : settings.canWrite && current.latest && settings.version === current.checkpointVersion && current.latest !== current.checkpointContent
        ? await saveContinuation({ access, owner: current.owner ?? current.writer, version: settings.version }, current.latest)
        : await readPublication(access, { confirm: false });
    if (peer !== current) return;
    if (settings) {
      saveDraft();
      const draft = drafts.get(current.access.id);
      const content = stored.content ?? current.latest;
      if (draft) drafts.set(access.id, draft);
      peer = undefined;
      pairing.close();
      showWorkspace({ access, ...stored, owner: current.owner, writer: current.owner ? null : current.writer,
        mode: settings.mode, canWrite: settings.canWrite }, content);
      report(draft ? 'Передача сохранена по ссылке. Черновик ещё не отправлен.' : 'Передача сохранена по ссылке.');
      return;
    }
    current.checkpointSaved = true;
    session = { ...session, continuation: access, expiresAt: stored.expiresAt };
    history.replaceState(null, '', transferLink(originPage, current.continuation));
    controls.share.hidden = false;
    controls['send-label'].textContent = 'Новая публикация';
    showExpiry();
    report(revision !== savedRevision ? 'Передача сохранена по ссылке. Черновик ещё не отправлен.' : 'Передача сохранена по ссылке.');
  } catch (error) {
    if (peer === current) {
      const message = error.status === 403 || error.status === 409
        ? 'Другое устройство сохраняет передачу. Попробуй открыть ссылку или повторить сохранение.'
        : explain(error);
      report(message, true);
    }
  } finally {
    lock(false);
  }
}

async function noticeKind(previous, content) {
  const change = await changes(previous, content);
  if (change.files.length) return 'file';
  if (change.text && content.text) return 'text';
  return change.removed || change.text ? 'update' : 'none';
}

async function sendToPeer() {
  const current = peer;
  if (!current) return;
  const content = compose();
  const sentRevision = revision;
  if (current.channel) {
    if (current.draftRevision !== revision) {
      current.state = editDraft(current.state, content);
      current.draftRevision = revision;
    }
    const intent = prepareSend(current.state);
    current.state = intent.state;
    if (!intent.request) {
      report('Отправка заменит полученную версию. Нажми «Отправить» ещё раз.');
      return;
    }
  }
  lock(true);
  try {
    if (!current.channel) {
      if (current.latest && !current.checkpointSaved) {
        lock(false);
        await saveAfterDisconnect(current);
        return;
      }
      const saved = await createPublication(content);
      if (peer !== current) return;
      peer = undefined;
      pairing.close();
      remember(ownerKey(saved.access.id), saved.owner);
      history.replaceState(null, '', transferLink(originPage, saved.access));
      const remaining = compose();
      const hasChanges = revision !== sentRevision;
      showWorkspace(saved, hasChanges ? remaining : content);
      if (hasChanges) ++revision;
      report(hasChanges ? 'Сохранено. Новые изменения ещё не отправлены.' : 'Сохранено. Передачу можно открыть по ссылке.');
      return;
    }
    updates.startSend();
    report('Отправляем…');
    const version = current.state.version;
    const order = { clock: current.order.clock + 1, role: current.role };
    const pending = { order, fallback: null };
    current.pending = pending;
    const notice = await noticeKind(current.latest ?? session.content, content);
    const blob = await sealRevision(current.access, order, content);
    if (peer !== current || !current.channel) throw Error('Pair is closed');
    if (current.state.version !== version) {
      report('Пришла новая версия. Проверь черновик перед отправкой.');
      return;
    }
    let settings;
    try { settings = await pairExchangeSettings(current); }
    catch (error) { if (current.role !== 'owner') throw error; }
    if (peer !== current || !current.channel) throw Error('Pair is closed');
    if (settings) {
      syncPairMode(current, settings);
      if (!writable(session)) return;
    }
    if (current.state.version !== version) {
      report('Пришла новая версия. Проверь черновик перед отправкой.');
      return;
    }
    wakePair(session.pairToken, notice);
    await current.channel.send(blob, () => {
      if (peer === current && current.state.version === version) report('Отправлено.');
    });
    if (peer !== current) return;
    if (current.state.version === version) {
      current.order = order;
      current.latest = content;
      if (settings) current.checkpointVersion = settings.version;
      current.state = createEditorState(version, content);
      savedRevision = sentRevision;
      current.draftRevision = undefined;
      session.content = content;
      updates.sent();
      updates.delivered('received', revision !== savedRevision);
      if (settings?.mode === 'read') {
        try { await storePairSnapshot(current, content, settings.version); }
        catch {
          if (peer === current) report('Доставлено на устройство. Пока не удалось сохранить по ссылке.', true);
        }
      }
    }
  } catch (error) {
    if (peer === current) {
      if (error instanceof PeerWriteDenied) {
        void pairExchangeSettings(current).then(settings => syncPairMode(current, settings)).catch(() => {});
        report('Отправка отклонена. Черновик сохранён.', true);
        return;
      }
      const fallback = current.pending?.fallback;
      if (fallback && compareRevision(fallback.revision, current.order) > 0) applyIncoming(current, fallback);
      report(current.channel ? explain(error) : 'Соединение прервано. Можно сохранить черновик по ссылке.', true);
    }
  } finally {
    current.pending = null;
    lock(false);
    if (!controls.send.hidden && document.activeElement === document.body) controls.send.focus();
    void saveAfterDisconnect(current);
  }
}

function openPair(invitation) {
  ++generation;
  lock(false);
  showHome({ preserveHash: true });
  pairing.open(invitation);
}

async function refreshExchange() {
  const current = session;
  if (busy || !current || current.revoked || current.expired) return;
  if (polling?.current === current) return polling.result;
  polling?.controller.abort();
  const controller = new AbortController();
  const job = { current, controller };
  polling = job;
  job.result = checkExchange(current, controller.signal);
  try { await job.result; }
  finally { if (polling === job) polling = undefined; }
}

async function checkExchange(current, signal) {
  const stale = () => signal.aborted || session !== current || busy;
  try {
    if (current.direct) {
      const connection = peer;
      if (!connection?.channel || connection.changingMode) return;
      const modeChange = connection.modeChange;
      const settings = await pairExchangeSettings(connection);
      if (stale() || connection.changingMode || connection.modeChange !== modeChange) return;
      syncPairMode(connection, settings);
      renderExchange(settings);
      return;
    }
    let settings;
    const stableId = groupFor(current);
    const credential = current.owner ?? current.writer;
    try {
      settings = credential ? await exchangeSettings(stableId, credential, undefined, undefined, signal)
        : await inspectPublication(current.access, signal);
    }
    catch (error) {
      if (error.status !== 403 || current.owner || stale()) throw error;
      let readOnly;
      try { readOnly = await readPublication(current.access, { confirm: false, signal }); }
      catch (readError) {
        if (readError.status !== 404 || stale()) throw readError;
        const local = writable(current) ? compose() : drafts.get(current.access.id) ??
          { text: controls['read-text'].textContent, files: readFiles };
        try { localStorage.removeItem(writerKey(stableId)); } catch { /* Storage may be disabled. */ }
        showWorkspace({ access: current.access, stableId, revoked: true }, local);
        report('Владелец отключил доступ. Текст и файлы из этой вкладки можно сохранить.', true);
        return;
      }
      if (stale()) return;
      showWorkspace({ ...current, ...readOnly, writer: null, canWrite: false }, readOnly.content);
      try { localStorage.removeItem(writerKey(stableId)); } catch { /* Storage may be disabled. */ }
      report('Владелец отключил запись. Передачу ещё можно читать.');
      return;
    }
    if (stale()) return;
    if (current.writer) void rotationKeyFor(stableId, current.writer, false).catch(() => {});
    if (credential) renderExchange(settings);
    const rotated = settings.locator && settings.locator !== current.access.id;
    if (!rotated && settings.version === current.version) {
      if (settings.canWrite !== writable(current)) {
        const previousConflict = conflictVersion;
        showWorkspace({ ...current, canWrite: settings.canWrite }, current.content);
        conflictVersion = previousConflict;
      }
      if (!settings.uploading) updates.delivered(settings.delivery, revision !== savedRevision);
      updates.sending(settings.uploading);
      return;
    }
    let access = current.access;
    if (rotated) {
      const pair = localRotationKey(stableId, Boolean(current.owner));
      access = await openRotationAccess(stableId, settings.locator, settings.recovery, pair?.privateKey);
    }
    const incoming = await readPublication(access, { confirm: false, notify: true, credential, signal });
    if (stale()) return;
    const change = await changes(current.content, incoming.content);
    if (stale()) return;
    const contentMayHaveChanged = incoming.contentVersion > (current.contentVersion ?? current.version);
    const changed = contentMayHaveChanged && revision !== savedRevision && writable(current);
    const other = !settings.delivery || incoming.version !== settings.version;
    if (!rotated && settings.canWrite === writable(current)) {
      Object.assign(current, { download: null }, incoming);
      bindDownloads(incoming.content, incoming.download);
      showExpiry();
      if (changed) conflictVersion = incoming.version;
      if (contentMayHaveChanged && other) presentIncoming(incoming.content, change, changed);
      else {
        updates.reset();
        if (!changed) showWorkspace(current, incoming.content);
        if (changed) report('Версия обновлена в другой вкладке. Черновик сохранён.');
      }
      return;
    }
    const active = document.activeElement;
    const previousConflict = conflictVersion;
    if (rotated) {
      remember(groupKey(access.id), stableId);
      history.replaceState(null, '', transferLink(originPage, access));
      if (revision !== savedRevision) drafts.set(access.id, compose());
      if (!sharePanel.hidden) closeShare(false);
    }
    showWorkspace({ ...current, download: null, ...incoming, access, stableId, canWrite: settings.canWrite,
      ...(rotated && { shortCode: null, creatingCode: false }) }, incoming.content);
    if (previousConflict !== undefined && writable(session)) conflictVersion = incoming.version;
    if (active?.getClientRects().length && (!exchangeDialog.open || exchangeDialog.contains(active))) active.focus();
    if (changed) conflictVersion = incoming.version;
    if (contentMayHaveChanged && other) updates.receive(incoming.content, change, changed && writable(session));
  } catch (error) {
    if (!stale() && !current.direct) {
      updates.sending(false);
      if (error.status === 404 && !current.expired) {
        current.expired = true;
        updates.transfer(null);
        report('Ссылка больше не действует. Данные в этой вкладке можно сохранить.', true);
      }
    }
  }
}

function closeRevocation() {
  const member = revocation?.member;
  revocation = undefined;
  controls['revoke-confirm'].hidden = true;
  controls['exchange-controls'].hidden = false;
  if (exchangeDialog.open && member) {
    (controls['exchange-members'].querySelector(`[data-member="${CSS.escape(member)}"]`)
      ?? controls['exchange-close']).focus();
  }
}

function revokeStatus(message = '') {
  controls['revoke-status'].textContent = message;
  controls['revoke-status'].hidden = !message;
}

controls['revoke-cancel'].addEventListener('click', closeRevocation);
controls['revoke-apply'].addEventListener('click', async () => {
  const current = session;
  const { member } = revocation ?? {};
  if (!member || !current?.owner || busy) return;
  const stableId = groupFor(current);
  const button = controls['revoke-apply'];
  button.disabled = true;
  controls['revoke-cancel'].disabled = controls['exchange-close'].disabled = true;
  lock(true);
  revokeStatus('Обновляем доступ…');
  try {
    const ownerKeys = await rotationKeyFor(stableId, current.owner, true);
    const settings = await exchangeSettings(stableId, current.owner);
    if (settings.locator !== current.access.id) throw Object.assign(Error(), { status: 409 });
    const remaining = settings.members.filter(entry => entry.id !== member);
    if (remaining.some(entry => !entry.key)) {
      revokeStatus('Попроси остальных участников открыть передачу, чтобы они сохранили доступ.');
      return;
    }
    const incoming = await readPublication(current.access, { confirm: false });
    const access = newTransfer();
    const recovery = await Promise.all([
      { id: 'owner', key: ownerKeys.publicKey }, ...remaining,
    ].map(async entry => ({ member: entry.id, wrapper: await sealRotationAccess(stableId, access, entry.key) })));
    const saved = await rotatePublication({ ...current, stableId, version: incoming.version }, incoming.content,
      { member, access, recovery });
    remember(groupKey(access.id), stableId);
    if (session !== current) return;
    if (revision !== savedRevision) drafts.set(access.id, compose());
    history.replaceState(null, '', transferLink(originPage, access));
    showWorkspace({ ...current, ...saved, access, stableId, shortCode: null, creatingCode: false }, incoming.content);
    closeRevocation();
    if (exchangeDialog.open) {
      renderExchange({ ...settings, members: remaining });
      controls['exchange-status'].textContent = 'Участник отключён. Ссылка обновлена.';
    }
    report('Участник отключён. Новая ссылка в меню «Подключить».');
  } catch (error) {
    if (revocation && exchangeDialog.open) revokeStatus(explain(error));
    else report(explain(error), true);
  } finally {
    button.disabled = controls['revoke-cancel'].disabled = controls['exchange-close'].disabled = false;
    lock(false);
    if (exchangeDialog.open) (revocation ? button : controls['exchange-close']).focus();
  }
});

function renderShareMode(mode) {
  controls['share-mode'].textContent = mode === 'exchange'
    ? 'Обмен. Получатель сможет отправлять изменения.'
    : 'Только чтение. Получатель сможет копировать текст и скачивать файлы.';
}

function renderMode(mode) {
  const managed = Boolean(session?.owner || session?.pairOwner);
  const button = controls['exchange-mode'];
  controls['mode-control'].hidden = !managed;
  button.disabled = !managed || !mode || busy;
  button.setAttribute('aria-checked', String(mode === 'exchange'));
}

function renderExchange(settings) {
  if (session) session.mode = settings.mode;
  renderMode(settings.mode);
  if (shareTarget?.access.invite) {
    if (shareTarget.generation === settings.shareGeneration) renderShareMode(settings.mode);
    else closeShare(false);
  }
  if (!exchangeDialog.open) return;
  const members = settings.members ?? [];
  if (!revocation) controls['exchange-status'].textContent = 'Участников: ' + (members.length + 1) + ' из 8. На связи: ' +
    (members.filter(member => member.present).length + 1) + '.';
  const list = controls['exchange-members'];
  list.hidden = Boolean(session?.direct);
  const fingerprint = JSON.stringify(members);
  if (list.dataset.members === fingerprint) return;
  list.dataset.members = fingerprint;
  const focusId = document.activeElement?.dataset.member;
  list.replaceChildren(...members.map((member, index) => {
    const item = document.createElement('li');
    const label = document.createElement('span');
    label.textContent = 'Участник ' + (index + 1) + (member.present ? ' · на связи' : ' · не в сети');
    const button = document.createElement('button');
    button.className = 'button';
    button.type = 'button';
    button.dataset.member = member.id;
    button.append(buttonIcon('unlink'), 'Отключить');
    button.addEventListener('click', () => {
      if (session?.direct || busy) return;
      revocation = { member: member.id };
      controls['exchange-controls'].hidden = true;
      controls['revoke-confirm'].hidden = false;
      revokeStatus();
      controls['revoke-cancel'].focus();
    });
    item.append(label, button);
    return item;
  }));
  if (focusId) (Array.from(list.querySelectorAll('button')).find(button => button.dataset.member === focusId)
    ?? controls['exchange-close']).focus();
}

controls['exchange-open'].addEventListener('click', async () => {
  const current = session;
  if (!current?.owner || current.direct) return;
  controls['exchange-status'].textContent = 'Загружаем…';
  exchangeDialog.showModal();
  controls['exchange-close'].focus();
  try {
    const settings = await exchangeSettings(groupFor(current), current.owner);
    if (session === current) renderExchange(settings);
  }
  catch (error) { controls['exchange-status'].textContent = explain(error); }
});
controls['exchange-close'].addEventListener('click', () => exchangeDialog.close());
exchangeDialog.addEventListener('close', () => {
  closeRevocation();
  if (!controls['exchange-open'].hidden) controls['exchange-open'].focus();
});
exchangeDialog.addEventListener('cancel', event => {
  if (!revocation) return;
  event.preventDefault();
  if (!busy) closeRevocation();
});
exchangeDialog.addEventListener('keydown', event => {
  if (event.key !== 'Tab') return;
  const fields = [controls['exchange-close'],
    ...controls['exchange-members'].querySelectorAll('button'), controls['revoke-cancel'], controls['revoke-apply']]
    .filter(field => field.getClientRects().length && !field.disabled);
  const index = fields.indexOf(document.activeElement);
  event.preventDefault();
  fields[(index + (event.shiftKey ? -1 : 1) + fields.length) % fields.length].focus();
});
controls['exchange-mode'].addEventListener('click', async () => {
  const current = session;
  if (!current?.mode || !(current.owner || current.pairOwner) || busy) return;
  const connection = current.direct ? peer : null;
  const mode = current.mode === 'exchange' ? 'read' : 'exchange';
  lock(true);
  reportAt('mode-status');
  const button = controls['exchange-mode'];
  button.setAttribute('aria-busy', 'true');
  try {
    if (connection) {
      connection.changingMode = true;
      connection.modeChange = (connection.modeChange ?? 0) + 1;
      const settings = await pairExchangeSettings(connection);
      if (mode === 'read' && connection.latest && connection.latest !== connection.checkpointContent) {
        if (settings.version !== connection.checkpointVersion) throw Object.assign(Error('Publication changed'), { status: 409 });
        await storePairSnapshot(connection, connection.latest, settings.version);
      }
      const updated = await exchangeSettings(connection.continuation.id, connection.owner, 'mode', { mode });
      syncPairMode(connection, updated);
      renderExchange(updated);
    } else {
      renderExchange(await exchangeSettings(groupFor(current), current.owner, 'mode', { mode }));
    }
  } catch (error) {
    const message = error.status === 409 ? 'Есть изменения. Повтори' : 'Не сохранено. Повтори';
    reportAt('mode-status', message, true);
  } finally {
    button.removeAttribute('aria-busy');
    lock(false);
    if (connection) {
      connection.changingMode = false;
      void saveAfterDisconnect(connection);
    }
    if (session === current && document.activeElement === document.body) button.focus({ preventScroll: true });
  }
});
// A suspended web app can retain a pending fetch indefinitely. Discard its
// result on return, even if the browser delivers it after the new response.
let suspended = document.hidden;
function resumeExchange() {
  if (document.hidden || !suspended) return;
  suspended = false;
  polling?.controller.abort();
  polling = undefined;
  void refreshExchange();
}
document.addEventListener('visibilitychange', () => {
  if (document.hidden) suspended = true;
  else resumeExchange();
});
window.addEventListener('pagehide', () => { suspended = true; });
window.addEventListener('pageshow', resumeExchange);
window.addEventListener('focus', resumeExchange);
window.addEventListener('online', () => { void refreshExchange(); });
setInterval(refreshExchange, 1500);

function openCurrentLocation(start = false) {
  if ((start && !location.hash) || location.hash === '#push-file' || location.hash === '#push-text') {
    const view = location.hash === '#push-file' ? 'files' : 'text';
    const saved = lastTransfer();
    if (saved) {
      history.replaceState(null, '', transferLink(originPage, saved));
      const ready = session?.access.id === saved.id ? refreshExchange() : open(saved);
      void ready.then(() => {
        if (session?.access.id === saved.id && !session.revoked) selectView(view);
      });
      return;
    }
    if (location.hash) history.replaceState(null, '', originPage.href);
    if (start) return;
  }
  if (!location.hash) {
    ++generation;
    lock(false);
    showHome();
    return;
  }
  try {
    if (location.hash.startsWith('#pair/')) {
      openPair(parseInvitationLink(location.href));
      return;
    }
    const invite = readWriterLink(location.href);
    void open(parseTransferLink(invite.url), invite);
  } catch {
    ++generation;
    lock(false);
    showHome();
    report('Ссылка повреждена. Вставь её целиком.', true);
    controls['open-url'].focus();
  }
}

window.addEventListener('hashchange', () => openCurrentLocation());
openCurrentLocation(true);
