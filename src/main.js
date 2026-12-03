// RemnaTerm — SSH-терминал для Windows 11.
// Copyright (C) 2026 f1sd. Лицензия GPL-3.0-only, см. LICENSE.
//
// Интерфейс приложения. Всё секретное (ключи, пароли, отпечатки серверов)
// живёт в Rust-части и в зашифрованном хранилище; сюда приходят только
// публичные данные: список серверов, группы, команды, публичные части ключей.

import './guard.js';
import '@xterm/xterm/css/xterm.css';
import './fonts.js';
import './style.css';
import { invoke, Channel } from '@tauri-apps/api/core';
import { getCurrentWindow } from '@tauri-apps/api/window';
import { readText, writeText } from '@tauri-apps/plugin-clipboard-manager';
import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { Unicode11Addon } from '@xterm/addon-unicode11';
import { FX_VS, FX_FS } from './shader.js';
import { check as checkUpdate } from '@tauri-apps/plugin-updater';
import { relaunch } from '@tauri-apps/plugin-process';
import { getVersion } from '@tauri-apps/api/app';

const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => Math.random().toString(36).slice(2, 9);
const W = $('#win');
const appWin = getCurrentWindow();
const plural = (n, a, b, c) => n % 10 === 1 && n % 100 !== 11 ? a : n % 10 >= 2 && n % 10 <= 4 && (n % 100 < 10 || n % 100 >= 20) ? b : c;
const errText = e => String(e?.message ?? e ?? 'Ошибка');
function toast(t) { const e = $('#toast'); e.textContent = t; e.classList.add('on'); clearTimeout(e._t); e._t = setTimeout(() => e.classList.remove('on'), 2600); }
const copy = t => writeText(t).then(() => toast('Скопировано'), () => toast('Не удалось скопировать'));

/* ================= данные ================= */
const BASE_SN = [['Контейнеры', 'docker ps'], ['Логи', 'docker compose logs -f --tail=100'], ['Обновить контейнеры', 'docker compose pull && docker compose up -d'], ['Перезапуск', 'docker compose restart'], ['Обновить систему', 'apt update && apt upgrade -y'], ['Диск', 'df -h'], ['Память', 'free -h'], ['Перезагрузка', 'reboot', 1]];
const GROUP_SN = [[/панел|panel|remna/i, [['Бэкап БД', 'docker exec remnawave-db pg_dump -U postgres postgres > backup.sql']]], [/бот|bot/i, [['Логи бота', 'docker compose logs -f --tail=100 bot']]], [/нод|node/i, [['Логи ноды', 'docker logs -f --tail=100 remnanode'], ['Версия Xray', 'docker exec remnanode xray version'], ['Порты', 'ss -tlnp']]]];
const fresh = () => ({ setup: false, groups: [], servers: [], keys: [], snippets: BASE_SN.map(([name, cmd, dz]) => ({ id: 'n' + uid(), name, cmd, g: '', dz: !!dz })) });
const DEF_S = { theme: null, fx: !matchMedia('(prefers-reduced-motion: reduce)').matches, collapsed: [], myThemes: [], autolock: 0 };

let D = null;           // данные из хранилища (null — заблокировано)
let S = { ...DEF_S };   // настройки оформления (не секретные)
let ST = null;          // статус хранилища

let saveT = 0, saveST = 0;
function saveData() { if (!D) return; clearTimeout(saveT); saveT = setTimeout(() => invoke('data_set', { data: D }).catch(e => toast('Не удалось сохранить: ' + errText(e))), 250); }
function saveSettings() { clearTimeout(saveST); saveST = setTimeout(() => invoke('settings_set', { settings: S }).catch(() => {}), 300); }

const gOf = id => D?.groups.find(g => g.id === id), sOf = id => D?.servers.find(s => s.id === id), kOf = id => D?.keys.find(k => k.id === id);
const badge = s => { if (/^[\d.:]+$/.test(s.name)) return 'IP'; const m = /^([a-z]{2})[-_ ]?\d/i.exec(s.name); return (m ? m[1] : s.name.replace(/[^\p{L}\p{N}]/gu, '').slice(0, 2) || '?').toUpperCase(); };

function parseTarget(t) {
  const m = /^(?:ssh\s+)?(?:([^@\s]+)@)?(\[[^\]]+\]|[a-z0-9.\-]+)(?::(\d{1,5}))?(?:\s+-p\s*(\d{1,5}))?$/i.exec(String(t).trim());
  if (!m || !/[a-z0-9]/i.test(m[2])) return null;
  const port = +(m[3] || m[4] || 22); if (port < 1 || port > 65535) return null;
  return { user: m[1] || 'root', host: m[2].replace(/[\[\]]/g, ''), port };
}
const autoName = h => /^[\d.:]+$/.test(h) ? h : h.split('.')[0];
function parseList(text) {
  const out = [];
  if (/^\s*Host\s+\S/mi.test(text)) {
    let cur = null;
    for (const raw of text.split('\n')) {
      const l = raw.trim(); if (!l || l.startsWith('#')) continue;
      const [k, ...r] = l.split(/\s+/); const v = r.join(' ');
      if (/^host$/i.test(k)) { cur = /[*?]/.test(v) ? null : { name: v.split(' ')[0], user: 'root', host: v.split(' ')[0], port: 22, grp: 'Из ssh config' }; if (cur) out.push(cur); }
      else if (cur && /^hostname$/i.test(k)) cur.host = v; else if (cur && /^user$/i.test(k)) cur.user = v; else if (cur && /^port$/i.test(k)) cur.port = +v || 22;
    }
    return out;
  }
  let grp = '';
  for (const raw of text.split('\n')) {
    const l = raw.trim(); if (!l) continue;
    if (l.startsWith('#')) { grp = l.replace(/^#+/, '').trim(); continue; }
    const tk = l.split(/\s+/); const last = tk.length > 2 && /^-p$/.test(tk[tk.length - 2]) ? tk.slice(-3).join(' ') : tk[tk.length - 1];
    const rest = l.slice(0, l.length - last.length).replace(/^ssh\s*/, '').trim(); const p = parseTarget(last);
    out.push(p ? { ...p, name: rest || (grp && /^[\d.:]+$/.test(p.host) ? grp : autoName(p.host)), grp } : { err: l });
  }
  const seen = {}; out.forEach(x => { if (x.err) return; seen[x.name] = (seen[x.name] || 0) + 1; if (seen[x.name] > 1) x.name += ' ' + seen[x.name]; });
  return out;
}
function addGroup(name) { const g = { id: 'g' + uid(), name }; D.groups.push(g); GROUP_SN.forEach(([re, list]) => { if (re.test(name)) list.forEach(([n, c]) => D.snippets.push({ id: 'n' + uid(), name: n, cmd: c, g: g.id })); }); return g.id; }
function groupId(name) { name = name || 'Серверы'; const g = D.groups.find(x => x.name.toLowerCase() === name.toLowerCase()); return g ? g.id : addGroup(name); }
const defAuth = () => D.keys[0]?.id || 'pass';
function addServers(items, gFallback) { const made = []; items.filter(x => !x.err).forEach(x => { const s = { id: 's' + uid(), name: x.name, user: x.user, host: x.host, port: x.port, group: x.grp ? groupId(x.grp) : (gFallback || groupId('')), auth: defAuth() }; D.servers.push(s); made.push(s); }); saveData(); return made; }

/* ================= терминалы и сессии ================= */
const sess = new Map(); // id сервера → сессия
let open = [], act = null, savedPw = new Set();

const b64bytes = b => Uint8Array.from(atob(b), c => c.charCodeAt(0));
function termOptions() {
  return {
    fontFamily: MF[T.tFont]?.[1] || MF.cascadia[1], fontSize: T.tSize, lineHeight: Math.max(1, T.tLine), letterSpacing: T.tSpace, fontWeight: T.tWeight, fontWeightBold: Math.min(800, T.tWeight + 300),
    cursorStyle: T.cursor, cursorBlink: T.blink, scrollback: T.scrollback, allowTransparency: true, allowProposedApi: true, macOptionIsMeta: true, rightClickSelectsWord: false,
    theme: xtermTheme(),
  };
}
function xtermTheme() {
  return {
    background: '#00000000', foreground: T.tText, cursor: T.caret, cursorAccent: T.tBase, selectionBackground: rgba(T.acc, .35),
    black: '#1b1a2e', red: T.tErr, green: T.tOk, yellow: T.tWarn, blue: T.tInfo, magenta: '#d39bff', cyan: '#7fdbca', white: '#dcdbe8',
    brightBlack: T.tMute, brightRed: T.tErr, brightGreen: T.tOk, brightYellow: T.tWarn, brightBlue: T.tInfo, brightMagenta: '#e3b8ff', brightCyan: '#a8efe0', brightWhite: '#ffffff',
  };
}
function createSession(id) {
  const el = document.createElement('div'); el.className = 'xt'; $('#termHost').appendChild(el);
  const term = new Terminal(termOptions()); const fit = new FitAddon();
  term.loadAddon(fit); term.loadAddon(new Unicode11Addon()); term.unicode.activeVersion = '11';
  term.open(el);
  const s = { id, term, fit, el, state: 'idle', queue: [], sid: null, gen: 0, install: null };
  term.onData(d => {
    bump();
    if (s.state === 'ready') invoke('ssh_write', { sid: s.sid, data: d }).catch(() => {});
    else if (s.state === 'closed' && (d === '\r' || d === ' ')) connect(s);
  });
  term.onResize(({ cols, rows }) => { if (s.state === 'ready') invoke('ssh_resize', { sid: s.sid, cols, rows }).catch(() => {}); });
  term.attachCustomKeyEventHandler(e => termKeys(e, s));
  el.addEventListener('contextmenu', e => { e.preventDefault(); if (term.hasSelection()) { copy(term.getSelection()); term.clearSelection(); } else paste(s); });
  sess.set(id, s);
  return s;
}
function termKeys(e, s) {
  if (e.type !== 'keydown') return true;
  const k = e.key.toLowerCase(), c = e.ctrlKey || e.metaKey;
  if (c && e.shiftKey && (k === 'c' || e.code === 'KeyC')) { if (s.term.hasSelection()) copy(s.term.getSelection()); return false; }
  if (c && e.shiftKey && (k === 'v' || e.code === 'KeyV')) { paste(s); return false; }
  if (c && !e.shiftKey && (k === 'c' || e.code === 'KeyC') && s.term.hasSelection()) { copy(s.term.getSelection()); s.term.clearSelection(); return false; }
  if (c && !e.shiftKey && (k === 'v' || e.code === 'KeyV')) { paste(s); return false; }
  if (isAppShortcut(e)) return false;
  return true;
}
function paste(s) { readText().then(t => { if (t && s.state === 'ready') s.term.paste(t); }).catch(() => toast('Буфер обмена недоступен')); }
const tw = (s, text, color = 90) => s.term.write(`\x1b[${color}m${text.replace(/\n/g, '\r\n')}\x1b[0m`);

function connect(s, opts = {}) {
  const srv = sOf(s.id); if (!srv) return;
  s.gen++; s.sid = `${srv.id}.${s.gen}.${uid()}`; s.state = 'wait'; tabs(); info();
  const mine = s.sid;
  tw(s, `${s.gen > 1 ? '\n' : ''}Подключение к ${srv.user}@${srv.host}:${srv.port}…\n`);
  const ch = new Channel(); ch.onmessage = ev => onEvent(s, mine, ev);
  const keyId = srv.auth !== 'pass' && kOf(srv.auth) ? srv.auth : null;
  invoke('ssh_connect', { sid: s.sid, serverId: srv.id, host: srv.host, port: srv.port, user: srv.user, keyId, password: opts.password ?? null, remember: !!opts.remember, cols: s.term.cols, rows: s.term.rows, onEvent: ch })
    .catch(e => { tw(s, errText(e) + '\n', 31); s.state = 'closed'; tabs(); });
}
function onEvent(s, sid, ev) {
  if (sid !== s.sid) return;
  const srv = sOf(s.id);
  switch (ev.t) {
    case 'status':
      if (ev.s === 'ready') {
        s.state = 'ready'; tabs(); info(); sbar();
        if (act === s.id) { fitActive(); s.term.focus(); }
        invoke('ssh_resize', { sid, cols: s.term.cols, rows: s.term.rows }).catch(() => {});
        s.queue.splice(0).forEach(d => invoke('ssh_write', { sid, data: d }).catch(() => {}));
        if (s.install) { const k = s.install; s.install = null; installKey(s, k); }
      }
      break;
    case 'hostKey': hostKeyAsk(s, ev); break;
    case 'hostKeyChanged': hostKeyChanged(s, ev); break;
    case 'needPassword': {
      s.state = 'wait'; tabs();
      const k = srv && srv.auth !== 'pass' ? kOf(srv.auth) : null;
      if (k && ev.retry) tw(s, `Ключ «${k.name}» (${k.fp}) сервер не принял. Проверьте, что его публичная часть есть на сервере в ~/.ssh/authorized_keys.\n`, 33);
      askPassword(s, ev.retry); break;
    }
    case 'data': s.term.write(b64bytes(ev.d)); break;
    case 'passwordSaved': savedPw.add(s.id); toast('Пароль сохранён в хранилище'); info(); break;
    case 'error': tw(s, ev.m + '\n', 31); break;
    case 'closed':
      s.state = 'closed'; s.queue = []; tabs(); info(); if (D) sbar();
      tw(s, `\n${ev.reason}. Нажмите Enter, чтобы подключиться снова.\n`);
      if (srv && ev.reason === 'Неверный пароль') savedPw.delete(s.id);
      break;
  }
}
function installKey(s, keyId) {
  const k = kOf(keyId), srv = sOf(s.id); if (!k || !srv) return;
  invoke('ssh_install_key', { sid: s.sid, keyId }).then(() => {
    srv.auth = keyId; saveData(); info();
    toast(`Ключ «${k.name}» поставлен — дальше вход без пароля`);
  }).catch(e => toast('Не удалось поставить ключ: ' + errText(e)));
}

/* ----- диалоги подключения ----- */
function hkDialog(title, body, buttons, onCancel = null) {
  $('#hkH').textContent = title; $('#hkB').innerHTML = body;
  $('#hkDr').innerHTML = buttons.map((b, i) => `<button class="btn ${b.cls || ''}" data-i="${i}">${esc(b.label)}</button>`).join('');
  $('#hkDr').onclick = e => { const b = e.target.closest('[data-i]'); if (!b) return; const f = buttons[+b.dataset.i].fn; $('#hkOv')._cancel = null; closeOv($('#hkOv')); f && f(); };
  openOv('#hkOv'); $('#hkOv')._cancel = onCancel;
}
function hostKeyAsk(s, ev) {
  const srv = sOf(s.id);
  const answer = ok => invoke('ssh_hostkey_answer', { sid: s.sid, accept: ok }).catch(() => {});
  hkDialog('Новый сервер', `<p class="s">Вы впервые подключаетесь к <b>${esc(srv?.name)}</b> (${esc(srv?.host)}:${esc(srv?.port)}). Сверьте отпечаток ключа сервера — например, с выводом команды <code>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code> на самом сервере.</p><div class="fp sel">${esc(ev.alg)}<br>${esc(ev.fp)}</div><p class="s" style="margin:0">RemnaTerm запомнит этот ключ и предупредит, если он изменится.</p>`,
    [{ label: 'Отмена', cls: 'l', fn: () => answer(false) }, { label: 'Доверять и подключиться', cls: 'pri', fn: () => answer(true) }], () => answer(false));
}
function hostKeyChanged(s, ev) {
  const srv = sOf(s.id);
  hkDialog('Ключ сервера изменился', `<div class="warnbox"><b>Осторожно.</b> Сервер ${esc(srv?.name)} (${esc(srv?.host)}) представился другим ключом. Так бывает после переустановки сервера — или при подмене (атака «человек посередине»). Если вы ничего не переустанавливали, не подключайтесь.</div><div class="s" style="font-size:12.5px;color:var(--mute)">Был</div><div class="fp sel">${esc(ev.oldFp)}</div><div class="s" style="font-size:12.5px;color:var(--mute)">Сейчас</div><div class="fp sel">${esc(ev.fp)}</div>`,
    [{ label: 'Сервер переустановлен — забыть старый ключ', cls: 'dz l', fn: () => invoke('hostkey_forget', { host: srv.host, port: srv.port }).then(() => connect(s)).catch(e => toast(errText(e))) }, { label: 'Не подключаться', cls: 'pri' }]);
}
let pwFor = null;
function askPassword(s, retry) {
  const srv = sOf(s.id); pwFor = s;
  const usedKey = srv.auth !== 'pass' && kOf(srv.auth);
  $('#pwH').textContent = retry && !usedKey ? 'Пароль не подошёл' : 'Пароль';
  $('#pwS').textContent = retry && usedKey ? `Ключ «${usedKey.name}» не подошёл для ${srv.user}@${srv.host}. Войдите по паролю — и поставим ключ, чтобы дальше без пароля.` : retry ? 'Попробуйте ещё раз.' : `Введите пароль для ${srv.user}@${srv.host}.`;
  $('#pwIn').value = ''; $('#pwRem').checked = false;
  const k = usedKey || D.keys[0];
  $('#pwKeyL').hidden = !k; $('#pwKey').checked = !!k; $('#pwKey').dataset.k = k?.id || '';
  $('#pwKeyT').textContent = k ? `После входа поставить ключ «${k.name}» на сервер` : '';
  $('#pwAlt').hidden = !D.keys.length;
  $('#pwKeySel').innerHTML = D.keys.map(x => `<option value="${esc(x.id)}"${x.id === (usedKey ? D.keys.find(y => y.id !== usedKey.id)?.id : k?.id) ? ' selected' : ''}>«${esc(x.name)}» · ${esc(x.type.replace('ssh-', ''))}</option>`).join('');
  $('#pwOv')._cancel = () => { if (pwFor) { pwFor.state = 'closed'; tw(pwFor, 'Вход отменён. Нажмите Enter, чтобы попробовать снова.\n'); tabs(); pwFor = null; } };
  openOv('#pwOv');
}
$('#pwF').onsubmit = e => { e.preventDefault(); $('#pwOk').click(); };
$('#pwKeyGo').onclick = () => {
  const s = pwFor; if (!s) return; const srv = sOf(s.id), kid = $('#pwKeySel').value; if (!srv || !kid) return;
  srv.auth = kid; saveData(); pwFor = null; $('#pwOv')._cancel = null; closeOv($('#pwOv')); info(); connect(s);
};
$('#pwOk').onclick = () => {
  const s = pwFor, pw = $('#pwIn').value; if (!s || !pw) return $('#pwIn').focus();
  pwFor = null; $('#pwOv')._cancel = null; closeOv($('#pwOv'));
  s.install = $('#pwKey').checked && $('#pwKey').dataset.k ? $('#pwKey').dataset.k : null;
  connect(s, { password: pw, remember: $('#pwRem').checked });
};

/* ----- вкладки ----- */
function openTab(id, focus = true) {
  if (!sOf(id)) return;
  if (!open.includes(id)) open.push(id);
  const s = sess.get(id) || createSession(id);
  if (focus) act = id;
  W.classList.remove('navopen'); all();
  requestAnimationFrame(() => { if (act === id) fitActive(); if (s.state === 'idle') connect(s); if (focus) s.term.focus(); });
  return s;
}
function closeTab(id) {
  const s = sess.get(id);
  if (s) { if (s.sid) invoke('ssh_close', { sid: s.sid }).catch(() => {}); s.term.dispose(); s.el.remove(); sess.delete(id); }
  const i = open.indexOf(id); open = open.filter(x => x !== id);
  if (act === id) act = open[Math.max(0, i - 1)] || null;
  all(); if (act) sess.get(act)?.term.focus();
}
function closeAllSessions() { [...sess.keys()].forEach(id => { const s = sess.get(id); if (s.sid) invoke('ssh_close', { sid: s.sid }).catch(() => {}); s.term.dispose(); s.el.remove(); }); sess.clear(); open = []; act = null; }
function fitActive() { const s = sess.get(act); if (!s) return; try { s.fit.fit(); } catch {} }
new ResizeObserver(() => fitActive()).observe($('#termHost'));
function sendCmd(id, cmd) {
  let s = sess.get(id);
  if (!s) { if (!open.includes(id)) open.push(id); s = createSession(id); }
  const data = cmd + '\r';
  if (s.state === 'ready') invoke('ssh_write', { sid: s.sid, data }).catch(() => {});
  else { s.queue.push(data); if (s.state === 'idle' || s.state === 'closed') connect(s); }
}
function runSnippet(cmd, dz) {
  if (!act) return;
  const mode = $('#bc').value, srv = sOf(act);
  const ids = mode === 'all' ? D.servers.map(s => s.id) : mode === 'grp' ? D.servers.filter(s => s.group === srv.group).map(s => s.id) : [act];
  const go = () => { ids.forEach(id => sendCmd(id, cmd)); all(); if (ids.length > 1) toast(`Отправлено на ${ids.length} ${plural(ids.length, 'сервер', 'сервера', 'серверов')} — ответы во вкладках`); else sess.get(act)?.term.focus(); };
  if (dz || ids.length > 1) ask(ids.length > 1 ? `Выполнить на ${ids.length} ${plural(ids.length, 'сервере', 'серверах', 'серверах')}?` : `Выполнить на ${srv.name}?`, cmd, go, 'Выполнить');
  else go();
}

/* ================= отрисовка ================= */
let collapsed = new Set();
function list() {
  const el = $('#list');
  if (!D.servers.length) { el.innerHTML = '<div style="color:var(--mute);font-size:12.5px;padding:8px 6px">Пока пусто. Вставьте адрес в поле выше.</div>'; return; }
  el.innerHTML = D.groups.map(g => {
    const xs = D.servers.filter(s => s.group === g.id); if (!xs.length) return ''; const c = collapsed.has(g.id);
    return `<button class="grp${c ? ' col' : ''}" data-g="${esc(g.id)}" title="${esc(g.name)}"><span>${esc(g.name)} · ${xs.length}</span><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.6"><path d="m4 6 4 4 4-4"/></svg></button>` +
      (c ? '' : xs.map(s => `<div class="srv${s.id === act ? ' act' : ''}" data-id="${esc(s.id)}" role="button" tabindex="0" title="${esc(s.name)} — ${esc(s.user)}@${esc(s.host)}"><span class="bd">${esc(badge(s))}</span><span class="n">${esc(s.name)}</span><button class="ed" data-ed="${esc(s.id)}" aria-label="Изменить ${esc(s.name)}">⋯</button><span class="h">${esc(s.user)}@${esc(s.host)}${s.port != 22 ? ':' + s.port : ''}</span></div>`).join(''));
  }).join('');
}
function tabs() {
  const TB = $('#tabs');
  TB.innerHTML = open.map((id, i) => { const s = sOf(id), st = sess.get(id)?.state || 'idle'; return `<button class="tab${id === act ? ' act' : ''}" data-id="${esc(id)}" draggable="true" title="${esc(s.name)} — ${esc(s.user)}@${esc(s.host)}${i < 9 ? ' · Alt+' + (i + 1) : ''}"><span class="bd">${esc(badge(s))}</span><span class="nm">${esc(s.name)}</span><span class="dot ${st}"></span><span class="x" data-x="${esc(id)}" aria-label="Закрыть">✕</span></button>`; }).join('');
  $('#ttl').hidden = open.length > 0; $('#sesBtn').hidden = open.length < 2; $('#sesN').textContent = open.length + ' ' + plural(open.length, 'сессия', 'сессии', 'сессий');
  const a = TB.querySelector('.tab.act'); if (a) { const l = a.offsetLeft, w = a.offsetWidth; if (l < TB.scrollLeft) TB.scrollLeft = l - 4; else if (l + w > TB.scrollLeft + TB.clientWidth) TB.scrollLeft = l + w - TB.clientWidth + 4; }
  if ($('#sesMenu').classList.contains('open')) sesRender();
}
function emptyView() {
  const e = $('#empty');
  if (!D.servers.length) {
    e.innerHTML = `<div><svg class="big" viewBox="0 0 64 64"><use href="#logo"/></svg><h2>Добавьте первый сервер</h2><p>Вставьте строку подключения — как в обычном ssh. Имя и группу можно поменять потом.</p>
      <form class="eadd" id="eF"><input id="eIn" placeholder="root@1.2.3.4:22" spellcheck="false" aria-label="Адрес сервера"><button class="btn pri">Добавить</button></form>
      <div class="elinks"><button class="btn" id="eMany">Вставить списком</button><button class="btn" id="eCfg">Импорт из ~/.ssh/config</button></div></div>`;
    $('#eF').onsubmit = ev => { ev.preventDefault(); const p = parseTarget($('#eIn').value); if (!p) return toast('Пример: root@1.2.3.4:22'); const s = { id: 's' + uid(), ...p, name: autoName(p.host), group: groupId(''), auth: defAuth() }; D.servers.push(s); saveData(); openTab(s.id); };
    $('#eMany').onclick = () => { openAdd(null); setMode('many'); };
    $('#eCfg').onclick = () => { openAdd(null); setMode('many'); $('#aList').placeholder = 'Host nl-1\n  HostName 45.83.20.4\n  User root\n  Port 22'; };
  } else {
    e.innerHTML = `<div><svg class="big" viewBox="0 0 64 64"><use href="#logo"/></svg><h2>Выберите сервер</h2><p>Нажмите на сервер слева или найдите его через <kbd>Ctrl</kbd> <kbd>K</kbd>.</p><button class="btn pri" id="ePal">Открыть поиск</button></div>`;
    $('#ePal').onclick = openPal;
  }
}
const STATE_T = { ready: 'подключено', wait: 'подключение…', closed: 'отключено', idle: '' };
function info() {
  const s = sOf(act); if (!s) return;
  const g = gOf(s.group), k = kOf(s.auth), st = sess.get(act)?.state || 'idle';
  $('#info').innerHTML = `<span><b>${esc(s.user)}@${esc(s.host)}</b>:${s.port}</span><span>${esc(g?.name || '')}</span><button class="authb" id="authB" title="Изменить способ входа">${k ? 'ключ «' + esc(k.name) + '»' : savedPw.has(s.id) ? 'пароль сохранён' : 'вход по паролю'} ▾</button><span style="color:var(--t-${st === 'ready' ? 'ok' : st === 'closed' ? 'err' : 'warn'})">${STATE_T[st]}</span>`;
  $('#snips').innerHTML = D.snippets.filter(x => !x.g || x.g === s.group).map(x => `<button class="chip${x.dz ? ' dz' : ''}" data-sn="${esc(x.id)}" title="${esc(x.cmd)} · правый клик — изменить или удалить">${esc(x.name)}</button>`).join('') + '<button class="chip add" id="snAdd">+ команда</button>';
  const gx = D.servers.filter(x => x.group === s.group).length, cur = $('#bc').value;
  $('#bc').innerHTML = `<option value="one">только сюда</option>` + (gx > 1 ? `<option value="grp">на группу «${esc(g?.name)}» (${gx})</option>` : '') + (D.servers.length > 1 ? `<option value="all">на все серверы (${D.servers.length})</option>` : '');
  if ([...$('#bc').options].some(o => o.value === cur)) $('#bc').value = cur;
}
$('#info').addEventListener('click', e => { if (e.target.closest('#authB')) { openAdd(act); setTimeout(() => $('#aAuth').focus(), 60); } });
function sbar() {
  const s = sOf(act);
  $('#sbar').innerHTML = `<span>${D.servers.length} ${plural(D.servers.length, 'сервер', 'сервера', 'серверов')} · ${[...sess.values()].filter(x => x.state === 'ready').length} подключено</span>` + (s ? `<span>${esc(s.user)}@${esc(s.host)}:${s.port} · UTF-8</span>` : '') +
    `<span class="sp">${upd ? `<button id="sbUpd" class="updb">Обновить до ${esc(upd.version)}</button> ` : ''}<kbd>Ctrl K</kbd> поиск · <kbd>Alt N</kbd> сервер · <kbd>Ctrl Shift C/V</kbd> копировать/вставить</span><button id="sbFx">Фон: ${fxOn ? 'вкл' : 'выкл'}</button>`;
  $('#sbFx').onclick = () => setFx(!fxOn);
  $('#sbUpd') && ($('#sbUpd').onclick = askUpdate);
}
function all() {
  if (!D) return;
  if (act && !open.includes(act)) act = open[open.length - 1] || null;
  list(); tabs(); sbar();
  $('#empty').hidden = !!act; $('#term').hidden = !act;
  sess.forEach((s, id) => s.el.classList.toggle('on', id === act));
  if (act) { info(); requestAnimationFrame(fitActive); } else emptyView();
  if ($('#dw').classList.contains('open')) pvRender();
}

/* ================= модальные окна ================= */
const openOv = id => { $(id).classList.add('open'); setTimeout(() => $(id).querySelector('input:not([type=checkbox]):not([type=range]):not([type=file]),textarea,.btn.pri')?.focus(), 30); };
function closeOv(el) { el.classList.remove('open'); const c = el._cancel; el._cancel = null; c && c(); if (act && !$$('.ov.open').length) sess.get(act)?.term.focus(); }
$$('.ov').forEach(o => { o.addEventListener('mousedown', e => { if (e.target === o) closeOv(o); }); o.addEventListener('click', e => { if (e.target.closest('[data-close]')) closeOv(o); }); });
let cfCb = null;
function ask(t, p, cb, ok = 'Да') { $('#cfH').textContent = t; $('#cfP').textContent = p; $('#cfOk').textContent = ok; cfCb = cb; openOv('#cfOv'); }
$('#cfOk').onclick = () => { const cb = cfCb; cfCb = null; closeOv($('#cfOv')); cb && cb(); };
document.addEventListener('click', e => { const c = e.target.closest('[data-cp]'); if (c) copy(c.dataset.cp); });

/* ----- добавление сервера ----- */
let editId = null, addMode = 'one';
const grpOpts = sel => (D.groups.length ? D.groups : [{ id: '', name: 'Серверы' }]).map(g => `<option value="${esc(g.id)}"${g.id === sel ? ' selected' : ''}>${esc(g.name)}</option>`).join('') + '<option value="__new">+ Новая группа…</option>';
const authOpts = sel => D.keys.map(k => `<option value="${esc(k.id)}"${k.id === sel ? ' selected' : ''}>Ключ «${esc(k.name)}» · ${esc(k.type.replace('ssh-', ''))}</option>`).join('') + `<option value="pass"${sel === 'pass' ? ' selected' : ''}>Пароль — спросить при подключении</option>`;
function openAdd(id) {
  editId = id || null; const s = id && sOf(id);
  $('#addH').textContent = s ? 'Изменить сервер' : 'Добавить сервер'; $('#aOk').textContent = s ? 'Сохранить' : 'Добавить'; $('#aDel').hidden = !s; $('#addSeg').hidden = !!s;
  $('#aConn').value = s ? `${s.user}@${s.host}${s.port != 22 ? ':' + s.port : ''}` : ''; $('#aName').value = s ? s.name : ''; $('#aName').placeholder = 'Заполнится само';
  $('#aGrp').innerHTML = grpOpts(s ? s.group : sOf(act)?.group); $('#aNewL').hidden = true; $('#aNew').value = ''; $('#aAuth').innerHTML = authOpts(s ? s.auth : defAuth()); $('#aList').value = '';
  $('#aPwRow').hidden = !(s && savedPw.has(s.id));
  setMode('one'); parsedOne(); openOv('#addOv');
}
function setMode(m) { addMode = m; $$('#addSeg button').forEach(b => b.classList.toggle('act', b.dataset.m === m)); $('#mOne').hidden = m !== 'one'; $('#mMany').hidden = m !== 'many'; if (m === 'many') { prevMany(); setTimeout(() => $('#aList').focus(), 30); } else $('#aOk').textContent = editId ? 'Сохранить' : 'Добавить'; }
$('#addSeg').onclick = e => { const b = e.target.closest('button'); if (b) setMode(b.dataset.m); };
function parsedOne() { const v = $('#aConn').value, p = parseTarget(v); $('#aParsed').innerHTML = v.trim() ? (p ? `Хост <b>${esc(p.host)}</b> · пользователь <b>${esc(p.user)}</b> · порт <b>${p.port}</b>` : '<span style="color:var(--bad)">Не похоже на адрес. Пример: root@1.2.3.4:22</span>') : 'Можно вставить целиком: <code>ssh root@1.2.3.4 -p 2222</code>'; if (p && !editId) $('#aName').placeholder = autoName(p.host); }
$('#aConn').addEventListener('input', parsedOne);
$('#aGrp').addEventListener('change', () => { $('#aNewL').hidden = $('#aGrp').value !== '__new'; if (!$('#aNewL').hidden) $('#aNew').focus(); });
const prevHTML = it => it.map(x => x.err ? `<div class="pi err">Не разобрал: ${esc(x.err)}</div>` : `<div class="pi"><span class="g">${esc(x.grp || 'Серверы')}</span>${esc(x.name)}<code>${esc(x.user)}@${esc(x.host)}:${x.port}</code></div>`).join('');
function prevMany() { const it = parseList($('#aList').value); $('#aPrev').innerHTML = it.length ? prevHTML(it) : '<div class="parsed">По строке на сервер: <code>имя user@host:port</code>. Строка с <code>#</code> задаёт группу. Или вставьте ~/.ssh/config целиком.</div>'; const n = it.filter(x => !x.err).length; $('#aOk').textContent = n ? `Добавить ${n}` : 'Добавить'; }
$('#aList').addEventListener('input', prevMany);
$('#mOne').addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.tagName === 'INPUT') { e.preventDefault(); $('#aOk').click(); } });
$('#aOk').onclick = () => {
  if (addMode === 'many') { const made = addServers(parseList($('#aList').value), sOf(act)?.group); if (!made.length) return toast('Нечего добавлять'); closeOv($('#addOv')); all(); return toast(`Добавлено: ${made.length}`); }
  const p = parseTarget($('#aConn').value); if (!p) { $('#aConn').focus(); return toast('Укажите адрес, например root@1.2.3.4'); }
  let g = $('#aGrp').value; if (g === '__new') { const n = $('#aNew').value.trim(); if (!n) return $('#aNew').focus(); g = groupId(n); } else if (!g) g = groupId('');
  const v = { ...p, name: $('#aName').value.trim() || autoName(p.host), group: g, auth: $('#aAuth').value };
  if (editId) Object.assign(sOf(editId), v); else { const s = { id: 's' + uid(), ...v }; D.servers.push(s); saveData(); closeOv($('#addOv')); return openTab(s.id); }
  saveData(); closeOv($('#addOv')); all(); toast('Сохранено');
};
$('#aPwForget').onclick = () => invoke('password_forget', { serverId: editId }).then(() => { savedPw.delete(editId); $('#aPwRow').hidden = true; toast('Пароль удалён из хранилища'); info(); });
$('#aDel').onclick = () => { const s = sOf(editId); closeOv($('#addOv')); ask(`Удалить ${s.name}?`, 'Сервер пропадёт из списка. На самом сервере ничего не изменится.', () => { closeTab(s.id); invoke('password_forget', { serverId: s.id }).catch(() => {}); D.servers = D.servers.filter(x => x.id !== s.id); D.groups = D.groups.filter(g => D.servers.some(x => x.group === g.id) || D.snippets.some(n => n.g === g.id)); saveData(); all(); }, 'Удалить'); };
const qaHint = () => { const v = $('#qaIn').value, p = parseTarget(v); $('#qaHint').innerHTML = !v.trim() ? '<b>user@host:port</b> и Enter' : p ? `→ <b>${esc(p.user)}@${esc(p.host)}:${p.port}</b>` : '<span style="color:var(--bad)">Пример: root@1.2.3.4:22</span>'; };
$('#qaIn').addEventListener('input', qaHint);
$('#qaIn').addEventListener('paste', e => { const t = (e.clipboardData || window.clipboardData).getData('text'); if (t.includes('\n')) { e.preventDefault(); openAdd(null); setMode('many'); $('#aList').value = t; prevMany(); } });
$('#qa').addEventListener('submit', e => {
  e.preventDefault(); const p = parseTarget($('#qaIn').value); if (!$('#qaIn').value.trim()) return openAdd(null); if (!p) return toast('Пример: root@1.2.3.4:22');
  const s = { id: 's' + uid(), ...p, name: autoName(p.host), group: sOf(act)?.group || groupId(''), auth: defAuth() }; D.servers.push(s); saveData(); $('#qaIn').value = ''; qaHint(); openTab(s.id); toast('Добавлено — «⋯», чтобы переименовать');
});

/* ----- ключи ----- */
const installCmd = k => `mkdir -p ~/.ssh && echo '${k.pub}' >> ~/.ssh/authorized_keys && chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys`;
const keyHTML = (k, del) => `<div class="key"><b>${esc(k.name)}</b> <span style="color:var(--mute);font-size:12.5px">${esc(k.type)}</span>${del ? `<button class="btn ghost dz" data-kdel="${esc(k.id)}" style="float:right;height:28px;padding:0 10px">Удалить</button><button class="btn" data-kall="${esc(k.id)}" style="float:right;height:28px;padding:0 10px;margin-right:6px">Для всех серверов</button>` : ''}<small>${esc(k.fp)}</small>
  <div class="code sel">${esc(installCmd(k))}<button data-cp="${esc(installCmd(k))}">Копировать</button></div><span style="font-size:12px;color:var(--mute)">Выполните один раз на каждом сервере — или просто войдите по паролю: RemnaTerm предложит поставить ключ сам.</span></div>`;
const nextKeyName = base => D.keys.length ? (base || 'Ключ') + ' ' + (D.keys.length + 1) : 'Основной';
const keyOpts = `<button class="opt" data-ko="find"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="9" cy="9" r="5.5"/><path d="m13 13 4 4"/></svg><span><b>Найти ключи на компьютере</b><small>Посмотрим в папке C:\\Users\\Вы\\.ssh</small></span></button><div class="lk-list" id="kFound" hidden></div>
 <button class="opt" data-ko="file"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 6h5l2 2h7v8H3z"/></svg><span><b>Выбрать файл ключа</b><small>Приватный ключ OpenSSH или PEM</small></span></button>
 <button class="opt" data-ko="gen"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5"><circle cx="7" cy="13" r="3.5"/><path d="m9.5 10.5 7-7M14 6l2 2"/></svg><span><b>Создать новый ключ</b><small>ed25519 — короткий и надёжный</small></span></button>
 <button class="opt" data-ko="paste"><svg viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.5"><rect x="5" y="4" width="10" height="13" rx="1.5"/><path d="M8 3h4v2H8z"/></svg><span><b>Вставить текстом</b><small>Содержимое файла приватного ключа</small></span></button>
 <div id="kPaste" hidden><textarea class="i" id="kTxt" style="min-height:110px" spellcheck="false" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"></textarea><div style="display:flex;justify-content:flex-end;margin-top:6px"><button class="btn pri" id="kImpB">Добавить</button></div></div>`;
let ppRetry = null;
function withPassphrase(fn) {
  return fn(null).catch(e => {
    if (errText(e) !== 'NEED_PASSPHRASE') throw e;
    return new Promise((res, rej) => {
      $('#ppIn').value = ''; openOv('#ppOv');
      $('#ppOv')._cancel = () => rej(new Error('Отменено'));
      ppRetry = () => { const p = $('#ppIn').value; $('#ppOv')._cancel = null; closeOv($('#ppOv')); fn(p).then(res, rej); };
    });
  });
}
$('#ppF').onsubmit = e => { e.preventDefault(); ppRetry && ppRetry(); };
$('#ppOk').onclick = () => ppRetry && ppRetry();
function addKeyMeta(m) { D.keys.push(m); saveData(); setTimeout(() => offerKey(m), 300); toast(`Ключ «${m.name}» добавлен`); return m; }
function offerKey(k) {
  const xs = D.servers.filter(s => s.auth === 'pass' || !kOf(s.auth)); if (!xs.length || !W.classList.contains('pre') && $$('.ov.open').some(o => o.id !== 'keyOv')) return;
  ask(`Входить по ключу «${k.name}»?`, `${xs.length} ${plural(xs.length, 'сервер сейчас входит', 'сервера сейчас входят', 'серверов сейчас входят')} по паролю. Переключить их на этот ключ? Если ключа нет на сервере, RemnaTerm спросит пароль и поставит ключ сам.`, () => { xs.forEach(s => { s.auth = k.id; }); saveData(); all(); toast('Готово'); }, 'Переключить');
}
function bindKeyOpts(root, done) {
  const imp = p => p.then(m => done(addKeyMeta(m))).catch(e => { if (errText(e) !== 'Отменено') toast(errText(e)); });
  root.querySelectorAll('[data-ko]').forEach(b => b.onclick = () => {
    const m = b.dataset.ko;
    if (m === 'find') invoke('key_find_local').then(list => {
      const box = root.querySelector('#kFound'); box.hidden = false;
      box.innerHTML = list.length ? list.map(k => `<button class="lk-item" data-path="${esc(k.path)}" data-name="${esc(k.name)}">${esc(k.name)}</button>`).join('') : '<div style="color:var(--mute);font-size:12.5px">В папке .ssh ключей не нашлось.</div>';
    });
    if (m === 'file') { const fi = $('#fileIn'); fi.value = ''; fi.onchange = async () => { const f = fi.files[0]; if (!f) return; if (f.size > 65536) return toast('Файл слишком большой для ключа'); const text = await f.text(); imp(withPassphrase(pp => invoke('key_import', { text, passphrase: pp, name: f.name.replace(/\.[^.]+$/, '') || nextKeyName() }))); }; fi.click(); }
    if (m === 'gen') imp(invoke('key_generate', { name: nextKeyName() }));
    if (m === 'paste') { root.querySelector('#kPaste').hidden = false; root.querySelector('#kTxt').focus(); }
  });
  root.addEventListener('click', e => { const b = e.target.closest('[data-path]'); if (!b) return; imp(withPassphrase(pp => invoke('key_import_path', { path: b.dataset.path, passphrase: pp, name: b.dataset.name }))); });
  root.querySelector('#kImpB').onclick = () => { const text = root.querySelector('#kTxt').value; imp(withPassphrase(pp => invoke('key_import', { text, passphrase: pp, name: nextKeyName('Импорт') }))); };
}
function renderKeys() { const b = $('#keyBox'); b.innerHTML = (D.keys.length ? D.keys.map(k => keyHTML(k, true)).join('') : '') + `<div style="font-weight:600;margin:12px 0 8px">${D.keys.length ? 'Добавить ещё' : 'Добавьте ключ'}</div>` + keyOpts; bindKeyOpts(b, () => { renderKeys(); info(); }); }
$('#keyBox').addEventListener('click', e => { const a = e.target.closest('[data-kall]'); if (a) { const k = kOf(a.dataset.kall); return ask(`Входить по ключу «${k.name}» на все серверы?`, `Ключ будет выбран для всех ${D.servers.length} серверов. Если его нет на каком-то сервере, RemnaTerm спросит пароль и поставит ключ сам.`, () => { D.servers.forEach(s => { s.auth = k.id; }); saveData(); all(); toast('Готово'); }, 'Да, для всех'); } const d = e.target.closest('[data-kdel]'); if (!d) return; const k = kOf(d.dataset.kdel); ask(`Удалить ключ «${k.name}»?`, 'Он исчезнет из хранилища. Серверы с этим ключом будут спрашивать пароль.', () => invoke('key_delete', { id: k.id }).then(() => { D.keys = D.keys.filter(x => x.id !== k.id); D.servers.forEach(s => { if (s.auth === k.id) s.auth = 'pass'; }); saveData(); renderKeys(); info(); }).catch(e => toast(errText(e))), 'Удалить'); });

/* ----- быстрые команды ----- */
let snEdit = null;
function openSnippet(sn) {
  snEdit = sn || null; $('#snH').textContent = sn ? 'Изменить команду' : 'Быстрая команда';
  $('#snName').value = sn?.name || ''; $('#snCmd').value = sn?.cmd || ''; $('#snDz').checked = !!sn?.dz;
  $('#snGrp').innerHTML = `<option value="">На всех серверах</option>` + D.groups.map(g => `<option value="${esc(g.id)}"${g.id === (sn ? sn.g : sOf(act)?.group) ? ' selected' : ''}>Группа «${esc(g.name)}»</option>`).join('');
  if (sn && !sn.g) $('#snGrp').value = '';
  $('#snOk').textContent = 'Сохранить'; openOv('#snOv');
}
$('#snOk').onclick = () => { const n = $('#snName').value.trim(), c = $('#snCmd').value.trim(); if (!c) return $('#snCmd').focus(); const v = { name: n || c.slice(0, 18), cmd: c, g: $('#snGrp').value, dz: $('#snDz').checked }; if (snEdit) Object.assign(snEdit, v); else D.snippets.push({ id: 'n' + uid(), ...v }); saveData(); closeOv($('#snOv')); info(); };
$('#snips').addEventListener('click', e => { if (e.target.id === 'snAdd') return openSnippet(null); const b = e.target.closest('[data-sn]'); if (b) { const sn = D.snippets.find(x => x.id === b.dataset.sn); runSnippet(sn.cmd, sn.dz); } });
$('#snips').addEventListener('contextmenu', e => { const b = e.target.closest('[data-sn]'); if (!b) return; e.preventDefault(); const sn = D.snippets.find(x => x.id === b.dataset.sn); hkDialog(sn.name, `<div class="fp">${esc(sn.cmd)}</div>`, [{ label: 'Удалить', cls: 'dz l', fn: () => { D.snippets = D.snippets.filter(x => x !== sn); saveData(); info(); } }, { label: 'Изменить', fn: () => openSnippet(sn) }, { label: 'Готово', cls: 'pri' }]); });

/* ----- поиск ----- */
let palItems = [], palI = 0;
function palRender() {
  const q = $('#palIn').value.toLowerCase().trim();
  palItems = [...D.servers.map(s => ({ t: 's', id: s.id, label: s.name, sub: `${s.user}@${s.host}`, g: gOf(s.group)?.name || '' })), ...(act ? D.snippets.filter(x => !x.g || x.g === sOf(act).group).map(x => ({ t: 'c', sn: x, label: x.name, sub: x.cmd, g: 'команда' })) : []), { t: 'a', label: 'Добавить сервер', sub: 'Alt+N', g: '' }, { t: 'k', label: 'SSH-ключи', sub: '', g: '' }, { t: 'o', label: 'Оформление', sub: 'параметры → темы, цвета, шрифты', g: '' }, { t: 'p', label: 'Параметры', sub: 'Ctrl+,', g: '' }, { t: 'l', label: 'Заблокировать', sub: 'Ctrl+Shift+L', g: '' }]
    .filter(x => !q || (x.label + ' ' + x.sub + ' ' + x.g).toLowerCase().includes(q)).slice(0, 60);
  palI = Math.min(palI, Math.max(0, palItems.length - 1));
  $('#palList').innerHTML = palItems.map((x, i) => `<li class="${i === palI ? 'act' : ''}" data-i="${i}">${esc(x.label)}<span>${esc(x.g ? x.g + ' · ' : '')}${esc(x.sub)}</span></li>`).join('') || '<li>Ничего не нашлось</li>';
  $('#palList .act')?.scrollIntoView({ block: 'nearest' });
}
function palGo(i) { const x = palItems[i]; if (!x) return; closeOv($('#palOv')); ({ s: () => openTab(x.id), c: () => runSnippet(x.sn.cmd, x.sn.dz), a: () => openAdd(null), k: () => { renderKeys(); openOv('#keyOv'); }, o: openTheme, p: openSet, l: lockApp })[x.t](); }
function openPal() { $('#palIn').value = ''; palI = 0; palRender(); openOv('#palOv'); }
$('#palIn').addEventListener('input', () => { palI = 0; palRender(); });
$('#palIn').addEventListener('keydown', e => { if (e.key === 'ArrowDown') { e.preventDefault(); palI = Math.min(palI + 1, palItems.length - 1); palRender(); } else if (e.key === 'ArrowUp') { e.preventDefault(); palI = Math.max(palI - 1, 0); palRender(); } else if (e.key === 'Enter') { e.preventDefault(); palGo(palI); } });
$('#palList').onclick = e => { const l = e.target.closest('[data-i]'); if (l) palGo(+l.dataset.i); };

/* ----- параметры ----- */
/* ----- общие параметры (вкладка в панели «Параметры») ----- */
function genHTML() {
  const hasPw = ST?.hasPassword;
  const helloS = !ST?.helloAvailable ? 'Не настроен в Windows' : !hasPw ? 'Нужен мастер-пароль' : 'Разблокировать без мастер-пароля';
  return `<div class="sub">Безопасность</div>
    <div class="row"><span>Windows Hello<small style="display:block;text-align:left;font:12px var(--ui)">${helloS}</small></span><input type="checkbox" class="sw" id="sHello"${ST?.hello ? ' checked' : ''}${!hasPw || !ST?.helloAvailable ? ' disabled' : ''} aria-label="Windows Hello"></div>
    <div class="row"><span>Блокировать при бездействии</span><select id="sAuto"${hasPw ? '' : ' disabled'} aria-label="Блокировать при бездействии">${[[0, 'Никогда'], [5, 'Через 5 минут'], [15, 'Через 15 минут'], [30, 'Через 30 минут'], [60, 'Через час']].map(([v, t]) => `<option value="${v}"${(S.autolock || 0) === v ? ' selected' : ''}>${t}</option>`).join('')}</select></div>
    <div class="row"><span>Заблокировать сейчас<small style="display:block;text-align:left;font:12px var(--ui)">${hasPw ? 'Понадобится мастер-пароль' : 'Мастер-пароль не задан'}</small></span><button class="btn" id="sLock"${hasPw ? '' : ' disabled'}>Заблокировать</button></div>
    <div class="sub">Ключи</div>
    <div class="row"><span>SSH-ключи<small style="display:block;text-align:left;font:12px var(--ui)">${D ? D.keys.length + ' ' + plural(D.keys.length, 'ключ', 'ключа', 'ключей') : ''}</small></span><button class="btn" id="sKeys">Открыть</button></div>
    <div class="sub">Обновления</div>
    <div class="row"><span>Версия ${esc(appVer)}<small style="display:block;text-align:left;font:12px var(--ui)">${upd ? 'Доступна версия ' + esc(upd.version) : 'Обновления проверяются по подписи разработчика'}</small></span><button class="btn${upd ? ' pri' : ''}" id="sUpd">${upd ? 'Обновить' : 'Проверить'}</button></div>
    <div class="row"><span>Проверять при запуске</span><input type="checkbox" class="sw" id="sUpdAuto"${S.autoUpdate !== false ? ' checked' : ''} aria-label="Проверять обновления при запуске"></div>
    <div class="sub">Данные</div>
    <div class="row"><span>Удалить все данные<small style="display:block;text-align:left;font:12px var(--ui)">Серверы, ключи и пароль. Снова откроется первый запуск.</small></span><button class="btn dz" id="sReset">Удалить</button></div>
    <p style="color:var(--mute);font-size:12px;margin:16px 0 0">RemnaTerm ${esc(appVer)} · GPL-3.0 · github.com/f1sd/RemnaTerm</p>`;
}
function bindGen() {
  $('#sHello').onchange = e => { const on = e.target.checked; invoke('vault_set_hello', { on }).then(refreshStatus).then(() => { toast(on ? 'Windows Hello включён' : 'Windows Hello выключен'); dwRender(); }).catch(err => { e.target.checked = !on; toast(errText(err)); }); };
  $('#sAuto').onchange = e => { S.autolock = +e.target.value; saveSettings(); };
  $('#sLock').onclick = () => { $('#dw').classList.remove('open'); lockApp(); };
  $('#sKeys').onclick = () => { renderKeys(); openOv('#keyOv'); };
  $('#sUpd').onclick = () => upd ? askUpdate() : checkUpdates(true);
  $('#sUpdAuto').onchange = e => { S.autoUpdate = e.target.checked; saveSettings(); };
  $('#sReset').onclick = () => ask('Удалить все данные?', 'Серверы, ключи, сохранённые пароли и мастер-пароль будут удалены с этого компьютера. Отменить нельзя.', async () => { $('#dw').classList.remove('open'); closeAllSessions(); await invoke('vault_reset').catch(e => toast(errText(e))); D = null; await refreshStatus(); startSetup(0); }, 'Удалить всё');
}
const openSet = () => openPanel('gen');

/* ================= первый запуск ================= */
let su = 0, playTok = 0, suDraft = '';
const SU = ['Защита', 'SSH-ключ', 'Серверы', 'Готово'];
function strength(p) { let s = 0; if (p.length >= 8) s++; if (p.length >= 12) s++; if (/[A-ZА-Я]/.test(p) && /[a-zа-я]/.test(p)) s++; if (/\d/.test(p)) s++; if (/[^\w\s]/.test(p)) s++; return Math.min(4, s); }
function play(el, items, done) {
  const tok = ++playTok; el.innerHTML = ''; let i = 0; const fast = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const next = () => {
    if (tok !== playTok) return; if (i >= items.length) return done && done();
    const it = items[i++]; const d = document.createElement('div'); el.appendChild(d); el.scrollTop = el.scrollHeight;
    if (it.cmd) { d.className = 'c cur'; let k = 0; const iv = setInterval(() => { if (tok !== playTok) return clearInterval(iv); d.textContent = '> ' + it.cmd.slice(0, ++k); if (k >= it.cmd.length) { clearInterval(iv); d.classList.remove('cur'); setTimeout(next, 280); } }, fast ? 0 : 26); }
    else { d.className = 'ln ' + (it.c || ''); d.textContent = it.s; setTimeout(next, fast ? 0 : (it.d || 300)); }
  };
  next();
}
function startSetup(step) { W.classList.add('pre'); $('#lock').classList.remove('on'); su = step; suRender(); $('#setup').classList.add('on'); }
function suRender() {
  const b = $('#setup');
  const head = `<div class="pips">${SU.map((t, i) => `<i class="${i <= su ? 'on' : ''}"></i>`).join('')}</div><div class="pipl">Шаг ${su + 1} из ${SU.length} · ${SU[su]}</div>`;
  if (su === 0) {
    b.innerHTML = `<div class="su">${head}<svg class="logo" viewBox="0 0 64 64"><use href="#logo"/></svg><h1>Добро пожаловать в RemnaTerm</h1><p class="s">RemnaTerm хранит ключи и пароли серверов только на этом компьютере. Задайте мастер-пароль — без него их никто не прочитает.</p>
      <form id="pwCF" class="f" autocomplete="off"><label class="w2">Мастер-пароль<input class="i" type="password" id="pw1" autocomplete="new-password"><div class="meter"><i id="pwM"></i></div><span id="pwSt" style="font-size:12px"></span></label>
      <label class="w2">Повторите<input class="i" type="password" id="pw2" autocomplete="new-password"></label>
      ${ST?.helloAvailable ? '<label class="w2 tg" style="flex-direction:row;color:var(--ink)"><span>Разблокировать через Windows Hello<small>Отпечаток, лицо или PIN вместо пароля</small></span><input type="checkbox" class="sw" id="pwH" checked></label>' : ''}</form>
      <div class="dr"><button class="btn ghost l" id="suSkip">Без пароля</button><button class="btn pri" id="suNext" disabled>Далее</button></div></div>`;
    const chk = () => { const p = $('#pw1').value, s = strength(p); $('#pwM').style.width = (p ? 25 * Math.max(1, s) : 0) + '%'; $('#pwM').style.background = ['var(--bad)', 'var(--bad)', 'var(--warn)', 'var(--ok)', 'var(--ok)'][s]; $('#pwSt').textContent = p ? ['Слишком простой', 'Слабый', 'Средний', 'Хороший', 'Надёжный'][s] : 'Не короче 8 символов'; $('#pwSt').style.color = p ? '' : 'var(--mute)'; $('#suNext').disabled = !(p.length >= 8 && p === $('#pw2').value); };
    $('#pw1').oninput = chk; $('#pw2').oninput = chk; chk(); setTimeout(() => $('#pw1').focus(), 40);
    $('#pwCF').onsubmit = e => { e.preventDefault(); $('#suNext').click(); };
    $('#pw2').onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); $('#suNext').click(); } };
    const create = async (password, hello) => { try { await invoke('vault_create', { password, hello }); D = fresh(); saveData(); await refreshStatus(); su = 1; suRender(); } catch (e) { toast(errText(e)); $('#suNext') && ($('#suNext').disabled = false, $('#suNext').textContent = 'Далее'); } };
    $('#suNext').onclick = () => { if ($('#suNext').disabled) return; $('#suNext').disabled = true; $('#suNext').textContent = 'Шифрую…'; create($('#pw1').value, !!$('#pwH')?.checked); };
    $('#suSkip').onclick = () => ask('Продолжить без пароля?', 'Хранилище будет защищено только вашей учётной записью Windows. Задать пароль позже можно, удалив данные и пройдя настройку заново.', () => create(null, false), 'Без пароля');
  }
  if (su === 1) {
    const draw = () => {
      const k = D.keys[D.keys.length - 1];
      b.innerHTML = `<div class="su">${head}<h1>SSH-ключ</h1><p class="s">Одним ключом входим на все серверы — без паролей. Возьмите свой или создайте новый.</p><div id="suK">${k ? keyHTML(k) + '<details><summary style="cursor:pointer;color:var(--mute);font-size:13px;margin:6px 0">Добавить ещё ключ</summary>' + keyOpts + '</details>' : keyOpts}</div>
        <div class="dr">${k ? '' : '<button class="btn ghost l" id="suNoKey">Позже — входить по паролю</button>'}<button class="btn pri" id="suNext"${k ? '' : ' disabled'}>Далее</button></div></div>`;
      bindKeyOpts($('#suK'), draw);
      $('#suNext').onclick = () => { su = 2; suRender(); };
      $('#suNoKey') && ($('#suNoKey').onclick = () => { su = 2; suRender(); });
    };
    draw();
  }
  if (su === 2) {
    b.innerHTML = `<div class="su">${head}<h1>Ваши серверы</h1><p class="s">Вставьте списком — по строке на сервер. <code>#</code> начинает группу. Можно вставить ~/.ssh/config целиком.</p>
      <textarea class="i" id="suL" spellcheck="false" placeholder="# Панель&#10;root@185.22.14.10&#10;# Бот&#10;root@185.22.14.11&#10;# Ноды&#10;nl-1 root@45.83.20.4&#10;de-1 root@91.107.3.88:2222"></textarea><div class="plist" id="suP"></div>
      <div class="dr"><button class="btn l" id="suBack">Назад</button><button class="btn ghost" id="suLater">Добавлю позже</button><button class="btn pri" id="suNext" disabled>Далее</button></div></div>`;
    const ta = $('#suL'); ta.value = suDraft;
    const pv = () => { suDraft = ta.value; const it = parseList(ta.value); $('#suP').innerHTML = prevHTML(it); const n = it.filter(x => !x.err).length; $('#suNext').disabled = !n; $('#suNext').textContent = n ? `Добавить ${n}` : 'Далее'; };
    ta.oninput = pv; pv(); ta.focus();
    $('#suBack').onclick = () => { su = 1; suRender(); }; $('#suLater').onclick = () => { suDraft = ''; su = 3; suRender(); }; $('#suNext').onclick = () => { su = 3; suRender(); };
  }
  if (su === 3) {
    const it = parseList(suDraft).filter(x => !x.err), k = D.keys[D.keys.length - 1];
    b.innerHTML = `<div class="su">${head}<h1>Всё готово</h1><p class="s">Вот что сохранено на этом компьютере.</p><div class="mt"><div class="dots"><i></i><i></i><i></i></div><pre id="suT"></pre></div>
      <div class="dr"><button class="btn l" id="suBack">Назад</button><button class="btn pri" id="suFin" disabled>Открыть RemnaTerm</button></div></div>`;
    const ls = [{ cmd: 'Сохраняю настройки' }, { s: ST?.hasPassword ? '✔ Хранилище зашифровано мастер-паролем (Argon2id + XChaCha20-Poly1305)' + (ST?.hello ? ' · Windows Hello включён' : '') : '• Хранилище защищено учётной записью Windows (DPAPI)', c: ST?.hasPassword ? 'ok' : 'w' }, { s: k ? `✔ Ключ «${k.name}» · ${k.type}` : '• Вход по паролю — ключ можно добавить позже', c: k ? 'ok' : 'w' }];
    it.forEach(x => ls.push({ s: `✔ ${x.grp || 'Серверы'} → ${x.name}  ${x.user}@${x.host}:${x.port}`, c: 'ok', d: 160 }));
    ls.push({ s: it.length ? `ℹ ${it.length} ${plural(it.length, 'сервер', 'сервера', 'серверов')} — откройте любой из списка слева` : 'ℹ Серверы можно добавить в главном окне', c: 'inf' });
    play($('#suT'), ls, () => { $('#suFin').disabled = false; $('#suFin').focus(); });
    $('#suBack').onclick = () => { playTok++; su = 2; suRender(); };
    $('#suFin').onclick = () => { addServers(it); suDraft = ''; D.setup = true; saveData(); playTok++; enterMain(); toast(it.length ? 'Готово — добавлено ' + it.length : 'Готово'); };
  }
}

/* ================= блокировка ================= */
function showLock() {
  W.classList.add('pre'); $('#setup').classList.remove('on'); const l = $('#lock');
  l.innerHTML = `<div class="su lk"><svg class="logo" viewBox="0 0 64 64"><use href="#logo"/></svg><h1>RemnaTerm заблокирован</h1><p class="s">Введите мастер-пароль, чтобы открыть ключи и серверы.</p>
    <form id="lkF"><input class="i" type="password" id="lkP" placeholder="Мастер-пароль" autocomplete="current-password" aria-label="Мастер-пароль"><div id="lkE" style="color:var(--bad);font-size:12.5px;min-height:20px;margin-top:6px"></div>
    <button class="btn pri" id="lkB" style="width:100%">Разблокировать</button></form>${ST?.hello ? '<button class="btn" id="lkH" style="width:100%;margin-top:8px">Войти через Windows Hello</button>' : ''}
    <button class="btn ghost" id="lkR" style="margin-top:10px;font-size:12.5px;color:var(--mute)">Забыли пароль?</button></div>`;
  l.classList.add('on'); setTimeout(() => $('#lkP').focus(), 40);
  $('#lkF').onsubmit = async e => {
    e.preventDefault(); const p = $('#lkP').value; if (!p) return;
    $('#lkB').disabled = true; $('#lkB').textContent = 'Проверяю…'; $('#lkE').textContent = '';
    try { await invoke('vault_unlock', { password: p }); await afterUnlock(); }
    catch (err) { $('#lkE').textContent = errText(err); $('#lkP').select(); $('#lkB').disabled = false; $('#lkB').textContent = 'Разблокировать'; }
  };
  $('#lkH') && ($('#lkH').onclick = () => invoke('vault_unlock_hello').then(afterUnlock).catch(e => { $('#lkE').textContent = errText(e); }));
  $('#lkR').onclick = () => ask('Сбросить данные?', 'Без мастер-пароля сохранённые ключи прочитать нельзя — даже разработчику. Можно удалить всё и настроить заново.', async () => { await invoke('vault_reset').catch(() => {}); await refreshStatus(); startSetup(0); }, 'Удалить и начать заново');
  if (ST?.hello) setTimeout(() => $('#lkH')?.click(), 250);
}
async function afterUnlock() { await refreshStatus(); await loadData(); }
async function lockApp() {
  if (!ST?.hasPassword) return toast('Сначала задайте мастер-пароль');
  closeAllSessions(); $$('.ov.open').forEach(o => { o._cancel = null; o.classList.remove('open'); }); $('#dw').classList.remove('open');
  D = null; savedPw = new Set();
  await invoke('vault_lock').catch(() => {}); await refreshStatus(); showLock();
}
let lastAct = Date.now();
const bump = () => { lastAct = Date.now(); };
['keydown', 'mousedown', 'mousemove', 'wheel'].forEach(t => addEventListener(t, bump, { passive: true }));
setInterval(() => { if (D && S.autolock && ST?.hasPassword && Date.now() - lastAct > S.autolock * 60000) lockApp(); }, 20000);

/* ================= обновления ================= */
// Обновления скачиваются с GitHub Releases. Установщик проверяется по подписи
// разработчика (ключ в tauri.conf.json) — поддельное обновление не установится.
let upd = null, appVer = '', updBusy = false;
getVersion().then(v => { appVer = v; }).catch(() => {});
async function checkUpdates(manual) {
  try {
    const u = await checkUpdate();
    upd = u || null;
    if (D && !W.classList.contains('pre')) sbar();
    if ($('#dw').classList.contains('open') && dwTab === 'gen') dwRender();
    if (u && manual) askUpdate(); else if (u) toast(`Доступна версия ${u.version} — кнопка «Обновить» внизу справа`); else if (manual) toast('У вас последняя версия');
  } catch (e) { if (manual) toast('Не удалось проверить обновления: ' + errText(e)); }
}
function askUpdate() {
  if (!upd || updBusy) return;
  const notes = (upd.body || '').trim().slice(0, 400);
  ask(`Обновить до версии ${upd.version}?`, (notes ? notes + '\n\n' : '') + 'RemnaTerm скачает обновление, проверит подпись, установит его и перезапустится. Открытые сессии закроются, серверы и ключи сохранятся.', doUpdate, 'Обновить');
}
async function doUpdate() {
  if (!upd || updBusy) return; updBusy = true;
  let total = 0, got = 0; const label = t => { const b = $('#sbUpd'); if (b) b.textContent = t; };
  label('Скачиваю обновление…'); toast('Скачиваю обновление…');
  try {
    await upd.downloadAndInstall(ev => {
      if (ev.event === 'Started') total = ev.data.contentLength || 0;
      else if (ev.event === 'Progress') { got += ev.data.chunkLength; label(total ? `Обновление ${Math.min(100, Math.round(got * 100 / total))}%` : 'Скачиваю…'); }
      else if (ev.event === 'Finished') label('Устанавливаю…');
    });
    closeAllSessions(); await relaunch();
  } catch (e) { updBusy = false; label(`Обновить до ${upd.version}`); toast('Не удалось обновить: ' + errText(e)); }
}

/* ================= запуск ================= */
async function refreshStatus() { ST = await invoke('vault_status'); return ST; }
async function loadData() {
  D = Object.assign(fresh(), await invoke('data_get'));
  savedPw = new Set(await invoke('password_saved').catch(() => []));
  if (!D.setup) return startSetup(1);
  enterMain();
}
function enterMain() { $('#setup').classList.remove('on'); $('#lock').classList.remove('on'); W.classList.remove('pre'); $('#lockBtn').hidden = !ST?.hasPassword; qaHint(); all(); if (!enterMain.done && S.autoUpdate !== false) { enterMain.done = true; setTimeout(() => checkUpdates(false), 4000); } }

/* ================= окно ================= */
function isAppShortcut(e) {
  const k = e.key.toLowerCase(), c = e.ctrlKey || e.metaKey;
  return (c && k === 'k') || (e.altKey && (k === 'n' || e.code === 'KeyN')) || (c && e.shiftKey && (e.code === 'KeyW' || e.code === 'KeyL')) || (c && e.code === 'Comma') || (e.altKey && /^Digit[1-9]$/.test(e.code)) || (c && e.code === 'Tab');
}
addEventListener('keydown', e => {
  if (!D || W.classList.contains('pre')) return; const k = e.key.toLowerCase();
  if (e.key === 'Escape') { const o = $$('.ov.open').pop(); if (o) closeOv(o); else if ($('#dw').classList.contains('open')) $('#dw').classList.remove('open'); else if ($('#sesMenu').classList.contains('open')) $('#sesMenu').classList.remove('open'); W.classList.remove('navopen'); return; }
  if ((e.ctrlKey || e.metaKey) && k === 'k') { e.preventDefault(); $('#palOv').classList.contains('open') ? closeOv($('#palOv')) : openPal(); return; }
  if ($$('.ov.open').length) return;
  if (e.altKey && (k === 'n' || e.code === 'KeyN')) { e.preventDefault(); openAdd(null); }
  else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.code === 'KeyW' && act) { e.preventDefault(); closeTab(act); }
  else if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.code === 'KeyL') { e.preventDefault(); lockApp(); }
  else if ((e.ctrlKey || e.metaKey) && e.code === 'Comma') { e.preventDefault(); $('#dw').classList.contains('open') ? $('#dw').classList.remove('open') : openSet(); }
  else if (e.altKey && /^Digit[1-9]$/.test(e.code) && open[+e.code.slice(5) - 1]) { e.preventDefault(); act = open[+e.code.slice(5) - 1]; all(); sess.get(act)?.term.focus(); }
  else if (e.ctrlKey && e.code === 'Tab' && open.length > 1) { e.preventDefault(); const i = open.indexOf(act); act = open[(i + (e.shiftKey ? -1 : 1) + open.length) % open.length]; all(); sess.get(act)?.term.focus(); }
});
$('#cMin').onclick = () => appWin.minimize();
$('#cMax').onclick = () => appWin.toggleMaximize();
$('#cClose').onclick = () => appWin.close();
async function syncMax() { const m = await appWin.isMaximized().catch(() => false); $('#cMaxI').innerHTML = m ? '<path d="M2 0h8v8M0 2h8v8H0z" fill="none" stroke="currentColor"/>' : '<rect x=".5" y=".5" width="9" height="9" fill="none" stroke="currentColor"/>'; $('#cMax').setAttribute('aria-label', m ? 'Восстановить' : 'Развернуть'); }
appWin.onResized(syncMax); syncMax();
const winRO = new ResizeObserver(() => { const w = W.clientWidth; W.classList.toggle('c1', w < 900 && w >= 600); W.classList.toggle('c2', w < 600); if (w >= 900) W.classList.remove('navopen'); });
winRO.observe(W);
$('#navBtn').onclick = () => W.classList.toggle('navopen');
$('main').addEventListener('mousedown', () => W.classList.remove('navopen'));
$('#lockBtn').onclick = lockApp;

$('#list').addEventListener('click', e => {
  const ed = e.target.closest('[data-ed]'); if (ed) { e.stopPropagation(); return openAdd(ed.dataset.ed); }
  const g = e.target.closest('[data-g]'); if (g) { if (W.classList.contains('c1') && !W.classList.contains('navopen')) return W.classList.add('navopen'); collapsed.has(g.dataset.g) ? collapsed.delete(g.dataset.g) : collapsed.add(g.dataset.g); S.collapsed = [...collapsed]; saveSettings(); return all(); }
  const s = e.target.closest('.srv'); if (s) openTab(s.dataset.id);
});
$('#list').addEventListener('keydown', e => { const s = e.target.closest('.srv'); if (s && e.key === 'Enter' && e.target === s) openTab(s.dataset.id); });
const TBar = $('#tabs');
TBar.addEventListener('click', e => { const x = e.target.closest('[data-x]'); if (x) { e.stopPropagation(); return closeTab(x.dataset.x); } const b = e.target.closest('.tab'); if (b) { act = b.dataset.id; all(); sess.get(act)?.term.focus(); } });
TBar.addEventListener('auxclick', e => { const b = e.target.closest('.tab'); if (b && e.button === 1) { e.preventDefault(); closeTab(b.dataset.id); } });
TBar.addEventListener('wheel', e => { if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) { TBar.scrollLeft += e.deltaY; e.preventDefault(); } }, { passive: false });
let dragId = null;
TBar.addEventListener('dragstart', e => { const b = e.target.closest('.tab'); if (!b) return; dragId = b.dataset.id; b.classList.add('drag'); try { e.dataTransfer.setData('text/plain', dragId); } catch {} });
TBar.addEventListener('dragover', e => { const b = e.target.closest('.tab'); if (!b || !dragId) return; e.preventDefault(); TBar.querySelectorAll('.over').forEach(x => x.classList.remove('over')); b.classList.add('over'); });
TBar.addEventListener('dragend', () => { dragId = null; TBar.querySelectorAll('.drag,.over').forEach(x => x.classList.remove('drag', 'over')); });
TBar.addEventListener('drop', e => { const b = e.target.closest('.tab'); if (!b || !dragId) return; e.preventDefault(); const to = b.dataset.id; if (to !== dragId) { open = open.filter(i => i !== dragId); open.splice(open.indexOf(to), 0, dragId); } dragId = null; all(); });
const M = $('#sesMenu');
function sesRender() {
  const q = $('#sesQ').value.toLowerCase().trim(); const xs = open.map(sOf).filter(s => s && (!q || (s.name + ' ' + s.host).toLowerCase().includes(q)));
  $('#sesList').innerHTML = xs.map(s => `<li class="${s.id === act ? 'act' : ''}" data-id="${esc(s.id)}"><span class="bd">${esc(badge(s))}</span><span class="nm">${esc(s.name)}</span><button class="x" data-x="${esc(s.id)}" aria-label="Закрыть">✕</button><span class="hs">${esc(s.user)}@${esc(s.host)}</span></li>`).join('') || '<li style="color:var(--mute)">Ничего не нашлось</li>';
}
$('#sesBtn').onclick = e => { e.stopPropagation(); const r = $('#sesBtn').getBoundingClientRect(); M.style.left = Math.max(8, Math.min(r.right - 320, innerWidth - 328)) + 'px'; if (M.classList.toggle('open')) { $('#sesQ').value = ''; sesRender(); $('#sesQ').focus(); } };
document.addEventListener('mousedown', e => { if (M.classList.contains('open') && !M.contains(e.target) && !e.target.closest('#sesBtn')) M.classList.remove('open'); });
M.addEventListener('keydown', e => { if (e.key === 'Escape') M.classList.remove('open'); if (e.key === 'Enter') { const l = $('#sesList [data-id]'); if (l) { M.classList.remove('open'); act = l.dataset.id; all(); sess.get(act)?.term.focus(); } } });
$('#sesQ').addEventListener('input', sesRender);
$('#sesList').addEventListener('click', e => { const x = e.target.closest('[data-x]'); if (x) { e.stopPropagation(); closeTab(x.dataset.x); return open.length ? sesRender() : M.classList.remove('open'); } const l = e.target.closest('[data-id]'); if (l) { M.classList.remove('open'); act = l.dataset.id; all(); sess.get(act)?.term.focus(); } });
$('#sesOthers').onclick = () => { open.filter(i => i !== act).forEach(closeTab); M.classList.remove('open'); };
$('#sesAll').onclick = () => { [...open].forEach(closeTab); M.classList.remove('open'); };
$('#tAdd').onclick = openPal; $('#nAdd').onclick = () => openAdd(null); $('#nKeys').onclick = () => { renderKeys(); openOv('#keyOv'); }; $('#nSet').onclick = openSet;

/* ================= фон: шейдер Velaris ================= */
const hex = h => [0, 2, 4].map(i => parseInt(h.slice(1 + i, 3 + i), 16) / 255);
const rgba = (h, a) => { const [r, g, b] = hex(h).map(x => Math.round(x * 255)); return `rgba(${r},${g},${b},${a})`; };
const cv = $('#fx'), gl = cv.getContext('webgl'); let raf = 0, fxOn = false, L = null;
if (gl) {
  const sh = (t, src) => { const s = gl.createShader(t); gl.shaderSource(s, src); gl.compileShader(s); return s; };
  const pg = gl.createProgram(); gl.attachShader(pg, sh(gl.VERTEX_SHADER, FX_VS)); gl.attachShader(pg, sh(gl.FRAGMENT_SHADER, FX_FS)); gl.linkProgram(pg); gl.useProgram(pg);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer()); gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const pos = gl.getAttribLocation(pg, 'position'); gl.enableVertexAttribArray(pos); gl.vertexAttribPointer(pos, 2, gl.FLOAT, false, 0, 0);
  L = { dim: gl.getUniformLocation(pg, 'u_dim'), res: gl.getUniformLocation(pg, 'u_resolution'), time: gl.getUniformLocation(pg, 'u_time'), grain: gl.getUniformLocation(pg, 'u_grain'), colors: gl.getUniformLocation(pg, 'u_colors'), bg: gl.getUniformLocation(pg, 'u_bg') };
  new ResizeObserver(() => { const d = Math.min(devicePixelRatio, 1.5); cv.width = Math.max(1, W.clientWidth * d); cv.height = Math.max(1, W.clientHeight * d); gl.viewport(0, 0, cv.width, cv.height); }).observe(W);
}
function frame(t) { if (!document.hidden) { gl.uniform2f(L.res, cv.width, cv.height); gl.uniform1f(L.time, t * .001 * T.speed); gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4); } raf = requestAnimationFrame(frame); }
function setFx(on) { fxOn = on && !!gl; S.fx = fxOn; saveSettings(); cancelAnimationFrame(raf); cv.style.opacity = fxOn ? 1 : 0; if (fxOn) raf = requestAnimationFrame(frame); if (D && !W.classList.contains('pre')) sbar(); const c = $('#dFx'); if (c) c.checked = fxOn; }

/* ================= оформление ================= */
const DEF_T = { bg: '#100d2b', c1: '#5b3ee8', c2: '#93a9ff', c3: '#4329b8', c4: '#1e1658', speed: 1.2, grain: .3, dim: .5,
  acc: '#a6b4ff', ink: '#f3f1fc', mute: '#b6b2d2', panel: '#201b48', glass: 55, blur: 24, uiFont: 'segoe', zoom: 100,
  tFont: 'cascadia', tSize: 14, tLine: 1.25, tSpace: 0, tWeight: 400, cursor: 'block', blink: true, scrollback: 10000, tBase: '#0c0a1e', tBg: 70,
  tText: '#f3f1fc', tPrompt: '#a6b4ff', tCmd: '#cdd4ff', tOk: '#6ce9ae', tWarn: '#ffcb66', tErr: '#ff7a8c', tInfo: '#94b6ff', tMute: '#938fb6', caret: '#a6b4ff', preset: 'velaris' };
const PRESETS = [['velaris', 'Velaris', {}],
  ['emerald', 'Изумруд', { bg: '#04110c', c1: '#86efac', c2: '#4ade80', c3: '#059669', c4: '#000000', acc: '#6ee7a8', panel: '#0f2a20', mute: '#a5c7b6', tBase: '#04100b', tPrompt: '#6ee7a8', tCmd: '#c8f7dc', tInfo: '#7dd3fc', tMute: '#7fa392', caret: '#6ee7a8' }],
  ['midnight', 'Полночь', { bg: '#070b1f', c1: '#1e3a8a', c2: '#60a5fa', c3: '#1d4ed8', c4: '#0b1026', acc: '#7cb4ff', panel: '#121a3a', mute: '#a9b6d6', tBase: '#060a1a', tPrompt: '#7cb4ff', tCmd: '#cfe0ff', tMute: '#8090b8', caret: '#7cb4ff' }],
  ['sunset', 'Закат', { bg: '#1a0b14', c1: '#be185d', c2: '#fb923c', c3: '#7c2d12', c4: '#2a0f1f', acc: '#ffb38a', panel: '#2e1424', mute: '#d2b2bd', tBase: '#14070f', tPrompt: '#ffb38a', tCmd: '#ffe0cc', tInfo: '#f9a8d4', tMute: '#b48a99', caret: '#ffb38a' }],
  ['graphite', 'Графит', { bg: '#0e0f12', c1: '#3f4350', c2: '#9aa3b5', c3: '#262a33', c4: '#0b0c0f', acc: '#c9d1e0', panel: '#1b1d23', mute: '#a6abb6', tBase: '#0b0c0f', tPrompt: '#c9d1e0', tCmd: '#e6e9ef', tInfo: '#9cc4ff', tMute: '#8a909c', caret: '#c9d1e0', speed: .6 }],
  ['matrix', 'Консоль', { bg: '#020702', c1: '#14532d', c2: '#22c55e', c3: '#052e16', c4: '#000000', acc: '#4ade80', panel: '#0a1a0e', mute: '#93b79c', tBase: '#010401', tBg: 85, tText: '#b7f7c8', tPrompt: '#4ade80', tCmd: '#dcfce7', tInfo: '#86efac', tMute: '#4d7c5a', caret: '#4ade80', tFont: 'jetbrains', glass: 70 }]];
const UIF = { segoe: ['Segoe UI Variable (системный)', "'Segoe UI Variable Text','Segoe UI Variable','Segoe UI','Onest',system-ui,sans-serif"], onest: ['Onest', "'Onest',system-ui,sans-serif"], inter: ['Inter', "'Inter',system-ui,sans-serif"], manrope: ['Manrope', "'Manrope',system-ui,sans-serif"], golos: ['Golos Text', "'Golos Text',system-ui,sans-serif"], nunito: ['Nunito', "'Nunito',system-ui,sans-serif"] };
const MF = { cascadia: ['Cascadia Code', "'Cascadia Code','Cascadia Mono',Consolas,monospace"], jetbrains: ['JetBrains Mono', "'JetBrains Mono',Consolas,monospace"], fira: ['Fira Code', "'Fira Code',Consolas,monospace"], plex: ['IBM Plex Mono', "'IBM Plex Mono',Consolas,monospace"], source: ['Source Code Pro', "'Source Code Pro',Consolas,monospace"], ubuntu: ['Ubuntu Mono', "'Ubuntu Mono',Consolas,monospace"], roboto: ['Roboto Mono', "'Roboto Mono',Consolas,monospace"], consolas: ['Consolas', "Consolas,'Courier New',monospace"] };
let T = { ...DEF_T };
const lum = h => { const c = hex(h).map(v => v <= .03928 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4); return .2126 * c[0] + .7152 * c[1] + .0722 * c[2]; };
async function applyTerms() {
  const fam = MF[T.tFont]?.[0];
  if (fam && document.fonts?.load) { try { await document.fonts.load(`${T.tWeight} ${T.tSize}px "${fam}"`); } catch {} }
  const o = termOptions();
  sess.forEach(s => { for (const k of ['fontFamily', 'fontSize', 'lineHeight', 'letterSpacing', 'fontWeight', 'fontWeightBold', 'cursorStyle', 'cursorBlink', 'scrollback', 'theme']) s.term.options[k] = o[k]; });
  fitActive();
}
function applyT() {
  const set = (k, v) => W.style.setProperty(k, v);
  set('--bg', T.bg); set('--acc', T.acc); set('--accI', lum(T.acc) > .45 ? '#10122a' : '#ffffff'); set('--ink', T.ink); set('--mute', T.mute);
  set('--glass', rgba(T.panel, T.glass / 100)); set('--pane', rgba(T.panel, .985)); set('--blur', T.blur + 'px'); set('--ui', UIF[T.uiFont]?.[1] || UIF.segoe[1]); set('--disp', UIF[T.uiFont]?.[1] || UIF.segoe[1]);
  set('--mono', MF[T.tFont]?.[1] || MF.cascadia[1]); set('--fs', T.tSize + 'px'); set('--lh', Math.max(1.3, T.tLine)); set('--ls', T.tSpace + 'px'); set('--tw', T.tWeight); set('--lig', 'none');
  set('--term', rgba(T.tBase, T.tBg / 100));
  ['tText:t-ink', 'tPrompt:t-prompt', 'tCmd:t-cmd', 'tOk:t-ok', 'tWarn:t-warn', 'tErr:t-err', 'tInfo:t-info', 'tMute:t-mute', 'caret:caret'].forEach(x => { const [k, v] = x.split(':'); set('--' + v, T[k]); });
  set('--zoom', T.zoom / 100); W.classList.toggle('zoomed', T.zoom !== 100);
  document.body.style.background = T.bg;
  $('.still').style.background = `radial-gradient(55% 50% at 40% 25%,${rgba(T.c2, .45)},transparent 70%),radial-gradient(55% 60% at 78% 70%,${rgba(T.c1, .45)},transparent 72%),${T.bg}`;
  if (gl && L) { gl.uniform3f(L.bg, ...hex(T.bg)); gl.uniform3fv(L.colors, new Float32Array([T.c1, T.c2, T.c3, T.c4].flatMap(hex))); gl.uniform1f(L.grain, T.grain); gl.uniform1f(L.dim, T.dim); }
  S.theme = T; saveSettings(); applyTerms();
}
let dwTab = 'gen';
const clr = (k, l) => `<div class="row"><span>${l}</span><div class="clr"><input type="color" data-k="${k}" value="${esc(T[k])}" aria-label="${esc(l)}"><input type="text" data-hx="${k}" value="${esc(T[k])}" maxlength="7" spellcheck="false" aria-label="${esc(l)}, код цвета"></div></div>`;
const UNITS = { speed: '×', glass: '%', blur: ' пк', zoom: '%', tSize: ' пт', tSpace: ' пк', tBg: '%' };
const rng = (k, l, min, max, st) => `<div class="row"><span>${l}</span><div class="rg"><input type="range" data-k="${k}" min="${min}" max="${max}" step="${st}" value="${T[k]}" aria-label="${esc(l)}"><small data-v="${k}">${T[k]}${UNITS[k] || ''}</small></div></div>`;
const sel = (k, l, opts) => `<div class="row"><span>${l}</span><select data-k="${k}" aria-label="${esc(l)}">${Object.entries(opts).map(([v, o]) => `<option value="${v}"${String(T[k]) === v ? ' selected' : ''}>${esc(Array.isArray(o) ? o[0] : o)}</option>`).join('')}</select></div>`;
const tog = (k, l) => `<div class="row"><span>${l}</span><input type="checkbox" class="sw" data-k="${k}"${T[k] ? ' checked' : ''} aria-label="${esc(l)}"></div>`;
const NUM = new Set(['tWeight', 'scrollback']);
const swatch = t => `linear-gradient(135deg,${t.c1},${t.c2} 55%,${t.c3})`;
function dwRender() {
  const b = $('#dwb'); $$('#dwSeg button').forEach(x => x.classList.toggle('act', x.dataset.t === dwTab));
  const look = dwTab !== 'gen'; $('#pv').hidden = !look; $('.dwf').hidden = !look;
  if (!look) { b.innerHTML = genHTML(); return bindGen(); }
  if (dwTab === 'th') {
    const pre = PRESETS.map(([id, n, o]) => ({ id, n, t: { ...DEF_T, ...o } })), my = (S.myThemes || []).map(x => ({ id: x.id, n: x.n, t: { ...DEF_T, ...x.t } }));
    b.innerHTML = `<div class="sub">Готовые</div><div class="thm">${pre.map(x => `<button class="th${T.preset === x.id ? ' act' : ''}" data-th="${x.id}"><i style="background:${swatch(x.t)}"></i><b>${esc(x.n)}</b></button>`).join('')}</div><div class="sub">Мои темы</div>` +
      (my.length ? `<div class="thm">${my.map(x => `<div class="th${T.preset === x.id ? ' act' : ''}" data-th="${x.id}" role="button" tabindex="0"><i style="background:${swatch(x.t)}"></i><b>${esc(x.n)}</b><button class="del" data-del="${x.id}" aria-label="Удалить тему">✕</button></div>`).join('')}</div>` : '<p style="color:var(--mute);font-size:12.5px;margin:4px 0">Настройте цвета и нажмите «Сохранить как тему» внизу.</p>');
  }
  if (dwTab === 'bg') b.innerHTML = `<div class="row"><span>Анимация фона</span><input type="checkbox" class="sw" id="dFx"${fxOn ? ' checked' : ''}></div>` + clr('bg', 'Основа') + clr('c1', 'Цвет 1 — главный') + clr('c2', 'Цвет 2 — свечение') + clr('c3', 'Цвет 3') + clr('c4', 'Цвет 4 — тени') + rng('speed', 'Скорость', 0, 4, .1) + rng('grain', 'Зерно', 0, 1, .05) + rng('dim', 'Яркость краёв', 0, 1, .05);
  if (dwTab === 'ui') b.innerHTML = `<div class="sub">Цвета</div>` + clr('acc', 'Акцент') + clr('ink', 'Текст') + clr('mute', 'Вторичный текст') + clr('panel', 'Боковая панель') + `<div class="sub">Стекло</div>` + rng('glass', 'Непрозрачность панели', 0, 100, 1) + rng('blur', 'Размытие', 0, 60, 1) + `<div class="sub">Текст</div>` + sel('uiFont', 'Шрифт', UIF) + rng('zoom', 'Масштаб интерфейса', 80, 140, 5);
  if (dwTab === 'tm') b.innerHTML = `<div class="sub">Шрифт</div>` + sel('tFont', 'Шрифт', MF) + rng('tSize', 'Размер', 10, 24, 1) + rng('tLine', 'Межстрочный', 1, 2, .05) + rng('tSpace', 'Межбуквенный', 0, 4, 1) + sel('tWeight', 'Насыщенность', { 400: 'Обычный', 500: 'Средний', 600: 'Полужирный' }) +
    `<div class="sub">Курсор и прокрутка</div>` + sel('cursor', 'Курсор', { block: 'Блок', bar: 'Черта', underline: 'Подчёркивание' }) + tog('blink', 'Мигание курсора') + sel('scrollback', 'История', { 1000: '1 000 строк', 5000: '5 000 строк', 10000: '10 000 строк', 50000: '50 000 строк' }) +
    `<div class="sub">Фон</div>` + clr('tBase', 'Цвет фона') + rng('tBg', 'Непрозрачность', 0, 100, 1) + `<div class="sub">Цвета текста</div>` + clr('tText', 'Вывод') + clr('tPrompt', 'Приглашение (в примере)') + clr('tCmd', 'Команда (в примере)') + clr('tOk', 'Зелёный — успех') + clr('tWarn', 'Жёлтый — предупреждение') + clr('tErr', 'Красный — ошибка') + clr('tInfo', 'Синий — подсказка') + clr('tMute', 'Серый — приглушённый') + clr('caret', 'Курсор');
  const fx = $('#dFx'); if (fx) fx.onchange = e => setFx(e.target.checked);
}
function pvRender() { const s = sOf(act) || { user: 'root', name: 'nl-1' }; const n = s.name.replace(/\s+/g, '-').toLowerCase(); $('#pv').innerHTML = `<span class="p">${esc(s.user)}@${esc(n)}:~$</span> <span style="color:var(--t-cmd)">docker ps</span>\n<span style="color:var(--t-ok)">✔ remnanode   Up 27 days</span>\n<span style="color:var(--t-warn)">! диск заполнен на 81%</span>\n<span style="color:var(--t-err)">✕ connection refused</span>\n<span style="color:var(--t-info)">ℹ подсказка</span> <span style="color:var(--t-mute)">· приглушённый</span>\n<span class="p">${esc(s.user)}@${esc(n)}:~$</span> <span class="cu"></span>`; }
function setT(k, v) { T[k] = v; T.preset = ''; applyT(); const sv = $(`#dwb [data-v="${k}"]`); if (sv) sv.textContent = v + (UNITS[k] || ''); $$('#dwb .th.act').forEach(x => x.classList.remove('act')); }
$('#dwb').addEventListener('input', e => {
  const t = e.target;
  if (t.dataset.hx !== undefined) { let v = t.value.trim(); if (!v.startsWith('#')) v = '#' + v; if (/^#[0-9a-f]{6}$/i.test(v)) { setT(t.dataset.hx, v.toLowerCase()); const c = $(`#dwb input[type=color][data-k="${t.dataset.hx}"]`); if (c) c.value = v; } return; }
  const k = t.dataset.k; if (!k || t.tagName === 'SELECT') return;
  const v = t.type === 'checkbox' ? t.checked : t.type === 'range' ? +t.value : t.value;
  setT(k, v); if (t.type === 'color') { const x = $(`#dwb [data-hx="${k}"]`); if (x) x.value = v; }
});
$('#dwb').addEventListener('change', e => { const t = e.target; if (t.tagName === 'SELECT') setT(t.dataset.k, NUM.has(t.dataset.k) ? +t.value : t.value); });
$('#dwb').addEventListener('click', e => {
  const d = e.target.closest('[data-del]'); if (d) { e.stopPropagation(); S.myThemes = S.myThemes.filter(x => x.id !== d.dataset.del); saveSettings(); return dwRender(); }
  const th = e.target.closest('[data-th]'); if (!th) return; const id = th.dataset.th, p = PRESETS.find(x => x[0] === id), m = (S.myThemes || []).find(x => x.id === id);
  T = { ...DEF_T, ...(p ? p[2] : m.t), preset: id }; applyT(); dwRender(); pvRender();
});
$('#dwSeg').onclick = e => { const b = e.target.closest('button'); if (b) { dwTab = b.dataset.t; dwRender(); } };
function openPanel(tab) { W.classList.remove('navopen'); $$('.ov.open').forEach(o => closeOv(o)); dwTab = tab; pvRender(); dwRender(); $('#dw').classList.add('open'); }
const openTheme = () => openPanel('th');
$('#dwX').onclick = () => $('#dw').classList.remove('open');
$('#dwRes').onclick = () => ask('Вернуть оформление по умолчанию?', 'Цвета, шрифты и размеры станут как при первом запуске. Ваши сохранённые темы останутся.', () => { T = { ...DEF_T }; applyT(); dwRender(); pvRender(); }, 'Сбросить');
$('#dwSave').onclick = () => { const name = 'Моя тема ' + ((S.myThemes || []).length + 1); const { preset, ...t } = T; S.myThemes = [...(S.myThemes || []), { id: 'my' + uid(), n: name, t }]; T.preset = S.myThemes[S.myThemes.length - 1].id; saveSettings(); dwTab = 'th'; dwRender(); toast(`Сохранено: «${name}»`); };
$('#dwExp').onclick = () => { const { preset, ...t } = T; $('#shT').value = JSON.stringify({ remnaterm: 1, name: 'Моя тема', theme: t }, null, 1); openOv('#shOv'); };
$('#shCp').onclick = () => copy($('#shT').value);
$('#shOk').onclick = () => {
  try {
    const j = JSON.parse($('#shT').value), t = j.theme || j; const clean = {};
    Object.keys(DEF_T).forEach(k => { if (t[k] === undefined || k === 'preset') return; const v = t[k]; if (typeof DEF_T[k] === 'number' && isFinite(+v)) clean[k] = +v; else if (typeof DEF_T[k] === 'boolean') clean[k] = !!v; else if (/^#[0-9a-f]{6}$/i.test(v) || (k === 'uiFont' && UIF[v]) || (k === 'tFont' && MF[v]) || (k === 'cursor' && ['block', 'bar', 'underline'].includes(v))) clean[k] = String(v); });
    T = { ...DEF_T, ...clean, preset: '' }; applyT(); closeOv($('#shOv')); dwRender(); pvRender(); toast('Тема применена');
  } catch { toast('Это не похоже на тему RemnaTerm'); }
};

/* ================= старт ================= */
(async function boot() {
  window.__remnatermReady = true;
  try { S = { ...DEF_S, ...(await invoke('settings_get')) }; } catch {}
  collapsed = new Set(S.collapsed || []);
  T = { ...DEF_T, ...(S.theme || {}) };
  applyT(); setFx(S.fx);
  try {
    await refreshStatus();
    if (!ST.exists) startSetup(0);
    else if (ST.hasPassword) showLock();
    else { await invoke('vault_unlock_os'); await loadData(); }
  } catch (e) {
    W.classList.add('pre');
    $('#lock').innerHTML = `<div class="su lk"><h1>Не удалось открыть хранилище</h1><p class="s">${esc(errText(e))}</p><button class="btn" id="errReset">Удалить данные и начать заново</button></div>`; $('#lock').classList.add('on');
    $('#errReset').onclick = () => ask('Удалить все данные?', 'Хранилище будет удалено с этого компьютера.', async () => { await invoke('vault_reset').catch(() => {}); await refreshStatus(); startSetup(0); }, 'Удалить');
  }
})();
