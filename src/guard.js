// Страховка: подключается первой. Если интерфейс упадёт при запуске,
// кнопки окна продолжат работать, а на экране появится текст ошибки.
import { getCurrentWindow } from '@tauri-apps/api/window';

const win = getCurrentWindow();
const on = (id, f) => document.getElementById(id)?.addEventListener('click', f);
on('cMin', () => win.minimize());
on('cMax', () => win.toggleMaximize());
on('cClose', () => win.close());

let shown = false;
function show(msg) {
  if (shown || window.__remnatermReady) return;
  shown = true;
  const box = document.createElement('div');
  box.style.cssText = 'position:fixed;inset:40px 0 0;z-index:99;display:grid;place-items:center;padding:24px;font:14px/1.5 "Segoe UI",system-ui,sans-serif;color:#f3f1fc';
  const card = document.createElement('div');
  card.style.cssText = 'max-width:560px;width:100%;padding:24px;border-radius:8px;background:rgba(32,27,72,.95);border:1px solid rgba(255,255,255,.12)';
  const h = document.createElement('div'); h.textContent = 'RemnaTerm не смог запуститься'; h.style.cssText = 'font-size:20px;font-weight:600;margin-bottom:6px';
  const p = document.createElement('div'); p.textContent = 'Скопируйте текст ошибки и отправьте разработчику (Issues на GitHub).'; p.style.cssText = 'color:#b6b2d2;margin-bottom:12px';
  const pre = document.createElement('pre'); pre.textContent = msg; pre.style.cssText = 'white-space:pre-wrap;word-break:break-word;font:12px/1.5 Consolas,monospace;background:rgba(0,0,0,.3);padding:10px;border-radius:6px;max-height:240px;overflow:auto;user-select:text';
  const b = document.createElement('button'); b.textContent = 'Копировать'; b.style.cssText = 'margin-top:12px;height:34px;padding:0 16px;border-radius:5px;border:0;background:#a6b4ff;color:#10122a;font-weight:600;cursor:pointer';
  b.onclick = () => navigator.clipboard?.writeText(msg).then(() => { b.textContent = 'Скопировано'; }, () => {});
  card.append(h, p, pre, b); box.append(card); document.body.append(box);
}
const fmt = e => `${e?.message || e}\n${e?.stack || ''}`.trim();
addEventListener('error', e => show(fmt(e.error || e.message)));
addEventListener('unhandledrejection', e => show(fmt(e.reason)));
setTimeout(() => { if (!window.__remnatermReady) show('Интерфейс не загрузился за 15 секунд.'); }, 15000);
