// Stark Access — a person's phone page: the doors they may open right now.
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.
'use strict';
const app = document.getElementById('app');
const token = location.pathname.split('/')[2] || '';
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (v == null || v === false) continue; if (k.startsWith('on')) el.addEventListener(k.slice(2), v); else if (k === 'class') el.className = v; else el.setAttribute(k, v === true ? '' : v); }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
let msg = h('div', { role: 'status', 'aria-live': 'polite' });
async function load() {
  try {
    const r = await fetch(`/api/p/${encodeURIComponent(token)}`);
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || 'this link doesn\'t work');
    app.replaceChildren(...[h('h1', {}, 'Doors'), h('p', { class: 'lead' }, `Hi ${d.name}. Tap a door to open it.`), msg,
      d.doors.length ? d.doors.map(door => h('button', { class: 'doorbtn', disabled: !door.allowed_now || !door.online, onclick: () => open(door) },
        h('span', {}, door.name), h('small', {}, !door.online ? 'offline — use your card or PIN' : door.allowed_now ? 'Open' : 'not now'))) : h('p', { class: 'muted' }, 'You don\'t have access to any doors yet.')].flat());
  } catch (e) { app.replaceChildren(h('h1', {}, 'Doors'), h('p', { class: 'err' }, e.message)); }
}
async function open(door) {
  msg.replaceChildren(h('p', { class: 'ok' }, `Opening ${door.name}…`));
  try {
    const r = await fetch(`/api/p/${encodeURIComponent(token)}/open/${door.id}`, { method: 'POST', headers: { 'x-stark': '1' } });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(d.error || 'it didn\'t open');
    msg.replaceChildren(h('p', { class: 'ok' }, `${d.door} is open for ${d.seconds} seconds.`));
    if (navigator.vibrate) navigator.vibrate(60);
  } catch (e) { msg.replaceChildren(h('p', { class: 'err' }, e.message)); }
}
load();
setInterval(load, 30000);
