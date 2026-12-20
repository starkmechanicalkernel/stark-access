// Stark Access — the admin web page. No libraries; built with DOM calls (no innerHTML with data).
// Copyright 2026 Stark Mechanical Kernel (StarkMK). Licensed under the Apache License 2.0.
'use strict';

const app = document.getElementById('app');
let me = null, timer = null;

// ---------- helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}
async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: 'same-origin', headers: { 'x-stark': '1', ...(body ? { 'content-type': 'application/json' } : {}) }, body: body ? JSON.stringify(body) : undefined });
  const data = await r.json().catch(() => ({}));
  if (r.status === 401 && me && path !== '/api/login') { me = null; go('#/login'); throw new Error(data.error || 'sign in first'); }
  if (!r.ok) throw new Error(data.error || `error ${r.status}`);
  return data;
}
function ago(t) { if (!t) return 'never'; const s = Math.max(0, Date.now() / 1000 - t); if (s < 60) return 'just now'; if (s < 3600) return Math.floor(s / 60) + ' min ago'; if (s < 86400) return Math.floor(s / 3600) + ' h ago'; return Math.floor(s / 86400) + ' d ago'; }
const when = t => t ? new Date(t * 1000).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' }) : '';
const day = t => t ? new Date(t * 1000).toLocaleDateString([], { dateStyle: 'medium' }) : '';
const can = role => me && ({ owner: 3, admin: 2, viewer: 1 }[me.role] >= { owner: 3, admin: 2, viewer: 1 }[role]);
// Accepts nested lists of nodes (e.g. from .map), skipping empty parts.
const show = (...n) => app.replaceChildren(...n.flat(Infinity).filter(x => x != null && x !== false && x !== ''));
const errorBox = e => h('p', { class: 'err', role: 'alert' }, e.message || String(e));
const okBox = t => h('p', { class: 'ok', role: 'status' }, t);
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const hhmm = m => `${String(Math.floor(m / 60)).padStart(2, '0')}:${String(m % 60).padStart(2, '0')}`;
const windowText = w => { const d = w.days.length === 7 ? 'Every day' : w.days.join() === '1,2,3,4,5' ? 'Mon–Fri' : w.days.map(x => DAYS[x - 1]).join(', '); return w.from === 0 && w.to === 1440 ? `${d}, all day` : `${d} ${hhmm(w.from)}–${hhmm(w.to)}`; };
const modeText = m => ({ normal: 'Normal', lockdown: 'Locked down', 'held-open': 'Held open' }[m] || m);
const howText = h => ({ card: 'Card', pin: 'PIN', phone: 'Phone', remote: 'Remote' }[h] || h || '');

function confirmRun(title, text, yes = 'Yes') {
  const d = document.getElementById('confirm');
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-text').textContent = text;
  document.getElementById('confirm-cmd').hidden = true;
  document.getElementById('confirm-yes').textContent = yes;
  d.returnValue = ''; d.showModal();
  return new Promise(res => d.addEventListener('close', () => res(d.returnValue === 'yes'), { once: true }));
}
async function act(out, fn, after) { try { await fn(); if (after) await after(); } catch (e) { out.replaceChildren(errorBox(e)); } }

// ---------- routing ----------
function go(hash) { if (location.hash !== hash) location.hash = hash; else route(); }
window.addEventListener('hashchange', route);
async function route() {
  clearInterval(timer); timer = null;
  const [, page, id] = (location.hash || '#/').split('/');
  if (!me) { try { me = await api('GET', '/api/me'); } catch { me = null; } }
  document.getElementById('top').hidden = !me;
  if (!me) return loginPage();
  document.querySelectorAll('[data-min]').forEach(a => { a.hidden = !can(a.dataset.min); });
  const nav = page === 'person' ? 'people' : (page || 'doors');
  document.querySelectorAll('[data-nav]').forEach(a => a.toggleAttribute('aria-current', a.dataset.nav === nav));
  try {
    if (page === 'people') return await peoplePage();
    if (page === 'person' && id) return await personPage(+id);
    if (page === 'roles') return await rolesPage();
    if (page === 'events') return await eventsPage();
    if (page === 'log') return await logPage();
    if (page === 'settings') return await settingsPage();
    if (page === 'add-door') return await addDoorPage();
    return await doorsPage();
  } catch (e) { show(errorBox(e)); }
}
document.getElementById('signout').addEventListener('click', async () => { try { await api('POST', '/api/logout'); } catch {} me = null; go('#/login'); });

function loginPage() {
  // Shown only when this app is connected to Stark ID.
  const sso = h('p', { class: 'alt-sign', hidden: true }, h('a', { class: 'button-like', href: '/auth/stark-id/start' }, 'Sign in with Stark ID'));
  fetch('/auth/stark-id/enabled').then(r => r.json()).then(j => { sso.hidden = !j.enabled; }).catch(() => {});
  const name = h('input', { id: 'n', autocomplete: 'username', required: true });
  const pass = h('input', { id: 'p', type: 'password', autocomplete: 'current-password', required: true });
  const msg = h('div');
  show(h('form', { class: 'login', onsubmit: async e => {
    e.preventDefault(); msg.replaceChildren();
    try { me = await api('POST', '/api/login', { name: name.value.trim(), password: pass.value }); go('#/'); }
    catch (err) { msg.replaceChildren(errorBox(err)); pass.value = ''; pass.focus(); }
  } }, h('h1', {}, 'Stark ', h('i', {}, 'Access')), h('p', { class: 'muted' }, 'Sign in to manage doors and people.'),
    h('label', { for: 'n' }, 'Name'), name, h('label', { for: 'p' }, 'Password'), pass, msg, h('button', { type: 'submit' }, 'Sign in'), sso));
  name.focus();
}

// ---------- doors ----------
async function doorsPage() {
  const out = h('div');
  const render = doors => {
    const locked = doors.filter(d => d.mode === 'lockdown').length;
    const allLocked = doors.length && locked === doors.length;
    show(h('h1', {}, 'Doors'), h('p', { class: 'lead' }, `${doors.filter(d => d.online).length} of ${doors.length} online. Each door keeps its own copy of who may enter, so it keeps working if the network goes down.`), out,
      can('admin') && doors.length ? h('div', { class: 'banner' },
        h('div', {}, h('b', {}, allLocked ? 'Everything is locked down' : 'Emergency'), h('p', { class: 'muted' }, allLocked ? 'Nobody can open a door with a card, PIN or phone.' : 'Lock every door at once: cards, PINs and phones stop working until you end it.')),
        h('button', { class: allLocked ? '' : 'danger', onclick: async () => {
          const on = !allLocked;
          if (await confirmRun(on ? 'Lock down every door?' : 'End the lockdown?', on ? 'Nobody will be able to open any door with a card, PIN or phone until you end the lockdown.' : 'Doors go back to their normal rules.', on ? 'Lock down' : 'End lockdown'))
            act(out, () => api('POST', '/api/lockdown', { on }), doorsPage);
        } }, allLocked ? 'End lockdown' : 'Lock down all doors')) : '',
      doors.length ? h('div', { class: 'list' }, doors.map(d => {
        const ev = d.last_event;
        return h('div', { class: 'item' },
          h('span', { class: 'dot' + (d.online ? ' on' : ''), title: d.online ? 'online' : 'offline' }),
          h('div', {}, h('b', {}, d.name), h('small', {}, d.online ? 'online' : `offline · seen ${ago(d.last_seen)}`)),
          h('div', { class: 'hide-s' }, h('span', { class: 'tag' + (d.mode === 'normal' ? '' : ' bad') }, modeText(d.mode))),
          h('div', { class: 'hide-s' }, ev ? h('span', { class: ev.granted ? 'granted' : 'denied' }, `${ev.granted ? 'Opened' : 'Refused'}${ev.who ? ' · ' + ev.who : ''} · ${howText(ev.how)} · ${ago(ev.ts)}`) : h('span', { class: 'muted' }, 'No events yet')),
          h('div', { class: 'btns' }, can('admin') ? [
            h('button', { class: 'small', disabled: !d.online, onclick: () => act(out, () => api('POST', `/api/doors/${d.id}/unlock`), () => out.replaceChildren(okBox(`${d.name} is open for ${d.unlock_seconds} seconds.`))) }, 'Open'),
            h('select', { class: 'small', 'aria-label': `Mode for ${d.name}`, onchange: e => act(out, () => api('PUT', `/api/doors/${d.id}`, { mode: e.target.value }), doorsPage) },
              ['normal', 'held-open', 'lockdown'].map(m => h('option', { value: m, selected: m === d.mode }, modeText(m)))),
            h('button', { class: 'small', onclick: async () => { const n = prompt('New name for this door:', d.name); if (n && n.trim()) act(out, () => api('PUT', `/api/doors/${d.id}`, { name: n.trim() }), doorsPage); } }, 'Rename'),
            h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove ${d.name}?`, 'The door controller is disconnected for good. Its event history stays.', 'Remove')) act(out, () => api('DELETE', `/api/doors/${d.id}`), doorsPage); } }, 'Remove'),
          ] : ''));
      })) : h('p', { class: 'empty' }, 'No doors yet. Add one, or start a simulated door to try everything without hardware.'),
      can('admin') ? h('div', { class: 'row', style: null }, h('p'), h('button', { onclick: () => go('#/add-door') }, 'Add a door')) : '');
  };
  render(await api('GET', '/api/doors'));
  timer = setInterval(async () => { if (document.activeElement?.tagName === 'SELECT') return; try { render(await api('GET', '/api/doors')); } catch {} }, 4000);
}

async function addDoorPage() {
  const name = h('input', { placeholder: 'e.g. Front door', 'aria-label': 'Door name' });
  const out = h('div');
  show(h('p', {}, h('a', { href: '#/' }, '← Doors')), h('h1', {}, 'Add a door'),
    h('p', { class: 'lead' }, 'Make a one-time join code, then start the door controller with it. Until you have hardware, the same command gives you a simulated door in the terminal.'),
    h('div', { class: 'cmd' }, name, h('button', { onclick: () => act(out, async () => {
      const r = await api('POST', '/api/join-codes', { name: name.value.trim() || null });
      out.replaceChildren(h('h3', {}, 'Join code'), h('p', { class: 'code' }, r.code), h('p', { class: 'muted' }, `Works once, until ${when(r.expires)}.`),
        h('h3', {}, 'Start the door'), h('pre', { class: 'out' }, r.command),
        h('p', { class: 'muted' }, 'In the simulated door, type card 04A1B2C3 or pin 4711. With real hardware, add --on-unlock "your-relay-command".'));
    }) }, 'Make join code')), out);
}

// ---------- people ----------
async function peoplePage() {
  const people = await api('GET', '/api/people');
  const name = h('input', { placeholder: 'Full name', 'aria-label': 'Name' });
  const email = h('input', { placeholder: 'Email (optional)', 'aria-label': 'Email', type: 'email' });
  const out = h('div');
  show(h('h1', {}, 'People'), h('p', { class: 'lead' }, 'Everyone who can open doors. Give them a role, then a card, a PIN or a phone link.'), out,
    can('admin') ? h('div', { class: 'cmd' }, name, email, h('button', { onclick: () => act(out, async () => { const r = await api('POST', '/api/people', { name: name.value, email: email.value || null }); go(`#/person/${r.id}`); }) }, 'Add person')) : '',
    people.length ? h('div', { class: 'list', style: null }, people.map(p => h('a', { class: 'item', href: `#/person/${p.id}` },
      h('span', { class: 'dot' + (p.active ? ' on' : '') }),
      h('div', {}, h('b', {}, p.name), h('small', {}, p.email || '')),
      h('div', { class: 'hide-s' }, p.active ? (p.valid_until ? `until ${day(p.valid_until)}` : '') : h('span', { class: 'tag bad' }, 'switched off')),
      h('div', { class: 'hide-s muted' }, p.roles || 'no role'),
      h('div', { class: 'btns muted' }, `${p.credentials} card${p.credentials === 1 ? '' : 's'}/PIN${p.credentials === 1 ? '' : 's'}`)))) : h('p', { class: 'empty' }, 'Nobody yet.'));
}

async function personPage(id) {
  const [p, roles] = await Promise.all([api('GET', `/api/people/${id}`), api('GET', '/api/roles')]);
  const out = h('div');
  const reload = () => personPage(id);
  const admin = can('admin');
  const cardIn = h('input', { placeholder: 'Card number, e.g. 04:A1:B2:C3', 'aria-label': 'Card number' });
  const pinIn = h('input', { placeholder: 'PIN, 4–12 digits', inputmode: 'numeric', 'aria-label': 'PIN' });
  const roleSel = h('select', { 'aria-label': 'Role' }, h('option', { value: '' }, 'Choose a role…'), roles.filter(r => !p.roles.some(x => x.id === r.id)).map(r => h('option', { value: r.id }, r.name)));
  const roleUntil = h('input', { type: 'date', 'aria-label': 'Until (optional)', title: 'Until (optional)' });
  const endIn = h('input', { type: 'date', 'aria-label': 'Access ends' });
  const toUnix = v => v ? Math.floor(new Date(v + 'T23:59:59').getTime() / 1000) : null;
  show(h('p', {}, h('a', { href: '#/people' }, '← People')), h('h1', {}, p.name),
    h('p', { class: 'lead' }, [p.email, p.active ? 'Active' : 'Switched off', p.valid_until ? `access ends ${day(p.valid_until)}` : ''].filter(Boolean).join(' · ')), out,
    admin ? h('div', { class: 'actions' },
      h('button', { class: p.active ? 'danger' : '', onclick: async () => { if (!p.active || await confirmRun(`Switch off ${p.name}?`, 'Their cards, PINs and phone link stop working on every door at once.', 'Switch off')) act(out, () => api('PUT', `/api/people/${id}`, { active: !p.active }), reload); } }, p.active ? 'Switch off access' : 'Switch access back on'),
      h('div', { class: 'cmd' }, h('span', { class: 'muted' }, 'Access ends'), endIn, h('button', { class: 'ghost', onclick: () => act(out, () => api('PUT', `/api/people/${id}`, endIn.value ? { valid_until: toUnix(endIn.value) } : { clear_until: true }), reload) }, 'Save end date'))) : '',
    h('h3', {}, 'Doors they can open'),
    p.doors.length ? h('table', {}, h('tbody', {}, p.doors.map(d => h('tr', {}, h('td', {}, d.name), h('td', { class: 'muted' }, d.schedule))))) : h('p', { class: 'muted' }, 'None yet — give them a role.'),
    h('h3', {}, 'Roles'),
    p.roles.length ? h('table', {}, h('tbody', {}, p.roles.map(r => h('tr', {}, h('td', {}, r.name), h('td', { class: 'muted' }, r.until ? `until ${day(r.until)}` : 'no end date'),
      h('td', {}, admin ? h('button', { class: 'small', onclick: () => act(out, () => api('DELETE', `/api/people/${id}/roles/${r.id}`), reload) }, 'Remove') : ''))))) : h('p', { class: 'muted' }, 'No roles.'),
    admin ? h('div', { class: 'cmd' }, roleSel, h('span', { class: 'muted' }, 'until'), roleUntil, h('button', { class: 'ghost', onclick: () => roleSel.value && act(out, () => api('POST', `/api/people/${id}/roles`, { role: +roleSel.value, until: toUnix(roleUntil.value) }), reload) }, 'Give role')) : '',
    h('h3', {}, 'Cards and PINs'),
    p.credentials.length ? h('table', {}, h('tbody', {}, p.credentials.map(c => h('tr', {}, h('td', {}, c.kind === 'pin' ? 'PIN' : 'Card'), h('td', { class: 'muted' }, c.label || ''), h('td', { class: 'muted' }, `added ${day(c.created)}`),
      h('td', {}, admin ? h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove this ${c.kind === 'pin' ? 'PIN' : 'card'}?`, 'It stops working on every door.', 'Remove')) act(out, () => api('DELETE', `/api/credentials/${c.id}`), reload); } }, 'Remove') : ''))))) : h('p', { class: 'muted' }, 'None yet.'),
    admin ? [h('div', { class: 'cmd' }, cardIn, h('button', { class: 'ghost', onclick: () => act(out, () => api('POST', `/api/people/${id}/credentials`, { kind: 'card', value: cardIn.value }), reload) }, 'Add card')),
      h('p', { class: 'muted' }, 'Don\'t know the card number? Tap the card on any door, then use "Give this card to…" on the Events page.'),
      h('div', { class: 'cmd' }, pinIn, h('button', { class: 'ghost', onclick: () => act(out, () => api('POST', `/api/people/${id}/credentials`, { kind: 'pin', value: pinIn.value }), reload) }, 'Add PIN'))] : '',
    h('h3', {}, 'Phone'),
    h('p', { class: 'muted' }, p.has_phone_link ? 'They have a phone link. Making a new one stops the old one.' : 'A personal link that shows the doors they may open right now, with an Open button.'),
    admin ? h('button', { class: 'ghost', onclick: () => act(out, async () => { const r = await api('POST', `/api/people/${id}/phone-link`); out.replaceChildren(h('div', { class: 'ok' }, h('p', {}, 'Send this link to their phone privately. It works until you make a new one or switch them off:'), h('p', { class: 'mono' }, r.url))); }) }, p.has_phone_link ? 'Make a new phone link' : 'Make phone link') : '',
    h('h3', {}, 'Recent events'),
    p.events.length ? h('table', {}, h('tbody', {}, p.events.map(e => h('tr', {}, h('td', { class: 'muted' }, when(e.ts)), h('td', {}, e.door || ''), h('td', {}, howText(e.how)), h('td', { class: e.granted ? 'granted' : 'denied' }, e.granted ? 'Opened' : `Refused — ${e.reason}`))))) : h('p', { class: 'muted' }, 'Nothing yet.'),
    admin ? [h('h3', {}, 'Remove'), h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove ${p.name}?`, 'Their cards, PINs, roles and phone link are deleted. Past events keep their name.', 'Remove')) act(out, () => api('DELETE', `/api/people/${id}`), () => go('#/people')); } }, 'Remove person')] : '');
}

// ---------- roles and time plans ----------
async function rolesPage() {
  const [roles, doors, plans] = await Promise.all([api('GET', '/api/roles'), api('GET', '/api/doors'), api('GET', '/api/schedules')]);
  const out = h('div');
  const admin = can('admin');
  const rname = h('input', { placeholder: 'e.g. Office staff', 'aria-label': 'Role name' });
  const planName = h('input', { placeholder: 'e.g. Weekends 10–16', 'aria-label': 'Time plan name' });
  const dayBoxes = DAYS.map((d, i) => h('input', { type: 'checkbox', value: i + 1, checked: i < 5 }));
  const from = h('input', { type: 'time', value: '07:00', 'aria-label': 'From' });
  const to = h('input', { type: 'time', value: '18:00', 'aria-label': 'To' });
  const mins = v => { const [a, b] = v.split(':').map(Number); return a * 60 + b; };
  show(h('h1', {}, 'Roles'), h('p', { class: 'lead' }, 'A role is a set of doors with a time plan, like "Office staff: front door and office, weekdays 07–18". Give people roles instead of single doors.'), out,
    roles.length ? roles.map(r => {
      const doorSel = h('select', { 'aria-label': 'Door' }, h('option', { value: '' }, 'Add a door…'), doors.map(d => h('option', { value: d.id }, d.name)));
      const planSel = h('select', { 'aria-label': 'Time plan' }, plans.map(s => h('option', { value: s.id }, s.name)));
      return h('div', { class: 'box' },
        h('div', { class: 'row', style: null }, h('b', {}, r.name), h('span', { class: 'muted' }, `${r.people} ${r.people === 1 ? 'person' : 'people'}`)),
        r.doors.length ? h('table', {}, h('tbody', {}, r.doors.map(d => h('tr', {}, h('td', {}, d.door_name), h('td', { class: 'muted' }, d.schedule_name),
          h('td', {}, admin ? h('button', { class: 'small', onclick: () => act(out, () => api('DELETE', `/api/roles/${r.id}/doors/${d.door}`), rolesPage) }, 'Remove') : ''))))) : h('p', { class: 'muted' }, 'No doors yet.'),
        admin ? h('div', { class: 'cmd' }, doorSel, planSel, h('button', { class: 'ghost', onclick: () => doorSel.value && act(out, () => api('POST', `/api/roles/${r.id}/doors`, { door: +doorSel.value, schedule: +planSel.value }), rolesPage) }, 'Add'),
          h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Delete the role ${r.name}?`, 'Everyone with this role loses the doors it gave them.', 'Delete')) act(out, () => api('DELETE', `/api/roles/${r.id}`), rolesPage); } }, 'Delete role')) : '');
    }) : h('p', { class: 'empty' }, 'No roles yet.'),
    admin ? h('div', { class: 'cmd' }, rname, h('button', { onclick: () => act(out, () => api('POST', '/api/roles', { name: rname.value }), rolesPage) }, 'Make role')) : '',
    h('h2', {}, 'Time plans'),
    h('table', {}, h('tbody', {}, plans.map(s => h('tr', {}, h('td', {}, s.name), h('td', { class: 'muted' }, s.windows.map(windowText).join('; ')),
      h('td', {}, admin && s.id !== 1 ? h('button', { class: 'small', onclick: () => act(out, () => api('DELETE', `/api/schedules/${s.id}`), rolesPage) }, 'Delete') : ''))))),
    admin ? h('div', { class: 'box' }, h('b', {}, 'New time plan'), h('div', { class: 'cmd' }, planName),
      h('div', { class: 'days', style: null }, DAYS.map((d, i) => h('label', {}, dayBoxes[i], d))),
      h('div', { class: 'cmd' }, from, to, h('button', { onclick: () => act(out, () => api('POST', '/api/schedules', { name: planName.value, windows: [{ days: dayBoxes.filter(b => b.checked).map(b => +b.value), from: mins(from.value), to: to.value === '00:00' ? 1440 : mins(to.value) }] }), rolesPage) }, 'Save time plan'))) : '');
}

// ---------- events ----------
async function eventsPage() {
  const [events, people] = await Promise.all([api('GET', '/api/events?limit=300'), can('admin') ? api('GET', '/api/people') : Promise.resolve([])]);
  const out = h('div');
  show(h('h1', {}, 'Events'), h('p', { class: 'lead' }, 'Every time someone opened or tried to open a door. Events from a door that was offline are sent as soon as it reconnects.'), out,
    events.length ? h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Door'), h('th', {}, 'Who'), h('th', {}, 'How'), h('th', {}, 'Result'))),
      h('tbody', {}, events.map(e => {
        let give = '';
        if (e.unknown_card && can('admin')) {
          const sel = h('select', { 'aria-label': 'Give this card to' }, h('option', { value: '' }, 'Give this card to…'), people.filter(p => p.active).map(p => h('option', { value: p.id }, p.name)));
          sel.addEventListener('change', () => sel.value && act(out, () => api('POST', `/api/people/${sel.value}/credentials`, { kind: 'card', from_event: e.id, label: `tapped at ${e.door_name || 'a door'}` }), async () => { await eventsPage(); out.replaceChildren(okBox('Card added. It works on the next tap.')); }));
          give = sel;
        }
        return h('tr', {}, h('td', { class: 'muted' }, when(e.ts), e.offline ? ' (offline)' : ''), h('td', {}, e.door_name || ''), h('td', {}, e.person ? h('a', { href: `#/person/${e.person}` }, e.person_name) : (e.person_name || '')),
          h('td', {}, howText(e.how)), h('td', { class: e.granted ? 'granted' : 'denied' }, e.granted ? 'Opened' : `Refused — ${e.reason}`, give ? h('div', {}, give) : ''));
      }))) : h('p', { class: 'empty' }, 'Nothing yet.'));
  timer = setInterval(() => { if (document.activeElement?.tagName !== 'SELECT') eventsPage().catch(() => {}); }, 8000);
}

async function logPage() {
  const rows = await api('GET', '/api/audit');
  show(h('h1', {}, 'Log'), h('p', { class: 'lead' }, 'Every change made here: people, roles, cards, doors, sign-ins.'),
    h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'When'), h('th', {}, 'Who'), h('th', {}, 'What'))), h('tbody', {}, rows.map(r => h('tr', {}, h('td', { class: 'muted' }, when(r.ts)), h('td', {}, r.user || ''), h('td', {}, r.what))))));
}

async function settingsPage() {
  const msg = h('div');
  const oldp = h('input', { type: 'password', placeholder: 'Current password', autocomplete: 'current-password', 'aria-label': 'Current password' });
  const newp = h('input', { type: 'password', placeholder: 'New password (10+ characters)', autocomplete: 'new-password', 'aria-label': 'New password' });
  const parts = [h('h1', {}, 'Settings'), h('p', { class: 'lead' }, `Signed in as ${me.name} (${me.role}).`), msg,
    h('h3', {}, 'Your password'), h('div', { class: 'cmd' }, oldp, newp, h('button', { onclick: () => act(msg, async () => { await api('POST', '/api/me/password', { old: oldp.value, new: newp.value }); me = null; go('#/login'); }) }, 'Change'))];
  if (can('admin')) {
    const s = await api('GET', '/api/settings');
    const base = h('select', { 'aria-label': 'Time zone' }, [-300, -240, 0, 60, 120, 180].map(m => h('option', { value: m, selected: m === s.tz_base }, `UTC${m >= 0 ? '+' : ''}${m / 60}${m === 60 ? ' (Norway, Sweden, Denmark…)' : m === 0 ? ' (UK, Portugal)' : ''}`)));
    const dst = h('input', { type: 'checkbox', checked: s.tz_eu_dst });
    parts.push(h('h3', {}, 'Time zone for time plans'), h('p', { class: 'muted' }, `Doors use local time for time plans. Right now that is UTC${s.offset_now >= 0 ? '+' : ''}${s.offset_now / 60}.`),
      h('div', { class: 'cmd' }, base, h('label', { class: 'row' }, dst, 'EU summer time'), can('owner') ? h('button', { onclick: () => act(msg, () => api('PUT', '/api/settings', { tz_base: +base.value, tz_eu_dst: dst.checked }), settingsPage) }, 'Save') : ''));
  }
  if (can('owner')) {
    const users = await api('GET', '/api/users');
    const uname = h('input', { placeholder: 'Name', 'aria-label': 'New admin name' });
    const urole = h('select', { 'aria-label': 'Role' }, h('option', { value: 'viewer' }, 'Viewer: can look'), h('option', { value: 'admin' }, 'Admin: manages doors and people'), h('option', { value: 'owner' }, 'Owner: everything'));
    parts.push(h('h3', {}, 'Who can sign in here'), h('table', {}, h('tbody', {}, users.map(u => h('tr', {}, h('td', {}, u.name), h('td', {}, h('span', { class: 'tag' }, u.role)), h('td', {}, u.name === me.name ? '' : h('button', { class: 'small', onclick: async () => { if (await confirmRun(`Remove ${u.name}?`, 'They can no longer sign in here.', 'Remove')) act(msg, () => api('DELETE', `/api/users/${u.id}`), settingsPage); } }, 'Remove')))))),
      h('div', { class: 'cmd' }, uname, urole, h('button', { onclick: () => act(msg, async () => { const r = await api('POST', '/api/users', { name: uname.value.trim(), role: urole.value }); await settingsPage(); app.querySelector('div').replaceChildren(h('p', { class: 'ok' }, `${r.name} can sign in with the temporary password `, h('b', { class: 'mono' }, r.password), '. Give it to them privately.')); }) }, 'Add')));
  }
  show(...parts);
}

route();
