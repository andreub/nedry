// Building blocks of the pages. Text only enters as text nodes: everything in a request is hostile.
import { T } from './texts.js';

export function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attributes)) k === 'onclick' ? (node.onclick = v) : node.setAttribute(k, v);
  node.append(...children.flat());
  return node;
}

// Control, invisible, direction-changing and unusual space characters, which can hide or reorder text.
const ODD = /[\p{C}\p{Zl}\p{Zp}\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0\u2800\ufe00-\ufe0f]/u;
export let oddSeen = false;
/** Text as nodes, with every odd character visible. `keep` are the ones that are normal in this place. */
export function safe(value, keep = '') {
  const out = []; let plain = '';
  for (const c of value) {
    if (!ODD.test(c) || keep.includes(c)) { plain += c; continue; }
    oddSeen = true;
    out.push(plain, el('span', { class: 'odd' }, 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'))); plain = '';
  }
  return [...out, plain];
}

/** Quotes an argument as a shell would need it, so that its limits are clear. */
export const quoted = (arg) => (/^[\w@%+=:,./{}-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", "'\\''")}'`);
export const command = (argv) => el('p', { class: 'cmd' }, argv.map((a, i) => (i ? [' ', ...safe(quoted(a))] : el('b', {}, ...safe(quoted(a))))).flat());
export const card = (extra, ...children) => el('div', { class: `card ${extra}` }, ...children);
export const section = (title, ...children) => el('section', {}, el('h2', {}, ...[title].flat()), ...children);
export const small = (...children) => el('p', { class: 'small' }, ...children);
/** What the settings show now. */
export async function settingsNow() {
  const answer = await fetch('/settings', { cache: 'no-store' });
  if (!answer.ok) throw new Error(String(answer.status));
  return JSON.parse(new DOMParser().parseFromString(await answer.text(), 'text/html').getElementById('data').textContent);
}
export const post = (path, body, headers = {}) => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : '' });

// The colour is the state, and the same on every page. Orange: waiting. Green: approved. Red: denied, or an answer that is
// not valid. Black: the command failed. White: expired. What was cancelled or removed is grey.
export const TONE = { pending: 'wait', answered: 'yes', running: 'yes', succeeded: 'yes', 'host-added': 'yes', 'host-trusts': 'yes', 'passkey-created': 'yes', denied: 'no', rejected: 'no', failed: 'broke', lost: 'broke', expired: 'late', cancelled: 'off' };

function slidersIcon() {
  const svg = (tag, attributes) => { const n = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(attributes)) n.setAttribute(k, v); return n; };
  const icon = svg('svg', { viewBox: '0 0 24 24', width: 24, height: 24, fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'aria-hidden': 'true' });
  icon.append(svg('path', { d: 'M4 8h7M17 8h3M4 16h3M13 16h7' }), svg('circle', { cx: 14, cy: 8, r: 2.6 }), svg('circle', { cx: 10, cy: 16, r: 2.6 }));
  return icon;
}

/** The bar of every page, with its title: the logo leads to the list of requests, and the button to the settings. */
export const bar = (heading) => el('nav', { class: 'bar' },
  el('a', { class: 'brand', href: '/', 'aria-label': `Nedry: ${T.all}` }, el('img', { src: '/icon.svg', alt: '', width: 34, height: 34 })), heading,
  el('a', { class: 'gear', href: '/settings', 'aria-label': T.settings }, slidersIcon()));

export const title = (text) => el('h1', { class: 'title' }, text);

/** Follows what the hub pushes, for as long as the page is open. The browser gives up when the hub answers with an error,
 * for example just after a restart, and a phone cuts it without saying so while the page is not in view. */
export function follow(url, onData, onLost = () => {}) {
  let events, again, over = false;
  const open = () => {
    clearTimeout(again); events?.close();
    events = new EventSource(url);
    events.onmessage = (e) => onData(JSON.parse(e.data));
    events.onerror = () => { onLost(); if (events.readyState === EventSource.CLOSED && !over) { clearTimeout(again); again = setTimeout(open, 1500); } };
  };
  const seen = () => { if (document.visibilityState === 'visible' && !over) open(); };
  document.addEventListener('visibilitychange', seen);
  open();
  return () => { over = true; clearTimeout(again); events.close(); document.removeEventListener('visibilitychange', seen); };
}
