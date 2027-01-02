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
/** The program stands out, and the folder where it is does not. */
function program(name) {
  const text = quoted(name), cut = text === name ? name.lastIndexOf('/') + 1 : 0;
  return [...(cut ? [el('span', { class: 'folder' }, ...safe(text.slice(0, cut)))] : []), el('b', {}, ...safe(text.slice(cut)))];
}
export const command = (argv) => el('p', { class: 'cmd' }, argv.map((a, i) => (i ? [' ', ...safe(quoted(a))] : program(a))).flat());
export const card = (extra, ...children) => el('div', { class: `card ${extra}` }, ...children);
export const section = (title, ...children) => el('section', {}, el('h2', {}, ...[title].flat()), ...children);
export const small = (...children) => el('p', { class: 'small' }, ...children);
/** What the settings show now. */
export async function settingsNow() {
  const answer = await fetch('/settings', { cache: 'no-store' });
  if (!answer.ok) throw new Error(String(answer.status));
  return JSON.parse(new DOMParser().parseFromString(await answer.text(), 'text/html').getElementById('data').textContent);
}
let working = 0;
/** If a passkey is in use or an answer is on its way: then the page must not load again. */
export const busy = () => working > 0;
/** Counts `work` as that until it ends. */
export async function during(work) {
  working++;
  try { return await work(); } finally { working--; }
}
export const post = (path, body, headers = {}) => during(() => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: body ? JSON.stringify(body) : '' }));

// The colour is the state, and the same on every page. Orange: waiting. Green: approved. Red: denied, or an answer that is
// not valid. Black: the command failed. White: expired. What was cancelled or removed is grey.
/** What the hub says when its identity module does not know the device, as with a host without its own Tailscale node. */
export const UNKNOWN_DEVICE = 'unknown device';
export const TONE = { pending: 'wait', answered: 'yes', running: 'yes', succeeded: 'yes', 'host-added': 'yes', 'host-trusts': 'yes', 'passkey-created': 'yes', denied: 'no', rejected: 'no', failed: 'broke', lost: 'broke', expired: 'late', cancelled: 'off' };

const round = (x, y, r) => `M${x - r} ${y}a${r} ${r} 0 1 0 ${2 * r} 0a${r} ${r} 0 1 0 ${-2 * r} 0`;
const PATHS = {
  back: 'M15 5l-7 7 7 7', next: 'M4 12h15M13 6l6 6-6 6', page: 'M6 3h8l4 4v14H6zM14 3v4h4', sliders: `M4 8h7M17 8h3M4 16h3M13 16h7${round(14, 8, 2.6)}${round(10, 16, 2.6)}`,
  tag: `M4 4h7.500l8.500 8.500-7.500 7.500L4 11.500z${round(8.500, 8.500, 1.200)}`,
  branch: `M6 8.500v7M18 8.500c0 4-6 3-11 7${round(6, 6, 2.5)}${round(6, 18, 2.5)}${round(18, 6, 2.5)}`,
  term: 'M5 7l5 5-5 5M12 18h7', up: 'M12 20V9M7 13l5-5 5 5M5 4h14', shield: 'M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6zM9 12l2 2 4-4',
  server: 'M6 4h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM6 13h12a2 2 0 0 1 2 2v3a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2zM8 7.5h.01M8 16.500h.01', key: `${round(8, 15, 4)}M11 12l8-8M16 7l3 3`,
  person: `${round(12, 8, 4)}M4 21c1-5 4-7 8-7s7 2 8 7`, speech: 'M4 5h16v11H10l-5 4v-4H4z', warn: 'M12 4l9 16H3zM12 10v4M12 17h.01',
  clock: `${round(12, 12, 9)}M12 7v5l3 2`, tick: 'M5 13l4 4L19 7', cross: 'M6 6l12 12M18 6L6 18', bang: 'M12 5v8M12 18h.01',
};
export function icon(name) {
  const make = (tag, attributes) => { const n = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const [k, v] of Object.entries(attributes)) n.setAttribute(k, v); return n; };
  const svg = make('svg', { class: 'i', viewBox: '0 0 24 24', 'aria-hidden': 'true' });
  svg.append(make('path', { d: PATHS[name] }));
  return svg;
}

/** The bar of every page, with its title: the logo leads to the list of requests, and the button to the settings. */
export const bar = (heading, home = false) => el('nav', { class: 'bar' },
  el('a', { class: 'brand', href: '/', 'aria-label': `Nedry: ${T.all}` }, ...(home ? [] : [icon('back')]), el('img', { src: '/icon.svg', alt: '', width: 34, height: 34 })), heading,
  el('a', { class: 'gear', href: '/settings', 'aria-label': T.settings }, icon('sliders')));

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
