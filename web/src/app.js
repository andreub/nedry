import { T, spanish } from './texts.js';
import { NoPrf, b64, challenge, createPasskey, hex, join, sha256, sign, unb64 } from './sign.js';

const app = document.getElementById('app');
const data = JSON.parse(document.getElementById('data').textContent);
document.documentElement.lang = spanish ? 'es' : 'en';

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attributes)) k === 'onclick' ? (node.onclick = v) : node.setAttribute(k, v);
  node.append(...children.flat());
  return node;
}

// Control, invisible, direction-changing and unusual space characters, which can hide or reorder text.
const ODD = /[\p{C}\p{Zl}\p{Zp}\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0\u2800\ufe00-\ufe0f]/u;
let oddSeen = false;
/** Text as nodes, with every odd character visible. `keep` are the ones that are normal in this place. */
function safe(value, keep = '') {
  const out = []; let plain = '';
  for (const c of value) {
    if (!ODD.test(c) || keep.includes(c)) { plain += c; continue; }
    oddSeen = true;
    out.push(plain, el('span', { class: 'odd' }, 'U+' + c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0'))); plain = '';
  }
  return [...out, plain];
}

/** Quotes an argument as a shell would need it, so that its limits are clear. */
const quoted = (arg) => (/^[\w@%+=:,./{}-]+$/.test(arg) ? arg : `'${arg.replaceAll("'", "'\\''")}'`);
const command = (argv) => el('p', { class: 'cmd' }, argv.map((a, i) => (i ? [' ', ...safe(quoted(a))] : el('b', {}, ...safe(quoted(a))))).flat());
const card = (extra, ...children) => el('div', { class: `card ${extra}` }, ...children);
const section = (title, ...children) => el('section', {}, el('h2', {}, ...[title].flat()), ...children);
const small = (...children) => el('p', { class: 'small' }, ...children);
const post = (path, body) => fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : '' });

async function hostColour(name) {
  const [a, b] = await sha256(new TextEncoder().encode(name));
  return `oklch(42% 0.11 ${Math.round((a * 256 + b) / 65536 * 360)})`;
}

function fileCard(file) {
  const bytes = unb64(file.content);
  let content;
  try { content = el('pre', {}, ...safe(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), '\n\t')); } catch { content = el('p', {}, el('strong', {}, T.binary)); }
  return card('', el('p', { class: 'cmd' }, el('b', {}, ...safe(file.name))), content, small(`SHA-256 ${file.sha256.slice(0, 16)}…, ${bytes.length} bytes`));
}

/** Apps such as Telegram may open links in their own browser, where passkeys do not work. */
function browserHelp() {
  const phone = /iPhone|iPad/.test(navigator.userAgent);
  return card('help', el('p', {}, T.embedded), ...(phone ? [el('a', { href: `x-safari-${location.href}` }, T.openSafari)] : []));
}

/** Follows the state that the hub pushes. */
function follow(id, onChange) {
  const events = new EventSource(`/r/${id}/stream`);
  events.onmessage = (e) => { const s = JSON.parse(e.data); onChange(s); if (!['pending', 'answered', 'running'].includes(s.phase)) events.close(); };
}

async function approvalPage() {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge('nedry/v1/approve', bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;

  const commands = r.steps.map((s) => card('', command(s.argv), small(`${T.inDir} `, ...safe(s.cwd))));
  const env = Object.entries(r.env).map(([k, v]) => small(`${T.env} `, ...safe(`${k}=${quoted(v)}`)));
  const files = r.files.map(fileCard);
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason];
  const flags = [...(oddSeen ? ['odd'] : []), ...r.flags];
  const warnings = flags.length
    ? flags.map((f) => card('warn', el('strong', {}, T.flags[f] ?? `${T.unknownFlag}: `, ...(T.flags[f] ? [] : safe(f)))))
    : [small(T.none)];

  const clock = el('span'), status = el('p', { class: 'status', role: 'status' }), help = browserHelp();
  help.hidden = Boolean(window.PublicKeyCredential);
  const approve = el('button', { class: 'go', type: 'button' }, T.approve), deny = el('button', { class: 'no', type: 'button' }, T.deny);
  const header = el('header', { class: 'host' }, el('p', {}, T.title), el('h1', {}, ...safe(r.host)),
    el('p', {}, el('strong', {}, ...safe(r.requester.name)), ` ${T.wants} `, el('strong', {}, ...safe(r.run_as))),
    el('div', { class: 'meta' }, el('code', {}, code), clock));
  header.style.setProperty('--host', await hostColour(r.host));
  app.replaceChildren(header, section(T.commands, ...commands, ...env), ...(files.length ? [section(T.files, ...files, small(T.filesNote))] : []),
    section(T.warnings, ...warnings), section([`${T.reason} `, ...safe(r.requester.name)], card('claim', el('p', {}, ...reason))),
    el('div', { class: 'actions' }, approve, deny), status, help);

  let phase = 'pending';
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  const lock = (on) => { approve.disabled = deny.disabled = on; };
  const show = (s) => {
    phase = s.phase;
    document.body.dataset.phase = phase;
    if (phase === 'pending') return;
    lock(true);
    help.hidden = true;
    approve.hidden = deny.hidden = !['answered', 'running'].includes(phase);
    const bad = ['failed', 'rejected', 'expired'].includes(phase);
    say(T.phases[phase] + (phase === 'failed' ? ` ${s.exit}.` : ''), bad ? 'bad' : phase === 'succeeded' ? 'good' : '');
  };
  const refused = (statusCode) => { lock(statusCode === 409); say({ 409: T.already, 503: T.offline, 404: T.gone }[statusCode] ?? T.failedSend, 'bad'); };
  const send = async (work) => {
    lock(true);
    try { const answer = await work(); if (!answer.ok) refused(answer.status); } catch (e) {
      if (phase !== 'pending') return;
      lock(false);
      help.hidden = false;
      say(e instanceof NoPrf ? T.noPrf : e.name === 'NotAllowedError' || e.name === 'AbortError' ? T.cancelled : T.failedSend, 'bad');
    }
  };
  approve.onclick = () => send(async () => {
    say(T.signing);
    const { assertion } = await sign('nedry/v1/approve', bytes, data.credentials);
    say(T.sending);
    return post(`/api/v1/requests/${r.id}/assertion`, assertion);
  });
  deny.onclick = () => send(() => post(`/api/v1/requests/${r.id}/deny`));

  // Only for display: the host decides with its own clock.
  const tick = () => {
    const left = Math.max(0, r.expires_at - Math.floor(Date.now() / 1000));
    clock.textContent = phase !== 'pending' ? '' : left ? `${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')} ${T.left}` : T.expiredNow;
  };
  tick(); setInterval(tick, 1000);
  show(data);
  follow(r.id, show);
}

function top(title) {
  return el('header', { class: 'top' }, el('img', { src: '/icon.svg', alt: '', width: 56, height: 56 }), el('h1', {}, title));
}

async function enrollPage() {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder().decode(bytes));
  document.title = `Nedry: ${T.enroll}`;
  const button = el('button', { class: 'go', type: 'button' }, T.create), status = el('p', { class: 'status', role: 'status' }), result = el('div');
  app.replaceChildren(top(T.enroll), section([], card('', el('p', {}, `${T.enrollAs} `, el('strong', {}, ...safe(r.approver)), ` ${T.enrollOn} `, el('strong', {}, ...safe(r.host)), '.'), small(T.enrollSteps)), card('claim', el('p', {}, T.enrollHint))),
    el('div', { class: 'actions' }, button), status, result);
  const say = (message, kind = '') => { status.textContent = message; status.className = `status ${kind}`; };
  let passkey;
  // Each use of the passkey has its own tap: Safari may refuse a second one without it.
  const step = (work) => async () => {
    button.disabled = true; say(T.signing);
    try { await work(); } catch (e) { button.disabled = false; say(e instanceof NoPrf ? T.noPrf : e.name === 'NotAllowedError' ? T.cancelled : `${T.failedSend} (${e.message})`, 'bad'); }
  };
  button.onclick = step(async () => {
    passkey = await createPasskey(`${r.approver} (Nedry)`);
    button.textContent = T.check; button.disabled = false; say('');
    button.onclick = step(async () => {
      const { assertion, mldsa65Public } = await sign('nedry/v1/enroll', bytes, [passkey.id]);
      const print = hex(await sha256(join(new TextEncoder().encode(passkey.id), passkey.es256, mldsa65Public))).slice(0, 20).match(/.{4}/g).join(' ');
      const answer = await post(`/api/v1/enrollments/${r.id}/answer`, { es256: b64(passkey.es256), mldsa65: b64(mldsa65Public), assertion });
      if (!answer.ok) throw new Error(String(answer.status));
      button.hidden = true; say('');
      result.replaceChildren(card('', el('p', {}, T.compare), el('p', { class: 'print' }, print)));
    });
  });
  follow(r.id, (s) => {
    document.body.dataset.phase = s.phase;
    if (s.phase === 'succeeded') { say(T.enrolled, 'good'); } else if (!['pending', 'answered'].includes(s.phase)) { button.disabled = true; say(T.enrollDenied, 'bad'); }
  });
}

if (!data.request) app.replaceChildren(top('Nedry'), el('p', {}, T.gone));
else (data.kind === 'enrollment' ? enrollPage : approvalPage)();
