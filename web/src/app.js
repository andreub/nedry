import { T, spanish } from './texts.js';
import { answer } from './answer.js';
import { challenge, hex, unb64 } from './sign.js';
import { card, command, el, oddSeen, quoted, safe, section, small, bar, title } from './ui.js';
import { homePage, strangerPage } from './home.js';
import { pairPage, passkeyPage } from './passkey.js';
import { policyPage, policyRequestPage } from './policy.js';
import { settingsPage } from './settings.js';

const app = document.getElementById('app');
const data = JSON.parse(document.getElementById('data').textContent);
document.documentElement.lang = spanish ? 'es' : 'en';

function fileCard(file) {
  const bytes = unb64(file.content);
  let content;
  try { content = el('pre', {}, ...safe(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes), '\n\t')); } catch { content = el('p', {}, el('strong', {}, T.binary)); }
  return card('file', el('p', { class: 'cmd' }, el('b', {}, ...safe(file.name))), content, small(`SHA-256 ${file.sha256.slice(0, 16)}…, ${bytes.length} bytes`));
}

async function approvalPage() {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge('nedry/v1/approve', bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;
  // As the list and the policy name it.
  const asker = r.requester.from ? `${r.requester.name}@${r.requester.from}` : r.requester.name;

  const steps = r.steps.map((s) => [command(s.argv), el('p', { class: 'where' }, `${T.inDir} `, ...safe(s.cwd))]);
  const env = Object.entries(r.env).map(([k, v]) => el('p', { class: 'cmd' }, ...safe(`${k}=${quoted(v)}`)));
  const files = r.files.map(fileCard);
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason];
  const flags = [...(oddSeen ? ['odd'] : []), ...r.flags];
  // `mutable-input:/some/path` says where, below its warning.
  const about = (f) => flags.filter((x) => x.startsWith(`${f}:`)), kinds = flags.filter((f) => !flags.some((x) => x !== f && f.startsWith(`${x}:`)));
  const paths = (f) => about(f).map((x) => el('p', { class: 'cmd' }, ...safe(x.slice(f.length + 1))));
  const warnings = flags.length
    ? el('section', { class: 'warn' }, el('h2', {}, T.warnings), el('ul', {}, kinds.map((f) => el('li', {}, T.flags[f] ?? `${T.unknownFlag}: `, ...(T.flags[f] ? [] : safe(f)), ...paths(f)))))
    : el('section', {}, small(T.none));

  const clock = el('span', { class: 'clock' }), top = el('p', { class: 'title' }, T.title), wants = el('span', {}, T.wants);
  const header = el('header', { class: 'ask' }, el('h1', {}, ...safe(r.host)),
    el('p', { class: 'who' }, el('strong', {}, ...safe(asker)), ' ', wants, ' ', el('strong', {}, ...safe(r.run_as))),
    ...(r.requester.from ? [el('p', { class: 'where', id: 'from' }, `${T.askedOn} `, ...safe(r.requester.from), `, ${T.hubSays}`)] : []),
    steps.length > 1 ? el('ol', { class: 'run' }, steps.map((s) => el('li', {}, s))) : el('div', { class: 'run' }, steps[0]),
    el('div', { class: 'foot' }, el('span', {}, `${T.code} ${code}`), clock));
  const { controls, start } = answer({ data, bytes, request: r, context: 'nedry/v1/approve', phases: T.phases, header, top, clock, wants });
  app.replaceChildren(bar(top), header, section([`${T.reason} `, ...safe(asker)], el('p', { class: 'claim' }, ...reason)), warnings,
    ...(env.length ? [section(T.env, ...env)] : []), ...(files.length ? [section(T.files, small(T.filesNote), ...files)] : []),
    ...controls);

  start();
}

if (data.kind === 'home') homePage(app, data);
else if (data.kind === 'settings') settingsPage(app, data);
else if (data.kind === 'passkey') passkeyPage(app, data);
else if (data.kind === 'pair') pairPage(app, data);
else if (data.kind === 'policy') policyPage(app, data);
else if (data.kind === 'stranger') strangerPage(app, data);
else if (!data.request) app.replaceChildren(bar(title(T.gone)));
else if (data.policy) policyRequestPage(app, data);
else approvalPage();
