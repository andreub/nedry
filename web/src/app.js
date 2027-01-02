import { T, spanish } from './texts.js';
import { answer } from './answer.js';
import { cell, fold, heading, kindOf, panel, target, update, versions, whereCell, whoCell, whyCell } from './panel.js';
import { challenge, hex, unb64 } from './sign.js';
import { card, command, el, icon, oddSeen, quoted, safe, section, small, bar, title } from './ui.js';
import { accessRequestPage } from './access.js';
import { githubPage } from './github.js';
import { homePage, strangerPage } from './home.js';
import { pairPage, passkeyPage } from './passkey.js';
import { pageFoot, policyPage, policyRequestPage } from './policy.js';
import { pullRequestPage } from './pull.js';
import { pushRequestPage } from './push.js';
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
  const item = { command: r.steps[0].argv, more_steps: r.steps.length - 1 }, kind = kindOf(item);

  const steps = r.steps.map((s) => command(s.argv));
  const folders = [...new Set(r.steps.map((s) => s.cwd))];
  const env = Object.entries(r.env).map(([k, v]) => el('p', {}, ...safe(`${k}=${quoted(v)}`)));
  const files = r.files.map(fileCard);
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason];
  // As the list and the policy name it. The host does not know who asked on another one: the hub says it.
  const requester = r.requester.from ? `${r.requester.name}@${r.requester.from}` : r.requester.name;
  const cells = [whoCell(requester, r.host, ...(r.requester.from ? [el('p', { class: 'small', id: 'from' }, T.hubSays)] : [])), whereCell(target(r.run_as, r.host))];
  // Before the warnings, because it is one if a folder or a rule has unusual characters.
  const places = folders.map((f) => el('p', {}, ...safe(f))), rule = safe(r.rule);
  const flags = [...(oddSeen ? ['odd'] : []), ...r.flags.filter((f) => f !== 'mutable-folder')];
  // `mutable-input:/some/path` says where, below its warning.
  const about = (f) => flags.filter((x) => x.startsWith(`${f}:`)), kinds = flags.filter((f) => !flags.some((x) => x !== f && f.startsWith(`${x}:`)));
  const paths = (f) => about(f).map((x) => el('p', { class: 'cmd' }, ...safe(x.slice(f.length + 1))));
  const warnings = flags.length ? [el('section', { class: 'cell wide bad warn', 'aria-label': T.warnings }, el('ul', {}, kinds.map((f) => el('li', {}, icon('warn'), el('div', {}, T.flags[f] ?? `${T.unknownFlag}: `, ...(T.flags[f] ? [] : safe(f)), ...paths(f))))))] : [];

  const what = cell(null, 'wide what', ...(kind === 'update' ? [versions(data.host_version, update(item.command, 0).to)] : []),
    steps.length > 1 ? el('ol', { class: 'steps' }, steps.map((s, i) => el('li', {}, s, ...(folders.length > 1 ? [small(`${T.inDir} `, ...safe(r.steps[i].cwd))] : [])))) : steps[0]);
  const body = panel(kind, heading(item), ...cells, whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...reason)), what, ...warnings);
  const { controls, start } = answer({ data, bytes, request: r, context: 'nedry/v1/approve', phases: T.phases, panel: body });
  // Variables change what a command does, so they are never behind a tap.
  const fact = (name, ...is) => el('div', {}, el('dt', {}, `${name}:`), el('dd', {}, ...is));
  const details = fold(T.details, safe(folders.length > 1 ? '' : folders[0]), env.length > 0,
    el('dl', { class: 'facts' },
      fact(T.folder, ...places, ...(r.flags.includes('mutable-folder') ? [small(T.canChange)] : [])),
      fact(T.env, ...(env.length ? env : [T.noEnv])),
      fact(T.rule, ...rule)),
    ...(flags.length ? [] : [small(T.none)]));
  details.classList.add('first');
  app.replaceChildren(bar(title(T.request)), body, ...(files.length ? [section(T.files, small(T.filesNote), ...files)] : []), details, pageFoot(code, r), ...controls);
  start();
}

if (data.kind === 'home') homePage(app, data);
else if (data.kind === 'settings') settingsPage(app, data);
else if (data.kind === 'passkey') passkeyPage(app, data);
else if (data.kind === 'pair') pairPage(app, data);
else if (data.kind === 'policy') policyPage(app, data);
else if (data.kind === 'github') githubPage(app, data);
else if (data.kind === 'stranger') strangerPage(app, data);
else if (!data.request) app.replaceChildren(bar(title(T.gone)));
else if (data.access) accessRequestPage(app, data);
else if (data.policy) policyRequestPage(app, data);
else if (data.push) pushRequestPage(app, data);
else if (data.pull) pullRequestPage(app, data);
else approvalPage();
