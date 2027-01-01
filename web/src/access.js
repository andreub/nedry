// Access to a repository, or a new one: what the requester gets, next to the buttons that sign it.
import { T } from './texts.js';
import { answer } from './answer.js';
import { accessCell, cell, fold, heading, panel, whoCell, whyCell } from './panel.js';
import { pageFoot } from './policy.js';
import { challenge, hex, unb64 } from './sign.js';
import { bar, el, icon, oddSeen, safe, section, small, title } from './ui.js';

const CONTEXT = 'nedry/v1/access';

export async function accessRequestPage(app, data) {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), what = [r.repo, r.create];
  const code = hex(await challenge(CONTEXT, bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason];
  const gets = [...(r.create ? [T.isNew] : []), T.mayRead, T.mayAsk, T.neverMain, ...(r.create ? [] : [T.limits])].map((t) => el('li', {}, t));
  const warnings = oddSeen ? [el('section', { class: 'cell wide bad warn', 'aria-label': T.warnings }, el('ul', {}, el('li', {}, icon('warn'), el('div', {}, T.flags.odd))))] : [];
  const body = panel('access', heading({ access: what }), whoCell(r.requester.name, r.host), accessCell(what), whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...reason)),
    cell(['key', T.itGets], 'wide what', el('ul', {}, gets), small(`${T.itsBranches} `, el('code', {}, ...safe(r.branches.join(', '))))), ...warnings);
  const { controls, start } = answer({ data, bytes, request: r, context: CONTEXT, phases: T.accessPhases, panel: body });
  const view = r.view.startsWith('https://') ? [section(T.secondView, el('p', { class: 'small' }, T.compare), el('a', { class: 'button no', href: `${r.view}/${r.id}.html`, target: '_blank', rel: 'noreferrer' }, T.openView))] : [];
  const fact = (name, ...is) => el('div', {}, el('dt', {}, `${name}:`), el('dd', {}, ...is));
  const details = fold(T.details, '', false, el('dl', { class: 'facts' }, fact(T.keyName, ...safe(r.key_title)), fact(T.publicKey, el('code', {}, ...safe(r.read_key)))));
  app.replaceChildren(bar(title(T.request)), body, ...view, details, pageFoot(code, r), ...controls);
  start();
}
