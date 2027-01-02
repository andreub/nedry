// Something for a pull request: what will be written, whole, next to the buttons that sign it.
import { T } from './texts.js';
import { answer } from './answer.js';
import { cell, fold, panel, pullCell, pullDoes, whoCell, whyCell } from './panel.js';
import { pageFoot } from './policy.js';
import { challenge, hex, unb64 } from './sign.js';
import { bar, el, icon, oddSeen, safe, small, title } from './ui.js';

const CONTEXT = 'nedry/v1/pull';

export async function pullRequestPage(app, data) {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  const code = hex(await challenge(CONTEXT, bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;
  const [act, said] = typeof r.act === 'string' ? [r.act, {}] : Object.entries(r.act)[0], what = said.changes ? 'changes' : act;
  const text = (words) => (words ? el('p', { class: 'claim whole' }, ...safe(words, '\n\t')) : small(T.noText));
  const has = (field) => typeof said[field] === 'string';
  const parts = [...(has('title') ? [cell(['page', T.newTitle], 'wide what', el('p', { class: 'name' }, ...safe(said.title)))] : []),
    ...(has('body') ? [cell(['speech', act === 'edit' ? T.newText : T.itSays], 'wide what', text(said.body))] : [])];
  const where = pullCell([r.repo, r.number], el('p', {}, ...safe(r.now.title)), small(...safe(r.now.author), ' · ', r.now.open ? T.isOpen : T.isClosed));
  const before = has('body') && act === 'edit' ? [fold(T.textBefore, '', false, text(r.now.body))] : [];
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason], rule = safe(r.rule);
  const warnings = oddSeen ? [el('section', { class: 'cell wide bad warn', 'aria-label': T.warnings }, el('ul', {}, el('li', {}, icon('warn'), el('div', {}, T.flags.odd))))] : [];
  const body = panel('pull', pullDoes(what), whoCell(r.requester.name, r.host), where, ...parts, whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...reason)), ...warnings);
  const { controls, start } = answer({ data, bytes, request: r, context: CONTEXT, phases: T.pullPhases, panel: body });
  const fact = (name, ...is) => el('div', {}, el('dt', {}, `${name}:`), el('dd', {}, ...is));
  const details = fold(T.details, '', false, el('dl', { class: 'facts' }, fact(T.lastCommit, el('code', {}, r.now.commit.slice(0, 10))), fact(T.rule, ...rule)));
  app.replaceChildren(bar(title(T.request)), body, ...before, details, pageFoot(code, r), ...controls);
  start();
}
