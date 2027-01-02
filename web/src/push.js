// A push to a repository: what the host saw in it, next to the buttons that sign it.
import { T } from './texts.js';
import { answer } from './answer.js';
import { cell, fold, isTag, panel, pushCell, pushes, whoCell, whyCell } from './panel.js';
import { pageFoot } from './policy.js';
import { challenge, hex, unb64 } from './sign.js';
import { bar, el, icon, oddSeen, safe, small, title } from './ui.js';

const CONTEXT = 'nedry/v1/push', OPEN = 12;

export async function pushRequestPage(app, data) {
  const bytes = unb64(data.request), r = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)), look = r.look;
  const code = hex(await challenge(CONTEXT, bytes)).slice(0, 8);
  document.title = `Nedry: ${r.host}`;
  const short = (commit) => commit.slice(0, 10), hidden = (all, shown) => all - shown.length;
  const commits = look.commits.map((c) => el('li', {}, el('p', {}, ...safe(c.subject)), small(...safe(c.author), ', ', el('code', {}, short(c.id)))));
  const more = hidden(look.commits_total, look.commits), moreFiles = hidden(look.files_total, look.files);
  const files = look.files.map((f) => el('li', { class: `f-${f.change.toLowerCase()}` }, el('b', {}, T.fileIs[f.change] ?? f.change), el('span', {}, ...safe(f.path))));
  const reason = r.reason ? safe(r.reason, '\n') : [T.noReason], rule = safe(r.rule);
  const tag = isTag(r.branch), gone = !r.new, what = [r.repo, r.branch, gone];
  const note = r.old ? [] : !tag ? [small(T.newBranch)] : look.tip ? [small(T.tipOf, ...safe(look.tip))] : [];
  const where = pushCell(what, ...note);
  // As the keeper chooses it: the one of the last commit, if the requester did not say one.
  const pull = r.pull_request ? [cell(['page', T.pullTitle], 'wide what', el('p', { class: 'name' }, ...safe(r.title ?? (look.commits[0]?.subject.trim() || r.branch))), small(T.pullRequest))] : [];
  const flags = [...(gone ? [T.loses] : look.advances ? [] : [r.old ? T.replaces : T.apart]), ...(tag && !look.tip ? [T.noTip] : []), ...(look.workflows ? [T.workflows] : []),
    ...(more || moreFiles ? [T.tooBig] : []), ...(oddSeen ? [T.flags.odd] : [])];
  const warnings = flags.length ? [el('section', { class: 'cell wide bad warn', 'aria-label': T.warnings }, el('ul', {}, flags.map((f) => el('li', {}, icon('warn'), el('div', {}, f)))))] : [];
  const body = panel('git', pushes(what), whoCell(r.requester.name, r.host), where, whyCell(el('p', { class: r.reason ? 'claim' : 'small' }, ...reason)),
    cell(['page', gone ? T.lastCommit : tag ? T.tagged : T.commits(look.commits_total)], 'wide what', ...(commits.length ? [el('ol', { class: 'commits' }, commits)] : [small(T.noCommits)]), ...(more ? [small(T.andMore(more))] : []),
      ...(look.message ? [el('p', { class: 'claim' }, ...safe(look.message, '\n'))] : []), ...(look.older_missing ? [small(T.olderMissing)] : [])), ...pull, ...warnings);
  const { controls, start } = answer({ data, bytes, request: r, context: CONTEXT, phases: gone ? { ...T.pushPhases, ...T.deletePhases } : T.pushPhases, panel: body });
  const changed = fold(T.changedFiles, String(look.files_total), look.files_total <= OPEN, el('ul', { class: 'paths' }, files), ...(moreFiles ? [small(T.andMore(moreFiles))] : []));
  const fact = (name, ...is) => el('div', {}, el('dt', {}, `${name}:`), el('dd', {}, ...is));
  const details = fold(T.details, '', false, el('dl', { class: 'facts' }, fact(T.before, r.old ? short(r.old) : '-'), fact(T.after, r.new ? short(r.new) : '-'), fact(T.rule, ...rule)));
  changed.classList.add('first');
  app.replaceChildren(bar(title(T.request)), body, ...(gone || tag ? [] : [changed]), details, pageFoot(code, r), ...controls);
  start();
}
